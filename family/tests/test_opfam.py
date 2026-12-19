"""Tests for opfam, run with a fake `op` on PATH. Needs zsh. Run from the repo root with ./test.sh."""

import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

OPFAM = Path(__file__).resolve().parent.parent / "opfam"
TOKEN = "fake-session-token-123"

# Records each call's argv and the environment variables that matter, then behaves as FAKE_OP_MODE says.
FAKE_OP = """#!/bin/sh
python3 -I -c 'import json, os, sys
keys = ("OP_BIOMETRIC_UNLOCK_ENABLED", "OP_ACCOUNT", "OP_SERVICE_ACCOUNT_TOKEN", "OP_CONNECT_HOST", "OP_CONNECT_TOKEN")
env = {k: v for k, v in os.environ.items() if k in keys or k.startswith("OP_SESSION")}
with open(os.environ["FAKE_OP_LOG"], "a") as f:
    f.write(json.dumps({"argv": sys.argv[1:], "env": env}) + "\\n")' "$@"
case "$FAKE_OP_MODE" in
  fail) echo "[ERROR] sign-in failed" >&2; exit 1 ;;
  empty) exit 0 ;;
  *) case " $* " in *" signin "*) echo "%s" ;; *) echo "op output" ;; esac ;;
esac
""" % TOKEN


@unittest.skipUnless(shutil.which("zsh"), "opfam is a zsh script")
class OpfamTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        bin_dir = root / "bin"
        bin_dir.mkdir()
        (bin_dir / "op").write_text(FAKE_OP)
        (bin_dir / "op").chmod(0o755)
        self.dir = root / "op-family"
        self.log = root / "op.log"
        self.env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "OP_FAMILY_DIR": str(self.dir),
                    "FAKE_OP_LOG": str(self.log), "OP_SERVICE_ACCOUNT_TOKEN": "service-token", "OP_ACCOUNT": "me",
                    "OP_SESSION_SOMEONE": "callers-own-session"}

    def tearDown(self):
        self.tmp.cleanup()

    def opfam(self, *args, mode="ok"):
        return subprocess.run(["zsh", str(OPFAM), *args], env={**self.env, "FAKE_OP_MODE": mode},
                              stdin=subprocess.DEVNULL, capture_output=True, text=True)

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def mode(self, path):
        return stat.S_IMODE(os.lstat(path).st_mode)

    def test_signin_saves_a_private_token(self):
        r = self.opfam("signin", "alex")
        self.assertEqual(r.returncode, 0, r.stderr)
        token = self.dir / "sessions" / "alex"
        self.assertEqual(token.read_text().strip(), TOKEN)
        self.assertEqual(self.mode(token), 0o600)
        self.assertEqual(self.mode(self.dir / "sessions"), 0o700)
        self.assertNotIn(TOKEN, r.stdout + r.stderr)
        self.assertEqual(self.calls()[0]["argv"][-4:], ["signin", "--account", "alex", "--raw"])

    def test_failed_or_empty_signin_saves_nothing(self):
        for mode in ("fail", "empty"):
            r = self.opfam("signin", "alex", mode=mode)
            self.assertEqual(r.returncode, 1, mode)
            self.assertIn("no session saved", r.stderr)
            self.assertEqual(os.listdir(self.dir / "sessions"), [], mode)

    def test_signin_replaces_a_symlink_instead_of_writing_through_it(self):
        (self.dir / "sessions").mkdir(parents=True)
        outside = Path(self.tmp.name) / "outside"
        outside.write_text("untouched")
        (self.dir / "sessions" / "alex").symlink_to(outside)
        self.opfam("signin", "alex")
        self.assertEqual(outside.read_text(), "untouched")
        self.assertFalse((self.dir / "sessions" / "alex").is_symlink())

    def test_loose_permissions_are_tightened(self):
        (self.dir / "sessions").mkdir(parents=True)
        os.chmod(self.dir, 0o755)
        os.chmod(self.dir / "sessions", 0o755)
        self.opfam("signin", "alex")
        self.assertEqual((self.mode(self.dir), self.mode(self.dir / "sessions")), (0o700, 0o700))

    def test_command_runs_as_the_member_with_their_session(self):
        self.opfam("signin", "alex")
        r = self.opfam("alex", "vault", "list")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "op output")
        call = self.calls()[-1]
        self.assertEqual(call["argv"][:4], ["--config", str(self.dir / "config"), "--account", "alex"])
        self.assertEqual(call["argv"][-2:], ["vault", "list"])
        self.assertEqual(call["env"].get("OP_SESSION"), TOKEN)
        self.assertNotIn(TOKEN, " ".join(call["argv"]))  # argv is visible to every local process
        self.assertEqual(call["env"].get("OP_BIOMETRIC_UNLOCK_ENABLED"), "false")
        for var in ("OP_ACCOUNT", "OP_SERVICE_ACCOUNT_TOKEN", "OP_SESSION_SOMEONE"):
            self.assertNotIn(var, call["env"])

    def test_command_without_a_session_stops(self):
        r = self.opfam("alex", "vault", "list")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Run 'opfam signin alex'", r.stderr)
        self.assertEqual(self.calls(), [])

    def test_teardown_signs_out_and_deletes_everything(self):
        self.opfam("signin", "alex")
        self.opfam("signin", "sam")
        r = self.opfam("teardown")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(self.dir.exists())
        signouts = [c for c in self.calls() if "signout" in c["argv"]]
        self.assertEqual(sorted(c["argv"][-1] for c in signouts), ["alex", "sam"])
        for c in signouts:
            self.assertEqual(c["env"].get("OP_SESSION"), TOKEN)

    def test_teardown_with_nothing_stored(self):
        r = self.opfam("teardown")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(self.dir.exists())

    def test_usage(self):
        self.assertEqual(self.opfam().returncode, 2)
        self.assertEqual(self.opfam("add", "alex").returncode, 2)


if __name__ == "__main__":
    unittest.main()
