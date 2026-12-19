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

# Records each call's argv and the environment variables that matter, then behaves as FAKE_OP_MODE says.
# `signin --account <member>` prints a token unique to the member, so tests can tell members' tokens apart.
FAKE_OP = r"""#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
keys = ("OP_BIOMETRIC_UNLOCK_ENABLED", "OP_ACCOUNT", "OP_SERVICE_ACCOUNT_TOKEN", "OP_CONNECT_HOST", "OP_CONNECT_TOKEN",
        "OP_SECRET_KEY")
env = {k: v for k, v in os.environ.items() if k in keys or k.startswith("OP_SESSION")}
with open(os.environ["FAKE_OP_LOG"], "a") as f:
    f.write(json.dumps({"argv": args, "env": env}) + "\n")
mode = os.environ.get("FAKE_OP_MODE", "ok")
member = args[args.index("--account") + 1] if "--account" in args else ""
if args[:1] == ["read"]:
    if mode == "read-fail":
        sys.exit("[ERROR] not found")
    print("A3-FAKE-SECRET-KEY", end="")
elif "signin" in args:
    if mode == "fail":
        sys.exit("[ERROR] sign-in failed")
    if mode != "empty":
        print(f"token-{member}")
elif "signout" in args:
    if mode == "fail-signout" and member == "sam":
        sys.exit("[ERROR] could not sign out")
else:
    print("op output")
"""


def token(member):
    return f"token-{member}"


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
        # Everything that could make op act as someone else, each with a value opfam must clear.
        self.env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "OP_FAMILY_DIR": str(self.dir),
                    "FAKE_OP_LOG": str(self.log), "OP_ACCOUNT": "me", "OP_SERVICE_ACCOUNT_TOKEN": "service-token",
                    "OP_CONNECT_HOST": "https://connect.example.com", "OP_CONNECT_TOKEN": "connect-token",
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
        token_file = self.dir / "sessions" / "alex"
        self.assertEqual(token_file.read_text().strip(), token("alex"))
        self.assertEqual(self.mode(token_file), 0o600)
        self.assertEqual(self.mode(self.dir / "sessions"), 0o700)
        self.assertNotIn(token("alex"), r.stdout + r.stderr)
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
        self.opfam("signin", "sam")
        r = self.opfam("alex", "vault", "list")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "op output")
        call = self.calls()[-1]
        self.assertEqual(call["argv"], ["--config", str(self.dir / "config"), "--account", "alex", "vault", "list"])
        # The member's own token, in the environment only: argv is visible to every local process.
        self.assertEqual(call["env"], {"OP_BIOMETRIC_UNLOCK_ENABLED": "false", "OP_SESSION": token("alex")})

    def test_command_without_a_session_stops(self):
        r = self.opfam("alex", "vault", "list")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Run 'opfam signin alex'", r.stderr)
        self.assertEqual(self.calls(), [])

    def test_teardown_signs_each_member_out_and_deletes_everything(self):
        self.opfam("signin", "alex")
        self.opfam("signin", "sam")
        r = self.opfam("teardown")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(self.dir.exists())
        signouts = {c["argv"][-1]: c["env"].get("OP_SESSION") for c in self.calls() if "signout" in c["argv"]}
        self.assertEqual(signouts, {"alex": token("alex"), "sam": token("sam")})

    def test_teardown_reports_a_failed_signout_and_still_deletes_the_secrets(self):
        self.opfam("signin", "alex")
        self.opfam("signin", "sam")
        r = self.opfam("teardown", mode="fail-signout")
        self.assertEqual(r.returncode, 1)
        self.assertIn("could not sign out: sam", r.stderr)
        self.assertNotIn("Signed everyone out", r.stderr)
        self.assertFalse(self.dir.exists())

    def test_teardown_deletes_only_what_opfam_created(self):
        self.opfam("signin", "alex")
        (self.dir / "config" / "config").write_text("{}")
        (self.dir / "notes.txt").write_text("not opfam's")
        r = self.opfam("teardown")
        self.assertEqual(r.returncode, 1)
        self.assertIn("notes.txt", r.stderr)
        self.assertEqual(os.listdir(self.dir), ["notes.txt"])

    def test_teardown_refuses_a_folder_opfam_did_not_create(self):
        self.dir.mkdir()
        (self.dir / "config").mkdir()
        (self.dir / "config" / "config").write_text("someone else's")
        r = self.opfam("teardown")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Refusing", r.stderr)
        self.assertEqual((self.dir / "config" / "config").read_text(), "someone else's")

    def test_add_reads_the_secret_key_from_your_own_1password(self):
        r = self.opfam("add", "alex", "alex@example.com", "op://Private/Alex 1Password/Secret Key")
        self.assertEqual(r.returncode, 0, r.stderr)
        read, add = self.calls()
        self.assertEqual(read["argv"], ["read", "--no-newline", "--", "op://Private/Alex 1Password/Secret Key"])
        self.assertNotIn("OP_BIOMETRIC_UNLOCK_ENABLED", read["env"])  # your own op setup, with Touch ID
        self.assertEqual(read["env"].get("OP_ACCOUNT"), "me")  # your OP_ACCOUNT picks which of your accounts
        self.assertNotIn("OP_ACCOUNT", add["env"])
        self.assertEqual(add["argv"], ["--config", str(self.dir / "config"), "account", "add", "--address",
                                       "my.1password.com", "--email", "alex@example.com", "--shorthand", "alex"])
        self.assertEqual(add["env"].get("OP_SECRET_KEY"), "A3-FAKE-SECRET-KEY")
        self.assertNotIn("A3-FAKE-SECRET-KEY", r.stdout + r.stderr)

    def test_add_stops_when_the_secret_key_cannot_be_read(self):
        r = self.opfam("add", "alex", "alex@example.com", "op://Private/missing/Secret Key", mode="read-fail")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Could not read", r.stderr)
        self.assertEqual([c["argv"][0] for c in self.calls()], ["read"])
        self.assertFalse(self.dir.exists())

    def test_teardown_with_nothing_stored(self):
        r = self.opfam("teardown")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(self.dir.exists())

    def test_runs_when_no_session_variables_are_set(self):
        self.env = {k: v for k, v in self.env.items() if not k.startswith("OP_SESSION")}
        r = self.opfam("signin", "alex")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Signing in as alex", r.stderr)

    def test_usage(self):
        self.assertEqual(self.opfam().returncode, 2)
        self.assertEqual(self.opfam("add", "alex", "alex@example.com").returncode, 2)


if __name__ == "__main__":
    unittest.main()
