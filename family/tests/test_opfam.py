"""Tests for opfam, run with a fake `op` on PATH. Needs zsh. Run from the repo root with ./test.sh."""

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

OPFAM = Path(__file__).resolve().parent.parent / "opfam"
SECRET_KEY = "A3-FAKE-SECRET-KEY"
REF = "op://Private/Alex 1Password/Secret Key"

# Records each call's argv and the environment variables that matter, then behaves like op as FAKE_OP_MODE says.
# `account add` writes the Secret Key into the config, as the real op does; `--signin --raw` prints a token unique
# to the member, so tests can tell members' tokens apart. Member commands need OP_SESSION_<member>.
FAKE_OP = r"""#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
keys = ("OP_BIOMETRIC_UNLOCK_ENABLED", "OP_ACCOUNT", "OP_SERVICE_ACCOUNT_TOKEN", "OP_CONNECT_HOST", "OP_CONNECT_TOKEN",
        "OP_SECRET_KEY")
env = {k: v for k, v in os.environ.items() if k in keys or k.startswith("OP_SESSION")}
with open(os.environ["FAKE_OP_LOG"], "a") as f:
    f.write(json.dumps({"argv": args, "env": env}) + "\n")
mode = os.environ.get("FAKE_OP_MODE", "ok")
config = args[args.index("--config") + 1] + "/config" if "--config" in args else None

def opt(name):
    return args[args.index(name) + 1] if name in args else ""

if args[:1] == ["read"]:
    if mode == "read-fail":
        sys.exit("[ERROR] not found")
    print(os.environ.get("FAKE_SECRET_KEY", ""), end="")
elif "add" in args:
    if mode == "fail":
        sys.exit("[ERROR] sign-in failed")
    cfg = json.load(open(config)) if os.path.exists(config) else {"accounts": []}
    cfg["accounts"].append({"shorthand": opt("--shorthand"), "email": opt("--email"), "url": opt("--address"),
                            "accountKey": os.environ.get("OP_SECRET_KEY", "")})
    json.dump(cfg, open(config, "w"))
    if mode == "add-then-fail":  # the account (and its Secret Key) is saved, then authentication fails
        sys.exit("[ERROR] sign-in failed")
    if mode == "add-no-token":
        pass
    elif "--signin" in args and "--raw" in args:
        print("token-" + opt("--shorthand"))
elif "signin" in args:
    if mode == "add-then-fail":
        sys.exit("[ERROR] sign-in failed")
    print("token-" + opt("--account"))
elif "forget" in args:
    pass
else:
    member = opt("--account")
    if os.environ.get("OP_SESSION_" + member) != "token-" + member:
        sys.exit("[ERROR] could not find session token for account " + member)
    if "signout" in args and mode == "fail-signout" and member == "sam":
        sys.exit("[ERROR] could not sign out")
    print("op output")
"""


# A fake diskutil for the RAM disk: "mounts" the volume as a folder under OPFAM_VOLUMES and, like macOS, first
# mounts it with ownership off. FAKE_DISKUTIL_MODE=no-owners makes the remount with ownership fail.
FAKE_DISKUTIL = r"""#!/usr/bin/env python3
import json, os, shutil, sys
args = sys.argv[1:]
vol = os.path.join(os.environ["OPFAM_VOLUMES"], "opfam")
state = os.environ["FAKE_DISKUTIL_STATE"]
with open(os.environ["FAKE_OP_LOG"], "a") as f:
    f.write(json.dumps({"diskutil": args}) + "\n")
owners = os.path.exists(state)
if args[:2] == ["image", "attach"]:
    print("/dev/disk9")
elif args[0] == "info":
    print("   Owners:                   " + ("Enabled" if owners else "Disabled"))
elif args[0] == "mount":
    os.makedirs(vol, mode=0o700)
    os.chmod(vol, 0o700)
    if "owners" in args and os.environ.get("FAKE_DISKUTIL_MODE") != "no-owners":
        open(state, "w").close()
elif args[0] == "eject":
    shutil.rmtree(vol, ignore_errors=True)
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
        (bin_dir / "diskutil").write_text(FAKE_DISKUTIL)
        (bin_dir / "diskutil").chmod(0o755)
        (bin_dir / "newfs_hfs").write_text("#!/bin/sh\necho \"{\\\"newfs_hfs\\\": \\\"$*\\\"}\" >> \"$FAKE_OP_LOG\"\n"
                                             "[ -z \"$FAKE_NEWFS_FAIL\" ]\n")
        (bin_dir / "newfs_hfs").chmod(0o755)
        self.volumes = root / "Volumes"
        self.volumes.mkdir()
        self.dir = root / "op-family"
        self.log = root / "op.log"
        # Everything that could make op act as someone else, each with a value opfam must clear.
        self.env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "OP_FAMILY_DIR": str(self.dir),
                    "FAKE_OP_LOG": str(self.log), "FAKE_SECRET_KEY": SECRET_KEY, "OP_ACCOUNT": "me",
                    "OP_SERVICE_ACCOUNT_TOKEN": "service-token", "OP_CONNECT_HOST": "https://connect.example.com",
                    "OP_CONNECT_TOKEN": "connect-token", "OP_SESSION_SOMEONE": "callers-own-session",
                    "OPFAM_VOLUMES": str(self.volumes), "FAKE_DISKUTIL_STATE": str(root / "owners-on")}

    def tearDown(self):
        self.tmp.cleanup()

    def opfam(self, *args, mode="ok"):
        return subprocess.run(["zsh", "-f", str(OPFAM), *args], env={**self.env, "FAKE_OP_MODE": mode},
                              stdin=subprocess.DEVNULL, capture_output=True, text=True)

    def signin(self, member, mode="ok"):
        return self.opfam("signin", member, f"{member}@example.com", REF, mode=mode)

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def op_calls(self):
        return [c for c in self.calls() if "argv" in c]

    def mode(self, path):
        return stat.S_IMODE(os.lstat(path).st_mode)

    def config_text(self):
        return (self.dir / "config" / "config").read_text()

    def test_signin_reads_the_key_from_your_1password_and_leaves_it_off_disk(self):
        r = self.signin("alex")
        self.assertEqual(r.returncode, 0, r.stderr)
        read, forget, add = self.calls()
        self.assertEqual(read["argv"], ["read", "--no-newline", "--", REF])
        self.assertNotIn("OP_BIOMETRIC_UNLOCK_ENABLED", read["env"])  # your own op setup, with Touch ID
        self.assertEqual(read["env"].get("OP_ACCOUNT"), "me")  # your OP_ACCOUNT picks which of your accounts
        self.assertIn("forget", forget["argv"])
        self.assertEqual(add["argv"], ["--config", str(self.dir / "config"), "account", "add", "--address",
                                       "my.1password.com", "--email", "alex@example.com", "--shorthand", "alex",
                                       "--signin", "--raw"])
        self.assertEqual(add["env"].get("OP_SECRET_KEY"), SECRET_KEY)
        self.assertNotIn("OP_ACCOUNT", add["env"])
        self.assertNotIn(SECRET_KEY, self.config_text())  # op wrote it there; signin removed it
        self.assertIn('"shorthand": "alex"', self.config_text())
        self.assertNotIn(SECRET_KEY, r.stdout + r.stderr)
        self.assertNotIn(token("alex"), r.stdout + r.stderr)
        token_file = self.dir / "sessions" / "alex"
        self.assertEqual(token_file.read_text().strip(), token("alex"))
        self.assertEqual((self.mode(token_file), self.mode(self.dir / "sessions")), (0o600, 0o700))

    def test_signin_falls_back_to_a_separate_signin_when_add_prints_no_token(self):
        r = self.signin("alex", mode="add-no-token")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.calls()[-1]["argv"][-4:], ["signin", "--account", "alex", "--raw"])
        self.assertEqual((self.dir / "sessions" / "alex").read_text().strip(), token("alex"))
        self.assertNotIn(SECRET_KEY, self.config_text())

    def test_secret_key_is_removed_when_signin_fails_after_op_saved_it(self):
        r = self.signin("alex", mode="add-then-fail")
        self.assertEqual(r.returncode, 1)
        self.assertIn(SECRET_KEY, json.dumps([c["env"] for c in self.calls()]), "op was given the key")
        self.assertNotIn(SECRET_KEY, self.config_text())
        self.assertNotIn(SECRET_KEY, r.stdout + r.stderr)
        self.assertEqual(os.listdir(self.dir / "sessions"), [])

    def test_failed_signin_saves_nothing(self):
        r = self.signin("alex", mode="fail")
        self.assertEqual(r.returncode, 1)
        self.assertIn("no session saved", r.stderr)
        self.assertEqual(os.listdir(self.dir / "sessions"), [])

    def test_signin_stops_when_the_secret_key_cannot_be_read(self):
        for mode, env in (("read-fail", {}), ("ok", {"FAKE_SECRET_KEY": ""})):
            self.env.update(env)
            r = self.signin("alex", mode=mode)
            self.assertEqual(r.returncode, 1, mode)
            self.assertEqual([c["argv"][0] for c in self.calls()], ["read"], mode)
            self.assertFalse(self.dir.exists(), mode)
            self.log.unlink()

    def test_signin_replaces_a_symlink_instead_of_writing_through_it(self):
        (self.dir / "sessions").mkdir(parents=True)
        outside = Path(self.tmp.name) / "outside"
        outside.write_text("untouched")
        (self.dir / "sessions" / "alex").symlink_to(outside)
        self.signin("alex")
        self.assertEqual(outside.read_text(), "untouched")
        self.assertFalse((self.dir / "sessions" / "alex").is_symlink())

    def test_loose_permissions_are_tightened(self):
        (self.dir / "sessions").mkdir(parents=True)
        os.chmod(self.dir, 0o755)
        os.chmod(self.dir / "sessions", 0o755)
        self.signin("alex")
        self.assertEqual((self.mode(self.dir), self.mode(self.dir / "sessions")), (0o700, 0o700))

    def test_command_runs_as_the_member_with_their_session(self):
        self.signin("alex")
        self.signin("sam")
        r = self.opfam("alex", "vault", "list")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "op output")
        call = self.calls()[-1]
        self.assertEqual(call["argv"], ["--config", str(self.dir / "config"), "--account", "alex", "vault", "list"])
        # The member's own token, in the environment only: argv is visible to every local process.
        self.assertEqual(call["env"], {"OP_BIOMETRIC_UNLOCK_ENABLED": "false", "OP_SESSION_alex": token("alex")})

    def test_command_without_a_session_stops(self):
        r = self.opfam("alex", "vault", "list")
        self.assertEqual(r.returncode, 1)
        self.assertIn("No session for alex", r.stderr)
        self.assertEqual(self.calls(), [])

    def test_member_names_must_be_safe_variable_names(self):
        for bad in ("al-ex", "a b", "x;y"):
            self.assertEqual(self.opfam(bad, "vault", "list").returncode, 2, bad)
            self.assertEqual(self.opfam("signin", bad, "a@example.com", REF).returncode, 2, bad)
        self.assertEqual(self.calls(), [])

    def test_runs_when_no_session_variables_are_set(self):
        self.env = {k: v for k, v in self.env.items() if not k.startswith("OP_SESSION")}
        r = self.signin("alex")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Signing in as alex", r.stderr)

    def test_teardown_signs_each_member_out_and_deletes_everything(self):
        self.signin("alex")
        self.signin("sam")
        r = self.opfam("teardown")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(self.dir.exists())
        signouts = {c["argv"][-2]: c["env"] for c in self.calls() if c["argv"][-1] == "signout"}
        self.assertEqual(signouts, {"alex": {"OP_BIOMETRIC_UNLOCK_ENABLED": "false", "OP_SESSION_alex": token("alex")},
                                    "sam": {"OP_BIOMETRIC_UNLOCK_ENABLED": "false", "OP_SESSION_sam": token("sam")}})

    def test_teardown_reports_a_failed_signout_and_still_deletes_the_secrets(self):
        self.signin("alex")
        self.signin("sam")
        r = self.opfam("teardown", mode="fail-signout")
        self.assertEqual(r.returncode, 1)
        self.assertIn("could not sign out: sam", r.stderr)
        self.assertNotIn("Signed everyone out", r.stderr)
        self.assertFalse(self.dir.exists())

    def test_teardown_deletes_only_what_opfam_created(self):
        self.signin("alex")
        (self.dir / "notes.txt").write_text("not opfam's")
        r = self.opfam("teardown")
        self.assertEqual(r.returncode, 1)
        self.assertIn("notes.txt", r.stderr)
        self.assertEqual(os.listdir(self.dir), ["notes.txt"])

    def test_teardown_reports_a_folder_left_in_sessions_instead_of_stopping(self):
        self.signin("alex")
        (self.dir / "sessions" / "stray").mkdir()
        r = self.opfam("teardown")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Left", r.stderr)
        self.assertIn("stray", r.stderr)
        self.assertFalse((self.dir / "sessions" / "alex").exists(), "the token file is still deleted")
        self.assertFalse((self.dir / "config" / "config").exists())

    def test_teardown_refuses_a_folder_opfam_did_not_create(self):
        (self.dir / "config").mkdir(parents=True)
        (self.dir / "config" / "config").write_text("someone else's")
        r = self.opfam("teardown")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Refusing", r.stderr)
        self.assertEqual((self.dir / "config" / "config").read_text(), "someone else's")

    def test_teardown_with_nothing_stored(self):
        r = self.opfam("teardown")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(self.dir.exists())

    def use_ramdisk(self):
        del self.env["OP_FAMILY_DIR"]
        self.dir = self.volumes / "opfam"

    def diskutil_calls(self):
        return [c["diskutil"] for c in self.calls() if "diskutil" in c]

    @unittest.skipUnless(sys.platform == "darwin", "the RAM disk is macOS only")
    def test_ramdisk_is_created_with_ownership_on_and_used_for_the_session(self):
        self.use_ramdisk()
        r = self.signin("alex")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([c[0] for c in self.diskutil_calls()], ["image", "mount", "info"])
        self.assertIn("ram://16384", self.diskutil_calls()[0])
        self.assertEqual(self.diskutil_calls()[1], ["mount", "-mountOptions", "owners", "/dev/disk9"])
        newfs = [c["newfs_hfs"] for c in self.calls() if "newfs_hfs" in c]
        self.assertEqual(newfs, [f"-U {os.getuid()} -G {os.getgid()} -M 700 -v opfam /dev/disk9"])
        self.assertEqual(self.mode(self.dir), 0o700)
        self.assertTrue((self.dir / ".metadata_never_index").exists())
        self.assertEqual((self.dir / "sessions" / "alex").read_text().strip(), token("alex"))
        self.assertNotIn(SECRET_KEY, self.config_text())
        self.assertEqual(self.opfam("alex", "vault", "list").stdout.strip(), "op output")
        self.signin("sam")
        self.assertEqual(len(self.diskutil_calls()), 3)  # the second signin reuses the mounted disk

    @unittest.skipUnless(sys.platform == "darwin", "the RAM disk is macOS only")
    def test_ramdisk_without_ownership_stores_nothing(self):
        self.use_ramdisk()
        self.env["FAKE_DISKUTIL_MODE"] = "no-owners"
        r = self.signin("alex")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Could not make the RAM disk private", r.stderr)
        self.assertEqual(self.diskutil_calls()[-1][0], "eject")
        self.assertFalse(self.dir.exists())
        self.assertNotIn("add", [a for c in self.calls() if "argv" in c for a in c["argv"]])

    @unittest.skipUnless(sys.platform == "darwin", "the RAM disk is macOS only")
    def test_ramdisk_that_cannot_be_formatted_is_ejected(self):
        self.use_ramdisk()
        self.env["FAKE_NEWFS_FAIL"] = "1"
        r = self.signin("alex")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Could not format or mount the RAM disk", r.stderr)
        self.assertEqual(self.diskutil_calls()[-1][0], "eject")
        self.assertNotIn("add", [a for c in self.calls() if "argv" in c for a in c["argv"]])

    @unittest.skipUnless(sys.platform == "darwin", "the RAM disk is macOS only")
    def test_teardown_ejects_the_ramdisk(self):
        self.use_ramdisk()
        self.signin("alex")
        r = self.opfam("teardown")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.diskutil_calls()[-1], ["eject", str(self.dir)])
        self.assertFalse(self.dir.exists())
        self.assertIn("alex", [c["argv"][-2] for c in self.calls() if c.get("argv", [""])[-1] == "signout"])

    @unittest.skipUnless(sys.platform == "darwin", "the RAM disk is macOS only")
    def test_an_existing_volume_named_opfam_is_left_alone(self):
        self.use_ramdisk()
        self.dir.mkdir()
        (self.dir / "theirs.txt").write_text("not opfam's")
        self.assertEqual(self.signin("alex").returncode, 1)
        self.assertEqual(self.opfam("teardown").returncode, 1)
        self.assertEqual(os.listdir(self.dir), ["theirs.txt"])
        self.assertEqual(self.diskutil_calls(), [])

    def test_usage(self):
        self.assertEqual(self.opfam().returncode, 2)
        self.assertEqual(self.opfam("signin", "alex", "alex@example.com").returncode, 2)


if __name__ == "__main__":
    unittest.main()
