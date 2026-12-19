"""Tests for lpa2op.py. `op` is replaced by a fake, so no 1Password account is needed.

Run from the repo root with ./test.sh (the Aegis tests need `cryptography`).
"""

import base64
import csv
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import lpa2op  # noqa: E402

# One distinct secret per code, so a swapped or truncated secret shows up.
SECRET_GH = "JBSWY3DPEHPK3PXP"
SECRET_EX = "KRSXG5CTMVRXEZLU"
SECRET_NOWHERE = "MFRGGZDFMZTWQ2LK"
SECRET_TWICE = "GEZDGNBVGY3TQOJQ"
SECRETS = [SECRET_GH, SECRET_EX, SECRET_NOWHERE, SECRET_TWICE]
ACCOUNT = "my.1password.com"

EXPORT = {
    "version": 3,
    "accounts": [
        {"accountID": "a1", "issuerName": "GitHub", "originalIssuerName": "GitHub", "userName": "octo",
         "originalUserName": "octo", "secret": "JBSW Y3DP EHPK 3PXP", "timeStep": 30, "digits": 6, "algorithm": "SHA1"},
        {"accountID": "a2", "issuerName": "Example", "userName": "me@example.com", "secret": SECRET_EX,
         "timeStep": 30, "digits": 6, "algorithm": "SHA1"},
        {"accountID": "a3", "issuerName": "Nowhere Inc", "userName": "", "secret": SECRET_NOWHERE,
         "timeStep": 60, "digits": 8, "algorithm": "SHA256"},
        {"accountID": "a4", "issuerName": "Twice", "userName": "", "secret": SECRET_TWICE,
         "timeStep": 30, "digits": 6, "algorithm": "SHA1"},
    ],
}

GH_FIELD = ("one-time password[otp]=otpauth://totp/GitHub:octo"
            f"?secret={SECRET_GH}&algorithm=SHA1&digits=6&period=30&issuer=GitHub")
NOWHERE_FIELD = ("one-time password[otp]=otpauth://totp/Nowhere%20Inc"
                 f"?secret={SECRET_NOWHERE}&algorithm=SHA256&digits=8&period=60&issuer=Nowhere%20Inc")
NOWHERE_CREATE = ["op", "item", "create", "--category", "login", "--vault", "Private", "--title", "Nowhere Inc",
                  "--tags", "LastPass Authenticator", NOWHERE_FIELD, "--account", ACCOUNT]

ITEMS = [
    {"id": "gh", "title": "github.com", "vault": {"name": "Private"}, "urls": [{"href": "https://github.com"}],
     "additional_information": "octo"},
    {"id": "gh-test", "title": "Test account on github.com", "vault": {"name": "Private"},
     "urls": [{"href": "https://github.com/login"}], "additional_information": "other"},
    {"id": "ex", "title": "Example login", "vault": {"name": "Shared"}, "urls": [{"href": "https://www.example.com/"}],
     "additional_information": "me@example.com"},
    {"id": "tw1", "title": "Twice A", "vault": {"name": "Private"}, "urls": [{"href": "https://a.twice.com"}],
     "additional_information": ""},
    {"id": "tw2", "title": "Twice B", "vault": {"name": "Private"}, "urls": [{"href": "https://b.twice.com"}],
     "additional_information": ""},
]


class FakeOp:
    """Stands in for subprocess.run when the command is `op`.

    existing_otp: item IDs that already have a one-time password.
    unreadable: item IDs whose `op item get` fails.
    fail_writes: make every `item edit` and `item create` fail, echoing the command line in the error,
    as a worst case for leaking the secret it carried.
    """

    def __init__(self, items, existing_otp=(), unreadable=(), fail_writes=False, interrupt_after=None):
        self.items = items
        self.existing_otp = set(existing_otp)
        self.unreadable = set(unreadable)
        self.fail_writes = fail_writes
        self.interrupt_after = interrupt_after  # raise KeyboardInterrupt on the write after this many
        self.calls = []

    def __call__(self, argv, stdin=None, capture_output=True, text=True):
        assert argv[0] == "op"
        assert stdin is subprocess.DEVNULL, "op must not inherit stdin: item edit reads it as a template"
        self.calls.append(argv)
        args = argv[1:]
        if args[:2] == ["item", "list"]:
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(self.items), stderr="")
        if args[:2] == ["item", "get"]:
            if args[2] in self.unreadable:
                return subprocess.CompletedProcess(argv, 1, stdout="", stderr="[ERROR] item not found")
            fields = [{"type": "OTP", "value": "x"}] if args[2] in self.existing_otp else [{"type": "STRING"}]
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps({"id": args[2], "fields": fields}), stderr="")
        if self.interrupt_after is not None and len(self.writes()) > self.interrupt_after:
            raise KeyboardInterrupt
        if self.fail_writes:
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="[ERROR] could not save: " + " ".join(argv))
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    def writes(self):
        return [c for c in self.calls if c[1:3] in (["item", "edit"], ["item", "create"])]


class Lpa2opTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.export = os.path.join(self.dir.name, "export.json")
        self.plan = os.path.join(self.dir.name, "plan.csv")
        with open(self.export, "w") as f:
            json.dump(EXPORT, f)

    def tearDown(self):
        self.dir.cleanup()

    def run_cmd(self, fake, *argv, answer=None):
        """Run main() and return (stdout + stderr, exit code or None)."""
        out = io.StringIO()
        code = None
        with mock.patch.object(lpa2op.subprocess, "run", fake), mock.patch.object(sys, "argv", ["lpa2op.py", *argv]), \
                mock.patch("builtins.input", lambda prompt="": answer), redirect_stdout(out), redirect_stderr(out):
            try:
                lpa2op.main()
            except SystemExit as e:
                code = e.code
        return out.getvalue(), code

    def read_plan(self):
        with open(self.plan, newline="") as f:
            return {r["account_id"]: r for r in csv.DictReader(f)}

    def write_rows(self, rows):
        with open(self.plan, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=lpa2op.PLAN_FIELDS)
            w.writeheader()
            w.writerows(rows)

    def assert_no_secret(self, text):
        for s in SECRETS:
            self.assertNotIn(s, text)

    def test_otpauth_uri(self):
        codes = lpa2op.load_export(self.export)
        self.assertEqual(lpa2op.otpauth_uri(codes[0]), GH_FIELD.split("=", 1)[1])
        self.assertEqual(lpa2op.otpauth_uri(codes[2]), NOWHERE_FIELD.split("=", 1)[1])

    def test_rejects_unexpected_format(self):
        with open(self.export, "w") as f:
            json.dump({"something": []}, f)
        with self.assertRaises(SystemExit):
            lpa2op.load_export(self.export)

    def test_plan_matches_and_has_no_secrets(self):
        out, code = self.run_cmd(FakeOp(ITEMS), "plan", self.export, self.plan)
        self.assertIsNone(code)
        rows = self.read_plan()
        self.assertEqual((rows["a1"]["action"], rows["a1"]["item_id"]), ("add", "gh"))
        self.assertEqual((rows["a2"]["action"], rows["a2"]["item_id"]), ("add", "ex"))
        self.assertEqual(rows["a3"]["action"], "create")
        self.assertEqual(rows["a4"]["action"], "skip")
        self.assertIn("several matches", rows["a4"]["note"])
        self.assert_no_secret(Path(self.plan).read_text() + out)

    def test_apply_writes_each_code_to_its_login(self):
        self.run_cmd(FakeOp(ITEMS), "plan", self.export, self.plan)
        fake = FakeOp(ITEMS, existing_otp={"ex"})
        out, code = self.run_cmd(fake, "apply", self.export, self.plan, "--yes")
        self.assertIsNone(code)
        self.assertEqual(fake.writes(), [
            ["op", "item", "edit", "gh", GH_FIELD, "--account", ACCOUNT],
            NOWHERE_CREATE,
        ])
        self.assertIn("already has a one-time password", out)
        self.assert_no_secret(out)
        self.assertEqual({k: r["action"] for k, r in self.read_plan().items()},
                         {"a1": "done", "a2": "add", "a3": "done", "a4": "skip"})

    def test_rerun_writes_nothing_twice(self):
        self.run_cmd(FakeOp(ITEMS), "plan", self.export, self.plan)
        self.run_cmd(FakeOp(ITEMS, existing_otp={"ex"}), "apply", self.export, self.plan, "--yes")
        fake = FakeOp(ITEMS, existing_otp={"ex"})
        self.run_cmd(fake, "apply", self.export, self.plan, "--yes")
        self.assertEqual(fake.writes(), [])

    def test_interrupted_run_keeps_finished_rows_done(self):
        self.run_cmd(FakeOp(ITEMS), "plan", self.export, self.plan)
        with self.assertRaises(KeyboardInterrupt):
            self.run_cmd(FakeOp(ITEMS, existing_otp={"ex"}, interrupt_after=1), "apply", self.export, self.plan, "--yes")
        self.assertEqual({k: r["action"] for k, r in self.read_plan().items()},
                         {"a1": "done", "a2": "add", "a3": "create", "a4": "skip"})
        fake = FakeOp(ITEMS, existing_otp={"ex"})
        self.run_cmd(fake, "apply", self.export, self.plan, "--yes")
        self.assertEqual(fake.writes(), [NOWHERE_CREATE])

    def test_only_applies_one_row_and_marks_it_in_the_real_plan(self):
        self.run_cmd(FakeOp(ITEMS), "plan", self.export, self.plan)
        fake = FakeOp(ITEMS)
        self.run_cmd(fake, "apply", self.export, self.plan, "--yes", "--only", "a3")
        self.assertEqual(fake.writes(), [NOWHERE_CREATE])
        fake = FakeOp(ITEMS, existing_otp={"ex"})
        self.run_cmd(fake, "apply", self.export, self.plan, "--yes")
        self.assertEqual([c[2] for c in fake.writes()], ["edit"])  # the create is not repeated

    def test_only_refuses_an_unknown_row(self):
        self.run_cmd(FakeOp(ITEMS), "plan", self.export, self.plan)
        fake = FakeOp(ITEMS)
        out, code = self.run_cmd(fake, "apply", self.export, self.plan, "--yes", "--only", "a4")
        self.assertIn("a4", str(code))
        self.assertEqual(fake.writes(), [])

    def test_plan_file_is_private_even_if_it_existed(self):
        Path(self.plan).write_text("old")
        os.chmod(self.plan, 0o644)
        self.run_cmd(FakeOp(ITEMS), "plan", self.export, self.plan)
        self.assertEqual(os.stat(self.plan).st_mode & 0o777, 0o600)
        self.assertEqual(sorted(os.listdir(self.dir.name)), ["export.json", "plan.csv"])  # no temporary file left

    def test_failed_plan_save_keeps_the_old_plan_and_leaves_no_temporary_file(self):
        Path(self.plan).write_text("reviewed plan")
        with mock.patch.object(lpa2op.os, "replace", side_effect=OSError("disk full")), self.assertRaises(OSError):
            lpa2op.write_plan(self.plan, [{"account_id": "a1", "action": "done"}])
        self.assertEqual(Path(self.plan).read_text(), "reviewed plan")
        self.assertEqual(sorted(os.listdir(self.dir.name)), ["export.json", "plan.csv"])

    def test_apply_uses_per_row_account(self):
        self.run_cmd(FakeOp(ITEMS), "plan", self.export, self.plan)
        rows = self.read_plan()
        rows["a2"]["account"] = "work.1password.com"
        self.write_rows(rows.values())
        fake = FakeOp(ITEMS)
        self.run_cmd(fake, "apply", self.export, self.plan, "--yes")
        self.assertEqual([(c[2], c[-1]) for c in fake.writes()],
                         [("edit", ACCOUNT), ("edit", "work.1password.com"), ("create", ACCOUNT)])
        self.assertEqual(fake.writes()[1][3], "ex")

    def test_answering_no_changes_nothing(self):
        self.run_cmd(FakeOp(ITEMS), "plan", self.export, self.plan)
        before = Path(self.plan).read_text()
        fake = FakeOp(ITEMS)
        out, code = self.run_cmd(fake, "apply", self.export, self.plan, answer="no")
        self.assertIn("nothing changed", str(code))
        self.assertEqual(fake.writes(), [])
        self.assertEqual(Path(self.plan).read_text(), before)

    def test_failed_writes_hide_the_secret_and_exit_nonzero(self):
        self.run_cmd(FakeOp(ITEMS), "plan", self.export, self.plan)
        fake = FakeOp(ITEMS, fail_writes=True)
        out, code = self.run_cmd(fake, "apply", self.export, self.plan, "--yes")
        self.assertEqual(code, 1)
        self.assertEqual(out.count("FAIL"), 3)
        self.assert_no_secret(out)
        self.assertEqual(self.read_plan()["a3"]["action"], "create")  # still to do on the next run

    def test_unreadable_login_is_not_edited(self):
        self.run_cmd(FakeOp(ITEMS), "plan", self.export, self.plan)
        fake = FakeOp(ITEMS, unreadable={"gh"})
        out, code = self.run_cmd(fake, "apply", self.export, self.plan, "--yes")
        self.assertEqual(code, 1)
        self.assertNotIn("gh", [c[3] for c in fake.writes() if c[2] == "edit"])
        self.assertIn("could not read item gh", out)

    def test_apply_refuses_unknown_action(self):
        self.run_cmd(FakeOp(ITEMS), "plan", self.export, self.plan)
        rows = self.read_plan()
        rows["a3"]["action"] = "craete"
        self.write_rows(rows.values())
        fake = FakeOp(ITEMS)
        out, code = self.run_cmd(fake, "apply", self.export, self.plan, "--yes")
        self.assertIn("craete", str(code))
        self.assertEqual(fake.writes(), [])

    def test_apply_refuses_two_codes_on_one_login(self):
        self.run_cmd(FakeOp(ITEMS), "plan", self.export, self.plan)
        rows = self.read_plan()
        rows["a2"]["item_id"] = "gh"
        self.write_rows(rows.values())
        fake = FakeOp(ITEMS)
        out, code = self.run_cmd(fake, "apply", self.export, self.plan, "--yes")
        self.assertIn("same login", str(code))
        self.assertEqual(fake.writes(), [])

    def test_apply_refuses_add_without_item(self):
        self.run_cmd(FakeOp(ITEMS), "plan", self.export, self.plan)
        rows = self.read_plan()
        rows["a4"]["action"] = "add"  # several-matches row, item_id still empty
        self.write_rows(rows.values())
        fake = FakeOp(ITEMS)
        out, code = self.run_cmd(fake, "apply", self.export, self.plan, "--yes")
        self.assertIn("without item_id", str(code))
        self.assertEqual(fake.writes(), [])


AEGIS_PASSWORD = "correct horse battery"

AEGIS_ENTRIES = [
    {"type": "totp", "uuid": "u-gh", "name": "GitHub: octo", "issuer": "GitHub", "note": "", "favorite": False,
     "icon": None, "info": {"secret": SECRET_GH, "algo": "SHA1", "digits": 6, "period": 30}, "groups": []},
    {"type": "totp", "uuid": "u-nowhere", "name": "", "issuer": "Nowhere Inc", "note": "", "favorite": False,
     "icon": None, "info": {"secret": SECRET_NOWHERE, "algo": "SHA1", "digits": 7, "period": 10}, "groups": []},
]


def make_aegis(entries, password=AEGIS_PASSWORD, n=1024):
    """Build a password-protected Aegis vault as described in Aegis docs/vault.md, from fixed key material."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    db = {"version": 3, "entries": entries, "groups": [], "icons_optimized": True}
    master, salt, slot_nonce, db_nonce = bytes(range(32)), bytes(range(32, 64)), b"slot-nonce12", b"db-nonce-123"
    key = hashlib.scrypt(password.encode(), salt=salt, n=n, r=8, p=1, dklen=32)
    wrapped = AESGCM(key).encrypt(slot_nonce, master, None)
    sealed = AESGCM(master).encrypt(db_nonce, json.dumps(db).encode(), None)
    slot = {"type": 1, "uuid": "slot", "key": wrapped[:-16].hex(),
            "key_params": {"nonce": slot_nonce.hex(), "tag": wrapped[-16:].hex()},
            "n": n, "r": 8, "p": 1, "salt": salt.hex(), "repaired": True, "is_backup": False}
    return {"version": 1, "header": {"slots": [slot], "params": {"nonce": db_nonce.hex(), "tag": sealed[-16:].hex()}},
            "db": base64.b64encode(sealed[:-16]).decode()}


class AegisTest(unittest.TestCase):
    real_ask_password = staticmethod(lpa2op.ask_password)

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.export = os.path.join(self.dir.name, "authy.json")
        self.plan = os.path.join(self.dir.name, "plan.csv")
        with open(self.export, "w") as f:
            json.dump(make_aegis(AEGIS_ENTRIES), f)
        self.prompts = []
        patcher = mock.patch.object(lpa2op, "ask_password", lambda p: self.prompts.append(p) or self.password)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.password = AEGIS_PASSWORD

    def tearDown(self):
        self.dir.cleanup()

    run_cmd = Lpa2opTest.run_cmd
    read_plan = Lpa2opTest.read_plan

    def test_load_decrypts_and_maps_fields(self):
        codes = lpa2op.load_export(self.export)
        self.assertEqual(len(self.prompts), 1)
        self.assertEqual([c["account_id"] for c in codes], ["u-gh", "u-nowhere"])
        self.assertEqual((codes[0]["issuer"], codes[0]["username"], codes[0]["source"]), ("GitHub", "octo", "Authy"))
        self.assertEqual(lpa2op.otpauth_uri(codes[0]), GH_FIELD.split("=", 1)[1])
        self.assertEqual(lpa2op.otpauth_uri(codes[1]),
                         f"otpauth://totp/Nowhere%20Inc?secret={SECRET_NOWHERE}&algorithm=SHA1&digits=7&period=10"
                         "&issuer=Nowhere%20Inc")

    def test_split_label_handles_authy_names(self):
        cases = {
            ("Heroku: alice", "Heroku"): ("Heroku", "alice"),
            ("Coinbase: me@example.com", "Coinbase"): ("Coinbase", "me@example.com"),
            ("Robinhood", ""): ("Robinhood", ""),
            ("Acme: me@example.com", ""): ("Acme", "me@example.com"),
            ("BambooHR", "corp.bamboohr.com"): ("corp.bamboohr.com", ""),
            ("me@example.com", "Example"): ("Example", "me@example.com"),
        }
        for (name, issuer), want in cases.items():
            self.assertEqual(lpa2op.split_label(name, issuer), want, (name, issuer))

    def test_wrong_password_stops(self):
        self.password = "wrong"
        with self.assertRaises(SystemExit) as cm:
            lpa2op.load_export(self.export)
        self.assertIn("wrong password", str(cm.exception))

    def test_unencrypted_vault_needs_no_password(self):
        with open(self.export, "w") as f:
            json.dump({"version": 1, "header": {"slots": None, "params": None},
                       "db": {"version": 3, "entries": AEGIS_ENTRIES}}, f)
        self.assertEqual(len(lpa2op.load_export(self.export)), 2)
        self.assertEqual(self.prompts, [])

    def test_skips_non_totp_entries(self):
        with open(self.export, "w") as f:
            json.dump(make_aegis([{**AEGIS_ENTRIES[0], "type": "hotp"}, AEGIS_ENTRIES[1]]), f)
        out = io.StringIO()
        with redirect_stdout(out):
            codes = lpa2op.load_export(self.export)
        self.assertEqual([c["account_id"] for c in codes], ["u-nowhere"])
        self.assertIn("Skipped 1 entries that are not TOTP codes", out.getvalue())

    def test_password_prompt_refuses_to_echo(self):
        def echoing_getpass(prompt):
            import warnings
            warnings.warn("Can not control echo on the terminal.", lpa2op.getpass.GetPassWarning)
            return AEGIS_PASSWORD
        with mock.patch.object(lpa2op.getpass, "getpass", echoing_getpass), self.assertRaises(SystemExit) as cm:
            AegisTest.real_ask_password("Password: ")
        self.assertIn("without echoing", str(cm.exception))

    def test_plan_and_apply_from_aegis(self):
        out, _ = self.run_cmd(FakeOp(ITEMS), "plan", self.export, self.plan)
        rows = self.read_plan()
        self.assertEqual((rows["u-gh"]["action"], rows["u-gh"]["item_id"]), ("add", "gh"))
        self.assertEqual(rows["u-nowhere"]["action"], "create")
        self.assertNotIn(SECRET_GH, Path(self.plan).read_text() + out)

        fake = FakeOp(ITEMS)
        out, code = self.run_cmd(fake, "apply", self.export, self.plan, "--yes")
        self.assertIsNone(code)
        creates = [c for c in fake.writes() if c[2] == "create"]
        self.assertEqual(len(creates), 1)
        self.assertEqual(creates[0][creates[0].index("--tags") + 1], "Authy")
        self.assertTrue(creates[0][-3].endswith(f"secret={SECRET_NOWHERE}&algorithm=SHA1&digits=7&period=10"
                                                "&issuer=Nowhere%20Inc"))
        for s in (SECRET_GH, SECRET_NOWHERE, AEGIS_PASSWORD):
            self.assertNotIn(s, out)


if __name__ == "__main__":
    unittest.main()
