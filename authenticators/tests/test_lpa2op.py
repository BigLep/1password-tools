"""Tests for lpa2op.py. `op` is replaced by a fake, so no 1Password account is needed.

Run with `uv run --with cryptography python -m unittest discover -s authenticators/tests`
(the Aegis tests need `cryptography`).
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
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import lpa2op  # noqa: E402

SECRET = "JBSWY3DPEHPK3PXP"

EXPORT = {
    "version": 3,
    "accounts": [
        {"accountID": "a1", "issuerName": "GitHub", "originalIssuerName": "GitHub", "userName": "octo",
         "originalUserName": "octo", "secret": "JBSW Y3DP EHPK 3PXP", "timeStep": 30, "digits": 6, "algorithm": "SHA1"},
        {"accountID": "a2", "issuerName": "Example", "userName": "me@example.com", "secret": SECRET,
         "timeStep": 30, "digits": 6, "algorithm": "SHA1"},
        {"accountID": "a3", "issuerName": "Nowhere Inc", "userName": "", "secret": SECRET,
         "timeStep": 60, "digits": 8, "algorithm": "SHA256"},
        {"accountID": "a4", "issuerName": "Twice", "userName": "", "secret": SECRET,
         "timeStep": 30, "digits": 6, "algorithm": "SHA1"},
    ],
}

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
    """Stands in for subprocess.run when the command is `op`."""

    def __init__(self, items, existing_otp=()):
        self.items = items
        self.existing_otp = set(existing_otp)
        self.calls = []

    def __call__(self, argv, capture_output=True, text=True):
        assert argv[0] == "op"
        self.calls.append(argv)
        args = argv[1:]
        out = ""
        if args[:2] == ["item", "list"]:
            out = json.dumps(self.items)
        elif args[:2] == ["item", "get"]:
            fields = [{"type": "OTP", "value": "x"}] if args[2] in self.existing_otp else [{"type": "STRING"}]
            out = json.dumps({"id": args[2], "fields": fields})
        return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")


class Lpa2opTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.export = os.path.join(self.dir.name, "export.json")
        self.plan = os.path.join(self.dir.name, "plan.csv")
        with open(self.export, "w") as f:
            json.dump(EXPORT, f)

    def tearDown(self):
        self.dir.cleanup()

    def run_cmd(self, fake, *argv):
        out = io.StringIO()
        with mock.patch.object(lpa2op.subprocess, "run", fake), mock.patch.object(sys, "argv", ["lpa2op.py", *argv]), \
                redirect_stdout(out):
            lpa2op.main()
        return out.getvalue()

    def read_plan(self):
        with open(self.plan, newline="") as f:
            return {r["account_id"]: r for r in csv.DictReader(f)}

    def test_otpauth_uri(self):
        codes = lpa2op.load_export(self.export)
        self.assertEqual(lpa2op.otpauth_uri(codes[0]),
                         f"otpauth://totp/GitHub:octo?secret={SECRET}&algorithm=SHA1&digits=6&period=30&issuer=GitHub")
        self.assertIn("algorithm=SHA256&digits=8&period=60", lpa2op.otpauth_uri(codes[2]))

    def test_rejects_unexpected_format(self):
        with open(self.export, "w") as f:
            json.dump({"something": []}, f)
        with self.assertRaises(SystemExit):
            lpa2op.load_export(self.export)

    def test_plan_matches_and_has_no_secrets(self):
        out = self.run_cmd(FakeOp(ITEMS), "plan", self.export, self.plan)
        rows = self.read_plan()
        self.assertEqual((rows["a1"]["action"], rows["a1"]["item_id"]), ("add", "gh"))
        self.assertEqual((rows["a2"]["action"], rows["a2"]["item_id"]), ("add", "ex"))
        self.assertEqual(rows["a3"]["action"], "create")
        self.assertEqual(rows["a4"]["action"], "skip")
        self.assertIn("several matches", rows["a4"]["note"])
        self.assertNotIn(SECRET, Path(self.plan).read_text() + out)

    def test_apply_adds_creates_and_skips_existing(self):
        self.run_cmd(FakeOp(ITEMS), "plan", self.export, self.plan)
        fake = FakeOp(ITEMS, existing_otp={"ex"})
        out = self.run_cmd(fake, "apply", self.export, self.plan, "--yes")
        edits = [c for c in fake.calls if c[1:3] == ["item", "edit"]]
        creates = [c for c in fake.calls if c[1:3] == ["item", "create"]]
        self.assertEqual([c[3] for c in edits], ["gh"])
        self.assertTrue(edits[0][4].startswith("one-time password[otp]=otpauth://totp/GitHub:octo?secret="))
        self.assertEqual(len(creates), 1)
        self.assertIn("Nowhere Inc", creates[0])
        self.assertIn("LastPass Authenticator", creates[0])
        self.assertIn("already has a one-time password", out)
        self.assertNotIn(SECRET, out)
        for c in fake.calls:
            self.assertEqual(c[-2:], ["--account", "my.1password.com"])

    def write_rows(self, rows):
        with open(self.plan, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=lpa2op.PLAN_FIELDS)
            w.writeheader()
            w.writerows(rows)

    def test_apply_uses_per_row_account(self):
        self.run_cmd(FakeOp(ITEMS), "plan", self.export, self.plan)
        rows = self.read_plan()
        rows["a2"]["account"] = "work.1password.com"
        self.write_rows(rows.values())
        fake = FakeOp(ITEMS)
        self.run_cmd(fake, "apply", self.export, self.plan, "--yes")
        writes = {c[3] if c[2] == "edit" else c[c.index("--title") + 1]: c[-1]
                  for c in fake.calls if c[1:3] in (["item", "edit"], ["item", "create"])}
        self.assertEqual(writes, {"gh": "my.1password.com", "ex": "work.1password.com", "Nowhere Inc": "my.1password.com"})

    def test_apply_refuses_two_codes_on_one_login(self):
        self.run_cmd(FakeOp(ITEMS), "plan", self.export, self.plan)
        rows = self.read_plan()
        rows["a2"]["item_id"] = "gh"
        self.write_rows(rows.values())
        fake = FakeOp(ITEMS)
        with self.assertRaises(SystemExit):
            self.run_cmd(fake, "apply", self.export, self.plan, "--yes")
        self.assertFalse([c for c in fake.calls if c[1:3] in (["item", "edit"], ["item", "create"])])

    def test_apply_refuses_add_without_item(self):
        self.run_cmd(FakeOp(ITEMS), "plan", self.export, self.plan)
        rows = list(self.read_plan().values())
        rows[3]["action"] = "add"  # several-matches row, item_id still empty
        with open(self.plan, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=lpa2op.PLAN_FIELDS)
            w.writeheader()
            w.writerows(rows)
        fake = FakeOp(ITEMS)
        with self.assertRaises(SystemExit):
            self.run_cmd(fake, "apply", self.export, self.plan, "--yes")
        self.assertFalse([c for c in fake.calls if c[1:3] in (["item", "edit"], ["item", "create"])])


AEGIS_PASSWORD = "correct horse battery"

AEGIS_ENTRIES = [
    {"type": "totp", "uuid": "u-gh", "name": "GitHub: octo", "issuer": "GitHub", "note": "", "favorite": False,
     "icon": None, "info": {"secret": SECRET, "algo": "SHA1", "digits": 6, "period": 30}, "groups": []},
    {"type": "totp", "uuid": "u-twitch", "name": "", "issuer": "Nowhere Inc", "note": "", "favorite": False,
     "icon": None, "info": {"secret": SECRET, "algo": "SHA1", "digits": 7, "period": 10}, "groups": []},
]


def make_aegis(entries, password=AEGIS_PASSWORD, n=1024):
    """Build a password-protected Aegis vault as described in Aegis docs/vault.md."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    db = {"version": 3, "entries": entries, "groups": [], "icons_optimized": True}
    master, salt, slot_nonce, db_nonce = os.urandom(32), os.urandom(32), os.urandom(12), os.urandom(12)
    key = hashlib.scrypt(password.encode(), salt=salt, n=n, r=8, p=1, dklen=32)
    wrapped = AESGCM(key).encrypt(slot_nonce, master, None)
    sealed = AESGCM(master).encrypt(db_nonce, json.dumps(db).encode(), None)
    slot = {"type": 1, "uuid": "slot", "key": wrapped[:-16].hex(),
            "key_params": {"nonce": slot_nonce.hex(), "tag": wrapped[-16:].hex()},
            "n": n, "r": 8, "p": 1, "salt": salt.hex(), "repaired": True, "is_backup": False}
    return {"version": 1, "header": {"slots": [slot], "params": {"nonce": db_nonce.hex(), "tag": sealed[-16:].hex()}},
            "db": base64.b64encode(sealed[:-16]).decode()}


class AegisTest(unittest.TestCase):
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
        self.assertEqual([c["account_id"] for c in codes], ["u-gh", "u-twitch"])
        self.assertEqual((codes[0]["issuer"], codes[0]["username"], codes[0]["source"]), ("GitHub", "octo", "Authy"))
        self.assertIn("digits=7&period=10", lpa2op.otpauth_uri(codes[1]))
        self.assertEqual(lpa2op.otpauth_uri(codes[0]),
                         f"otpauth://totp/GitHub:octo?secret={SECRET}&algorithm=SHA1&digits=6&period=30&issuer=GitHub")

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

    def test_rejects_non_totp_entry(self):
        with open(self.export, "w") as f:
            json.dump(make_aegis([{**AEGIS_ENTRIES[0], "type": "hotp"}]), f)
        with self.assertRaises(SystemExit):
            lpa2op.load_export(self.export)

    def test_plan_and_apply_from_aegis(self):
        out = self.run_cmd(FakeOp(ITEMS), "plan", self.export, self.plan)
        rows = self.read_plan()
        self.assertEqual((rows["u-gh"]["action"], rows["u-gh"]["item_id"]), ("add", "gh"))
        self.assertEqual(rows["u-twitch"]["action"], "create")
        self.assertNotIn(SECRET, Path(self.plan).read_text() + out)

        fake = FakeOp(ITEMS)
        out = self.run_cmd(fake, "apply", self.export, self.plan, "--yes")
        creates = [c for c in fake.calls if c[1:3] == ["item", "create"]]
        self.assertEqual(len(creates), 1)
        self.assertEqual(creates[0][creates[0].index("--tags") + 1], "Authy")
        self.assertIn("digits=7&period=10", creates[0][-3])
        self.assertNotIn(SECRET, out)
        self.assertNotIn(AEGIS_PASSWORD, out)


if __name__ == "__main__":
    unittest.main()
