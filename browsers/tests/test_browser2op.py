"""Tests for browser2op.py with fake browser profiles, keychain and `op`. Run with: uv run --with cryptography python -m unittest"""

import csv
import hashlib
import io
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import browser2op  # noqa: E402

SAFE_STORAGE = "fake-safe-storage-password"
SECRET = "Correct-Horse-Battery-9"


def encrypt(plain):
    key = hashlib.pbkdf2_hmac("sha1", SAFE_STORAGE.encode(), b"saltysalt", 1003, 16)
    data = plain.encode()
    pad = 16 - len(data) % 16
    enc = Cipher(algorithms.AES(key), modes.CBC(b" " * 16)).encryptor()
    return b"v10" + enc.update(data + bytes([pad]) * pad) + enc.finalize()


def make_profile(root, prof, logins, fname="Login Data"):
    d = root / prof
    d.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(d / fname)
    con.execute("create table logins (id integer primary key, origin_url text, signon_realm text, "
                "username_value text, password_value blob, blacklisted_by_user integer)")
    for row in logins:
        con.execute("insert into logins (origin_url, signon_realm, username_value, password_value, blacklisted_by_user) "
                    "values (?,?,?,?,?)", row)
    con.commit()
    con.close()


class FakeRun:
    def __init__(self, items, op_passwords=None):
        self.items, self.creates = items, []
        self.op_passwords = op_passwords or {}

    def __call__(self, argv, input=None, capture_output=True, text=True):
        if argv[0] == "security":
            return subprocess.CompletedProcess(argv, 0, stdout=SAFE_STORAGE + "\n", stderr="")
        assert argv[0] == "op"
        if argv[1:3] == ["item", "list"]:
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(self.items), stderr="")
        if argv[1:3] == ["item", "get"]:
            pw = self.op_passwords.get(argv[3])
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(
                {"id": argv[3], "fields": [{"purpose": "PASSWORD", "value": pw}]}), stderr="")
        if argv[1:3] == ["item", "create"]:
            self.creates.append((argv, json.loads(input)))
            return subprocess.CompletedProcess(argv, 0, stdout='{"id":"new"}', stderr="")
        raise AssertionError(argv)


class Browser2opTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        chrome = root / "Chrome"
        (chrome).mkdir()
        (chrome / "Local State").write_text(json.dumps({"profile": {"info_cache": {"Default": {"name": "Personal"},
                                                                                   "Profile 1": {"name": "Work"}}}}))
        make_profile(chrome, "Default", [
            ("https://www.example.com/login", "https://www.example.com/", "me@example.com", encrypt(SECRET), 0),
            ("https://github.com/session", "https://github.com/", "octo", encrypt("x"), 0),
            ("https://never.example.org/", "https://never.example.org/", "", b"", 1),
            ("android://abc@com.app/", "android://abc@com.app/", "me", encrypt("y"), 0),
        ])
        make_profile(chrome, "Profile 1", [
            ("https://example.com/other", "https://example.com/", "me@example.com", encrypt("dupe"), 0),
        ], fname="Login Data For Account")
        self.browsers = {"chrome": {"label": "Chrome", "dir": chrome, "service": "Chrome Safe Storage"}}
        self.plan = str(root / "plan.csv")
        self.items = [{"id": "gh", "title": "github.com", "urls": [{"href": "https://github.com"}],
                       "additional_information": "octo"}]

    def tearDown(self):
        self.tmp.cleanup()

    def run_cmd(self, fake, *argv):
        out = io.StringIO()
        with mock.patch.dict(browser2op.BROWSERS, self.browsers, clear=True), \
                mock.patch.object(browser2op.subprocess, "run", fake), \
                mock.patch.object(sys, "argv", ["browser2op.py", *argv]), redirect_stdout(out):
            browser2op.main()
        return out.getvalue()

    def rows(self):
        with open(self.plan, newline="") as f:
            return list(csv.DictReader(f))

    def test_plan_lists_logins_and_marks_skips(self):
        out = self.run_cmd(FakeRun(self.items), "plan", self.plan)
        rows = {(r["profile_name"], r["url"]): r for r in self.rows()}
        self.assertEqual(len(rows), 4)  # blacklisted entry left out
        self.assertEqual(rows[("Personal", "https://www.example.com/login")]["action"], "create")
        self.assertIn("already in 1Password", rows[("Personal", "https://github.com/session")]["note"])
        self.assertEqual(rows[("Personal", "android://abc@com.app/")]["action"], "skip")
        dupe = rows[("Work", "https://example.com/other")]
        self.assertEqual((dupe["action"], dupe["store"]), ("skip", "google-account"))
        self.assertNotIn(SECRET, Path(self.plan).read_text() + out)

    def test_apply_decrypts_and_sends_password_only_on_stdin(self):
        self.run_cmd(FakeRun(self.items), "plan", self.plan)
        fake = FakeRun(self.items)
        out = self.run_cmd(fake, "apply", self.plan, "--yes")
        self.assertEqual(len(fake.creates), 1)
        argv, item = fake.creates[0]
        self.assertEqual({f["id"]: f["value"] for f in item["fields"]}, {"username": "me@example.com", "password": SECRET})
        self.assertEqual(item["title"], "example.com")
        self.assertNotIn(SECRET, " ".join(argv) + out)
        self.assertIn("Imported/Chrome Personal", argv)
        self.assertEqual(argv[-2:], ["--account", "my.1password.com"])

    def test_apply_uses_per_row_account_and_vault(self):
        self.run_cmd(FakeRun(self.items), "plan", self.plan)
        rows = self.rows()
        for r in rows:
            if r["action"] == "create":
                r.update(account="work.1password.com", vault="Eng Infra")
        with open(self.plan, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=browser2op.PLAN_FIELDS)
            w.writeheader()
            w.writerows(rows)
        fake = FakeRun(self.items)
        self.run_cmd(fake, "apply", self.plan, "--yes")
        argv = fake.creates[0][0]
        self.assertEqual(argv[argv.index("--vault") + 1], "Eng Infra")
        self.assertEqual(argv[-2:], ["--account", "work.1password.com"])

    def test_apply_marks_done_and_retries_conflicts(self):
        self.run_cmd(FakeRun(self.items), "plan", self.plan)
        fake = FakeRun(self.items)
        real = fake.__call__
        calls = {"n": 0}

        def flaky(argv, input=None, capture_output=True, text=True):
            if argv[0] == "op" and argv[1:3] == ["item", "create"] and calls["n"] == 0:
                calls["n"] += 1
                return subprocess.CompletedProcess(argv, 1, stdout="", stderr="DB: (409) (Conflict)")
            return real(argv, input=input)
        with mock.patch.object(browser2op.time, "sleep", lambda s: None):
            self.run_cmd(flaky, "apply", self.plan, "--yes")
        self.assertEqual(len(fake.creates), 1)
        self.assertNotIn("create", [r["action"] for r in self.rows()])
        fake2 = FakeRun(self.items)
        self.run_cmd(fake2, "apply", self.plan, "--yes")  # rerun creates nothing new
        self.assertEqual(fake2.creates, [])

    def test_check_reports_same_or_different_without_passwords(self):
        self.run_cmd(FakeRun(self.items), "plan", self.plan)
        out = self.run_cmd(FakeRun(self.items, {"gh": "x"}), "check", self.plan)
        self.assertIn("1 same", out)
        out = self.run_cmd(FakeRun(self.items, {"gh": "changed"}), "check", self.plan)
        self.assertIn("DIFFERENT", out)
        self.assertIn("1 different", out)
        self.assertNotIn("changed", out.replace("DIFFERENT", ""))

    def test_decrypt_rejects_unknown_format(self):
        key = hashlib.pbkdf2_hmac("sha1", SAFE_STORAGE.encode(), b"saltysalt", 1003, 16)
        with self.assertRaises(ValueError):
            browser2op.decrypt(b"v20" + b"0" * 32, key)


if __name__ == "__main__":
    unittest.main()
