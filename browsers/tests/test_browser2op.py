"""Tests for browser2op.py with fake browser profiles, keychain and `op`. Run from the repo root with ./test.sh."""

import csv
import hashlib
import os
import io
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import browser2op  # noqa: E402

SAFE_STORAGE = "fake-safe-storage-password"
SECRET = "Correct-Horse-Battery-9"
SECRET2 = "Second-Secret-7"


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
    """Stands in for subprocess.run for `security` (the keychain) and `op`.

    fail_creates: every `item create` fails, echoing the password it was given in the spelling `echo` picks
    ("raw", "ascii" for JSON with \\u escapes, "unicode" for JSON without), as a worst case for leaks.
    interrupt_after: raise KeyboardInterrupt on the create after this many successful ones.
    """

    def __init__(self, items, op_passwords=None, fail_creates=False, interrupt_after=None, echo="ascii"):
        self.items, self.creates, self.keychain_reads = items, [], 0
        self.op_passwords = op_passwords or {}
        self.fail_creates, self.interrupt_after, self.echo = fail_creates, interrupt_after, echo

    def __call__(self, argv, input=None, stdin=None, capture_output=True, text=True):
        if argv[0] == "security":
            self.keychain_reads += 1
            return subprocess.CompletedProcess(argv, 0, stdout=SAFE_STORAGE + "\n", stderr="")
        assert argv[0] == "op"
        assert input is not None or stdin is subprocess.DEVNULL, "op must not inherit stdin"
        if argv[1:3] == ["item", "list"]:
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(self.items), stderr="")
        if argv[1:3] == ["item", "get"]:
            pw = self.op_passwords.get(argv[3])
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(
                {"id": argv[3], "fields": [{"purpose": "PASSWORD", "value": pw}]}), stderr="")
        if argv[1:3] == ["item", "delete"]:
            assert "--archive" in argv, "a delete without --archive"
            if getattr(self, "fail_archive", False):
                return subprocess.CompletedProcess(argv, 1, stdout="", stderr="[ERROR] no")
            self.__dict__.setdefault("archived", []).append(argv[3])
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        if argv[1:3] == ["item", "create"]:
            if self.fail_creates:
                pw = next(f["value"] for f in json.loads(input)["fields"] if f["id"] == "password")
                shown = {"raw": pw, "ascii": json.dumps(pw)[1:-1], "unicode": json.dumps(pw, ensure_ascii=False)[1:-1]}
                self.failed_creates = getattr(self, "failed_creates", 0) + 1
                return subprocess.CompletedProcess(argv, 1, stdout="", stderr="[ERROR] bad password: " + shown[self.echo])
            if self.interrupt_after is not None and len(self.creates) >= self.interrupt_after:
                raise KeyboardInterrupt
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
            ("https://shop.example.net/", "https://shop.example.net/", "me", encrypt(SECRET2), 0),
        ])
        make_profile(chrome, "Profile 1", [
            ("https://example.com/other", "https://example.com/", "me@example.com", encrypt("dupe"), 0),
        ], fname="Login Data For Account")
        self.chrome = chrome
        self.browsers = {"chrome": {"label": "Chrome", "dir": chrome, "service": "Chrome Safe Storage"}}
        self.plan = str(root / "plan.csv")
        self.items = [{"id": "gh", "title": "github.com", "urls": [{"href": "https://github.com"}],
                       "additional_information": "octo"}]

    def tearDown(self):
        self.tmp.cleanup()

    def run_cmd(self, fake, *argv, answer=None):
        """Run main() and return stdout + stderr; the exit code is kept in self.code (None for a normal return)."""
        out = io.StringIO()
        self.code = None
        with mock.patch.dict(browser2op.BROWSERS, self.browsers, clear=True), \
                mock.patch.object(browser2op.subprocess, "run", fake), \
                mock.patch.object(sys, "argv", ["browser2op.py", *argv]), \
                mock.patch("builtins.input", lambda prompt="": answer), redirect_stdout(out), redirect_stderr(out):
            try:
                browser2op.main()
            except SystemExit as e:
                self.code = e.code
        return out.getvalue()

    def actions(self):
        return {r["url"]: r["action"] for r in self.rows()}

    def rows(self):
        with open(self.plan, newline="") as f:
            return list(csv.DictReader(f))

    def test_plan_lists_logins_and_marks_skips(self):
        out = self.run_cmd(FakeRun(self.items), "plan", self.plan)
        rows = {(r["profile_name"], r["url"]): r for r in self.rows()}
        self.assertEqual(len(rows), 5)  # blacklisted entry left out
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
        self.assertEqual(len(fake.creates), 2)
        argv, item = fake.creates[0]
        self.assertEqual({f["id"]: f["value"] for f in item["fields"]}, {"username": "me@example.com", "password": SECRET})
        self.assertEqual(item["title"], "example.com")
        self.assertEqual(argv[argv.index("--url") + 1], "https://example.com")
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
        self.assertEqual(len(fake.creates), 2)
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
        self.assertIn("1 DIFFERENT", out)
        self.assertNotIn("changed", out.replace("DIFFERENT", ""))

    def report(self):
        with open(self.plan + ".report", newline="") as f:
            return {r["url"]: r for r in csv.DictReader(f)}

    def check(self, items, passwords):
        out = self.run_cmd(FakeRun(items, passwords), "check", self.plan, "--report", self.plan + ".report")
        text = out + Path(self.plan + ".report").read_text()
        for secret in (SECRET, SECRET2, *passwords.values()):
            if len(secret) > 3:
                self.assertNotIn(secret, text)
        return out

    def test_check_compares_every_matching_item_and_names_its_vault(self):
        self.run_cmd(FakeRun(self.items), "plan", self.plan)
        items = [{**self.items[0], "id": "old", "vault": {"name": "Private"}},
                 {**self.items[0], "id": "new", "vault": {"name": "Shared"}}]
        self.check(items, {"old": "stale-password", "new": "x"})
        row = self.report()["https://github.com/session"]
        self.assertEqual((row["result"], row["items"]), ("same", "Private:old=DIFFERENT; Shared:new=same"))

    def test_check_compares_a_login_without_username_with_every_item_for_the_site(self):
        con = sqlite3.connect(self.chrome / "Default" / "Login Data")
        con.execute("insert into logins (origin_url, signon_realm, username_value, password_value, blacklisted_by_user) "
                    "values ('https://forum.example.org/', 'https://forum.example.org/', '', ?, 0)", (encrypt(SECRET),))
        con.commit()
        con.close()
        self.run_cmd(FakeRun(self.items), "plan", self.plan)
        items = self.items + [{"id": "f1", "urls": [{"href": "https://forum.example.org"}], "additional_information": "a"},
                              {"id": "f2", "urls": [{"href": "https://www.forum.example.org"}], "additional_information": "b"}]
        self.check(items, {"gh": "x", "f1": "other-password", "f2": SECRET})
        row = self.report()["https://forum.example.org/"]
        self.assertEqual((row["result"], row["items"]), ("same", "?:f1=DIFFERENT; ?:f2=same"))

    def test_check_also_compares_the_item_the_plan_names(self):
        self.run_cmd(FakeRun(self.items), "plan", self.plan)
        rows = self.rows()
        for r in rows:
            if r["url"] == "https://shop.example.net/":
                r.update(action="skip", op_item_id="elsewhere")
        browser2op.write_plan(self.plan, rows)
        items = self.items + [{"id": "elsewhere", "urls": [{"href": "https://example.net"}], "additional_information": "x"}]
        self.check(items, {"gh": "x", "elsewhere": SECRET2})
        self.assertEqual(self.report()["https://shop.example.net/"]["result"], "same")

    def test_check_compares_a_repeat_that_is_not_in_1password(self):
        self.run_cmd(FakeRun(self.items), "plan", self.plan)
        self.check(self.items, {"gh": "x"})
        report = self.report()
        repeat = report["https://example.com/other"]  # its password differs from the earlier row's
        first = report["https://www.example.com/login"]
        self.assertEqual((repeat["result"], repeat["repeat_of"]), ("repeat-DIFFERENT", first["row"]))
        self.assertEqual(first["result"], "MISSING")
        self.assertEqual(os.stat(self.plan + ".report").st_mode & 0o777, 0o600)

    def plan_archive(self):
        self.run_cmd(FakeRun(self.items), "plan", self.plan)
        rows = self.rows()
        for r in rows:
            r["action"] = "archive" if r["url"] == "https://shop.example.net/" else "skip"
        browser2op.write_plan(self.plan, rows)

    def test_archive_row_is_created_then_archived(self):
        self.plan_archive()
        fake = FakeRun(self.items)
        out = self.run_cmd(fake, "apply", self.plan, "--yes")
        argv, item = fake.creates[0]
        self.assertEqual((len(fake.creates), fake.archived), (1, ["new"]))
        self.assertEqual(item["title"], "shop.example.net (old browser password)")
        self.assertIn("Archive/Old browser password", argv[argv.index("--tags") + 1])
        self.assertNotIn(SECRET2, out + Path(self.plan).read_text())
        self.assertEqual(self.actions()["https://shop.example.net/"], "done")

    def test_rerun_after_a_failed_archive_does_not_create_again(self):
        self.plan_archive()
        fake = FakeRun(self.items)
        fake.fail_archive = True
        self.run_cmd(fake, "apply", self.plan, "--yes")
        self.assertEqual(self.code, 1)
        again = FakeRun(self.items)
        self.run_cmd(again, "apply", self.plan, "--yes")
        self.assertEqual((again.creates, again.archived), ([], ["new"]))

    def test_website_drops_path_query_and_www(self):
        self.assertEqual(browser2op.website_of("https://www.example.com/reset?token=1#x"), "https://example.com")
        self.assertEqual(browser2op.website_of("http://me@login.example.com:8080/a"), "http://login.example.com:8080")
        self.assertEqual(browser2op.website_of("android://abc@com.app/"), "android://abc@com.app/")

    def test_edited_website_is_imported_and_still_verified(self):
        self.run_cmd(FakeRun(self.items), "plan", self.plan)
        rows = self.rows()
        for r in rows:
            if r["url"] == "https://shop.example.net/":
                r["website"] = "https://example.net"
        browser2op.write_plan(self.plan, rows)
        fake = FakeRun(self.items)
        self.run_cmd(fake, "apply", self.plan, "--yes")
        argv, item = fake.creates[1]
        self.assertEqual((argv[argv.index("--url") + 1], item["title"]), ("https://example.net", "example.net"))
        imported = {"id": "new", "urls": [{"href": "https://example.net"}], "additional_information": "me"}
        self.check(self.items + [imported], {"gh": "x", "new": SECRET2})
        self.assertEqual(self.report()["https://shop.example.net/"]["result"], "same")

    def test_check_after_apply_verifies_imported_rows(self):
        self.run_cmd(FakeRun(self.items), "plan", self.plan)
        self.run_cmd(FakeRun(self.items), "apply", self.plan, "--yes")
        imported = {"id": "ex", "urls": [{"href": "https://www.example.com/login"}],
                    "additional_information": "me@example.com", "vault": {"name": "Shared"}}
        self.check(self.items + [imported], {"gh": "x", "ex": SECRET})
        self.assertEqual(self.report()["https://www.example.com/login"]["result"], "same")

    def test_plan_profile_limits_rows_before_repeats_are_marked(self):
        for wanted in ("Work", "Profile 1"):
            self.run_cmd(FakeRun(self.items), "plan", self.plan, "--profile", wanted)
            self.assertEqual([(r["profile_name"], r["action"]) for r in self.rows()], [("Work", "create")], wanted)

    def test_plan_refuses_an_unknown_profile(self):
        self.run_cmd(FakeRun(self.items), "plan", self.plan, "--profile", "Wrok")
        self.assertIn("Wrok", str(self.code))
        self.assertFalse(Path(self.plan).exists())

    def test_decrypt_rejects_unknown_format(self):
        key = hashlib.pbkdf2_hmac("sha1", SAFE_STORAGE.encode(), b"saltysalt", 1003, 16)
        with self.assertRaises(ValueError):
            browser2op.decrypt(b"v20" + b"0" * 32, key)

    def test_answering_no_reads_no_password_and_changes_nothing(self):
        self.run_cmd(FakeRun(self.items), "plan", self.plan)
        before = Path(self.plan).read_text()
        fake = FakeRun(self.items)
        self.run_cmd(fake, "apply", self.plan, answer="no")
        self.assertIn("nothing changed", str(self.code))
        self.assertEqual((fake.keychain_reads, fake.creates), (0, []))
        self.assertEqual(Path(self.plan).read_text(), before)

    def test_failed_creates_hide_the_password_and_exit_nonzero(self):
        self.run_cmd(FakeRun(self.items), "plan", self.plan)
        out = self.run_cmd(FakeRun(self.items, fail_creates=True), "apply", self.plan, "--yes")
        self.assertEqual(self.code, 1)
        self.assertEqual(out.count("FAIL"), 2)
        self.assertNotIn(SECRET, out)
        self.assertNotIn(SECRET2, out)
        self.assertEqual(self.actions()["https://www.example.com/login"], "create")

    def test_progress_is_saved_after_each_row(self):
        self.run_cmd(FakeRun(self.items), "plan", self.plan)
        with self.assertRaises(KeyboardInterrupt):
            self.run_cmd(FakeRun(self.items, interrupt_after=1), "apply", self.plan, "--yes")
        self.assertEqual([a for a in self.actions().values() if a in ("create", "done")], ["done", "create"])

    def test_missing_database_fails_the_row_not_the_run(self):
        self.run_cmd(FakeRun(self.items), "plan", self.plan)
        (self.chrome / "Default" / "Login Data").unlink()
        out = self.run_cmd(FakeRun(self.items), "apply", self.plan, "--yes")
        self.assertEqual(self.code, 1)
        self.assertIn("could not read the browser's saved logins", out)

    def test_changed_login_is_not_imported(self):
        self.run_cmd(FakeRun(self.items), "plan", self.plan)
        con = sqlite3.connect(self.chrome / "Default" / "Login Data")
        con.execute("update logins set username_value = 'someone-else' where origin_url = 'https://shop.example.net/'")
        con.commit()
        con.close()
        fake = FakeRun(self.items)
        out = self.run_cmd(fake, "apply", self.plan, "--yes")
        self.assertEqual(self.code, 1)
        self.assertIn("changed since plan", out)
        self.assertEqual([item["title"] for _, item in fake.creates], ["example.com"])

    def test_apply_refuses_unknown_action(self):
        self.run_cmd(FakeRun(self.items), "plan", self.plan)
        rows = self.rows()
        rows[0]["action"] = "craete"
        with open(self.plan, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=browser2op.PLAN_FIELDS)
            w.writeheader()
            w.writerows(rows)
        fake = FakeRun(self.items)
        self.run_cmd(fake, "apply", self.plan, "--yes")
        self.assertIn("craete", str(self.code))
        self.assertEqual((fake.keychain_reads, fake.creates), (0, []))

    def test_failed_create_hides_escaped_forms_of_the_password(self):
        tricky = 'qu"ote\\back-slash-cafè'
        con = sqlite3.connect(self.chrome / "Default" / "Login Data")
        con.execute("insert into logins (origin_url, signon_realm, username_value, password_value, blacklisted_by_user) "
                    "values ('https://tricky.example.org/', 'https://tricky.example.org/', 'me', ?, 0)", (encrypt(tricky),))
        con.commit()
        con.close()
        self.run_cmd(FakeRun(self.items), "plan", self.plan)
        forms = {"raw": tricky, "ascii": json.dumps(tricky)[1:-1], "unicode": json.dumps(tricky, ensure_ascii=False)[1:-1]}
        self.assertEqual(len(set(forms.values())), 3)
        for echo, form in forms.items():
            fake = FakeRun(self.items, fail_creates=True, echo=echo)
            out = self.run_cmd(fake, "apply", self.plan, "--yes")
            self.assertEqual(fake.failed_creates, 3, echo)
            self.assertNotIn(form, out, echo)
            self.assertIn("bad password: <password>", out, echo)

    def test_copy_is_retaken_when_the_browser_writes_meanwhile(self):
        db = self.chrome / "Default" / "Login Data"
        real_copy, calls = browser2op.shutil.copy2, []

        def copy_then_write(src, dst):
            real_copy(src, dst)
            calls.append(src)
            if len(calls) == 1:  # the browser saves something right after the first copy
                with open(db, "ab") as f:
                    f.write(b"\0")

        with mock.patch.object(browser2op.shutil, "copy2", copy_then_write), \
                mock.patch.object(browser2op.time, "sleep", lambda s: None):
            copy = browser2op.copy_db(db, self.tmp.name)
        self.assertEqual(len(calls), 2)
        self.assertNotEqual(Path(copy), db)
        self.assertEqual(Path(copy).read_bytes(), db.read_bytes())  # the retaken copy includes the browser's write

    def test_copy_gives_up_while_the_browser_keeps_writing(self):
        db = self.chrome / "Default" / "Login Data"
        real_copy = browser2op.shutil.copy2

        def copy_then_write(src, dst):
            real_copy(src, dst)
            with open(db, "ab") as f:
                f.write(b"\0")

        with mock.patch.object(browser2op.shutil, "copy2", copy_then_write), \
                mock.patch.object(browser2op.time, "sleep", lambda s: None), self.assertRaises(OSError) as cm:
            browser2op.copy_db(db, self.tmp.name)
        self.assertIn("quit the browser", str(cm.exception))

    def test_failed_plan_save_keeps_the_old_plan_and_leaves_no_temporary_file(self):
        Path(self.plan).write_text("reviewed plan")
        before = sorted(os.listdir(self.tmp.name))
        with mock.patch.object(browser2op.os, "replace", side_effect=OSError("disk full")), self.assertRaises(OSError):
            browser2op.write_plan(self.plan, [{"row": "1", "action": "done"}])
        self.assertEqual(Path(self.plan).read_text(), "reviewed plan")
        self.assertEqual(sorted(os.listdir(self.tmp.name)), before)

    def test_plan_file_is_private(self):
        Path(self.plan).write_text("old")
        os.chmod(self.plan, 0o644)
        self.run_cmd(FakeRun(self.items), "plan", self.plan)
        self.assertEqual(os.stat(self.plan).st_mode & 0o777, 0o600)

    def test_site_key_keeps_separate_sites_apart(self):
        self.assertEqual(browser2op.site_key("https://www.example.com/login"), "example.com")
        self.assertNotEqual(browser2op.site_key("https://bank.co.uk/"), browser2op.site_key("https://shop.co.uk/"))

    def test_reads_logins_still_in_the_write_ahead_log(self):
        db = Path(self.tmp.name) / "wal.sqlite"
        con = sqlite3.connect(db)
        con.execute("pragma journal_mode=wal")
        con.execute("pragma wal_autocheckpoint=0")
        con.execute("create table logins (id integer primary key, password_value blob)")
        con.execute("insert into logins (password_value) values (x'01')")
        con.commit()  # committed to the -wal file; con stays open, so it is not checkpointed into the main file
        copy = browser2op.copy_db(db, self.tmp.name)
        rows = sqlite3.connect(copy).execute("select count(*) from logins").fetchone()[0]
        con.close()
        self.assertEqual(rows, 1)


if __name__ == "__main__":
    unittest.main()
