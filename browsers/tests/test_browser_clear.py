"""Tests for browser-clear.py with fake browser profiles and a fake `op`. Run from the repo root with ./test.sh."""

import csv
import importlib.util
import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

spec = importlib.util.spec_from_file_location("browser_clear", Path(__file__).resolve().parent.parent / "browser-clear.py")
clear = importlib.util.module_from_spec(spec)
spec.loader.exec_module(clear)

# Stand-ins for encrypted password blobs: one distinct value per login, so any leak names the login it came from.
SECRETS = {"example": b"Secret-Example-1", "shop": b"Secret-Shop-2", "github": b"Secret-GitHub-3",
           "work": b"Secret-Work-4", "family": b"Secret-Family-5", "android": b"Secret-Android-6",
           "news": b"Secret-News-7"}

SCHEMA = """
create table logins (id integer primary key, origin_url varchar not null, signon_realm varchar not null,
  username_value varchar, password_value blob, blacklisted_by_user integer not null default 0);
create table insecure_credentials (parent_id integer references logins on update cascade on delete cascade
  deferrable initially deferred, insecurity_type integer);
create table password_notes (id integer primary key, parent_id integer not null references logins on update cascade
  on delete cascade deferrable initially deferred, value blob);
create table sync_model_metadata (id integer primary key, model_metadata varchar not null);
create table sync_entities_metadata (storage_key integer primary key, metadata varchar not null);
"""


def make_db(path, logins, synced=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.executescript(SCHEMA)
    for url, user, secret in logins:
        cur = con.execute("insert into logins (origin_url, signon_realm, username_value, password_value) "
                          "values (?, ?, ?, ?)", (url, url, user, SECRETS.get(secret, secret)))
        con.execute("insert into password_notes (parent_id, value) values (?, x'00')", (cur.lastrowid,))
        con.execute("insert into insecure_credentials (parent_id, insecurity_type) values (?, 1)", (cur.lastrowid,))
    con.execute("insert into logins (origin_url, signon_realm, username_value, password_value, blacklisted_by_user) "
                "values ('https://never.example.org/', 'https://never.example.org/', '', x'', 1)")
    if synced:
        con.execute("insert into sync_model_metadata (id, model_metadata) values (1, 'state')")
        con.execute("insert into sync_entities_metadata (storage_key, metadata) values (1, 'entity')")
    con.commit()
    con.close()


def users(path):
    con = sqlite3.connect(path)
    try:
        return sorted(r[0] for r in con.execute("select username_value from logins where blacklisted_by_user = 0"))
    finally:
        con.close()


class FakeOp:
    """Stands in for subprocess.run for `op item list`, with one item list per account."""

    def __init__(self, items_by_account):
        self.items_by_account, self.calls = items_by_account, []

    def __call__(self, argv, input=None, stdin=None, capture_output=True, text=True):
        assert argv[0] == "op" and argv[1:3] == ["item", "list"], argv
        assert stdin is subprocess.DEVNULL, "op must not inherit stdin"
        account = argv[argv.index("--account") + 1]
        self.calls.append(account)
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(self.items_by_account.get(account, [])), stderr="")


def item(id_, title, url, user):
    return {"id": id_, "title": title, "urls": [{"href": url}], "additional_information": user}


class BrowserClearTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.chrome = root / "Chrome"
        self.chrome.mkdir()
        (self.chrome / "Local State").write_text(json.dumps({"profile": {"info_cache": {
            "Default": {"name": "Personal"}, "Profile 1": {"name": "Work"}, "Profile 2": {"name": "Family"}}}}))
        self.personal = self.chrome / "Default" / "Login Data"
        make_db(self.personal, [("https://www.example.com/login", "alex@example.com", "example"),
                                ("https://shop.example.net/", "alex", "shop"),
                                ("android://abc@com.example.app/", "alex", "android"),
                                ("https://news.example.org/", "alex-news", "news")])
        self.work = self.chrome / "Profile 1" / "Login Data For Account"
        make_db(self.work, [("https://github.com/session", "octo", "github"),
                            ("https://work.example.com/", "alex", "work")], synced=True)
        self.family = self.chrome / "Profile 2" / "Login Data"
        make_db(self.family, [("https://example.com/", "alex@example.com", "family")])
        self.browsers = {"chrome": {"label": "Chrome", "dir": self.chrome, "service": "Chrome Safe Storage",
                                    "app": "Google Chrome", "scheme": "chrome", "process": "Chrome.app/Chrome"}}
        self.plan = str(root / "plan.csv")
        self.op = FakeOp({
            "my.1password.com": [item("ex", "example.com", "https://example.com", "alex@example.com"),
                                 item("gh", "GitHub", "https://github.com", "octo"),
                                 item("nw", "News", "https://news.example.org", "alex-news"),
                                 item("an", "App", "android://abc@com.example.app/", "alex")],
            "work.1password.com": [item("wk", "Work site", "https://work.example.com", "alex")]})

    def tearDown(self):
        self.tmp.cleanup()

    def run_cmd(self, *argv, answer=None, is_running=False):
        """Run main() and return stdout + stderr; the exit code is kept in self.code (None for a normal return)."""
        out = io.StringIO()
        self.code = None
        with mock.patch.dict(clear.BROWSERS, self.browsers, clear=True), \
                mock.patch.object(clear.b2o.subprocess, "run", self.op), \
                mock.patch.object(clear, "running", lambda path: is_running), \
                mock.patch.object(sys, "argv", ["browser-clear.py", *argv]), \
                mock.patch("builtins.input", lambda prompt="": answer), redirect_stdout(out), redirect_stderr(out):
            try:
                clear.main()
            except SystemExit as e:
                self.code = e.code
        return out.getvalue()

    def plan_default(self):
        return self.run_cmd("plan", self.plan, "--account", "my.1password.com", "--account", "work.1password.com",
                            "--skip", "Family")

    def rows(self):
        with open(self.plan, newline="") as f:
            return {r["url"]: r for r in csv.DictReader(f)}

    def edit_plan(self, change):
        rows = list(self.rows().values())
        for r in rows:
            change(r)
        with open(self.plan, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=clear.PLAN_FIELDS)
            w.writeheader()
            w.writerows(rows)

    def backups(self, db):
        return sorted(db.parent.glob(db.name + ".bak-clear-*"))

    def test_plan_marks_logins_in_1password_and_routes_synced_ones_to_the_browser(self):
        out = self.plan_default()
        rows = self.rows()
        self.assertEqual(len(rows), 7)  # the "never save" entries are left out
        ex = rows["https://www.example.com/login"]
        self.assertEqual((ex["action"], ex["how"], ex["synced"], ex["op_item_id"]), ("delete", "file", "no", "ex"))
        self.assertEqual(rows["https://shop.example.net/"]["action"], "keep")
        self.assertEqual(rows["https://shop.example.net/"]["note"], "not in 1Password")
        self.assertEqual(rows["android://abc@com.example.app/"]["action"], "keep")
        gh = rows["https://github.com/session"]
        self.assertEqual((gh["action"], gh["how"], gh["synced"], gh["store"]), ("delete", "browser", "yes", "google-account"))
        wk = rows["https://work.example.com/"]
        self.assertEqual((wk["action"], wk["op_account"]), ("delete", "work.1password.com"))
        self.assertEqual((rows["https://example.com/"]["action"], rows["https://example.com/"]["note"]), ("keep", "--skip"))
        self.assertEqual(self.op.calls, ["my.1password.com", "work.1password.com"])
        self.assertIn("google-account synced", out)

    def test_delete_unmatched_marks_the_rest_but_not_skipped_profiles(self):
        self.plan_default()
        self.run_cmd("plan", self.plan, "--account", "my.1password.com", "--skip", "Family", "--delete-unmatched")
        rows = self.rows()
        shop = rows["https://shop.example.net/"]
        self.assertEqual((shop["action"], shop["how"], shop["note"], shop["op_item_id"]),
                         ("delete", "file", "NOT in 1Password", ""))
        self.assertEqual(rows["android://abc@com.example.app/"]["action"], "delete")
        self.assertEqual(rows["https://work.example.com/"]["how"], "browser")
        self.assertEqual(rows["https://example.com/"]["action"], "keep")  # --skip still wins

    def test_apply_names_unmatched_logins_before_asking(self):
        self.run_cmd("plan", self.plan, "--skip", "Family", "--skip", "Work", "--delete-unmatched")
        before = self.personal.read_bytes()
        out = self.run_cmd("apply", self.plan, answer="no")
        self.assertIn("nothing changed", str(self.code))
        self.assertEqual(self.personal.read_bytes(), before)
        self.assertIn("2 of them are NOT in 1Password", out)
        self.assertIn("NOT IN 1PASSWORD  Chrome / Personal: https://shop.example.net/ (alex)", out)
        self.assertNotIn("NOT IN 1PASSWORD  Chrome / Personal: https://news.example.org/", out)
        self.run_cmd("apply", self.plan, "--yes")
        self.assertEqual(users(self.personal), [])

    def test_plan_reads_no_passwords(self):
        out = self.plan_default()
        text = Path(self.plan).read_text() + out
        for secret in SECRETS.values():
            self.assertNotIn(secret.decode(), text)

    def test_profile_limits_the_plan(self):
        for wanted in ("Work", "Profile 1"):
            self.run_cmd("plan", self.plan, "--profile", wanted, "--delete-unmatched")
            self.assertEqual({r["profile_name"] for r in self.rows().values()}, {"Work"}, wanted)

    def test_skip_accepts_a_profile_folder(self):
        self.run_cmd("plan", self.plan, "--skip", "Profile 1")
        self.assertEqual(self.rows()["https://github.com/session"]["note"], "--skip")

    def test_database_without_sync_tables_counts_as_synced(self):
        con = sqlite3.connect(self.personal)
        con.execute("drop table sync_entities_metadata")
        con.commit()
        con.close()
        self.plan_default()
        ex = self.rows()["https://www.example.com/login"]
        self.assertEqual((ex["synced"], ex["how"]), ("unknown", "browser"))

    def test_plan_file_is_private(self):
        Path(self.plan).write_text("old")
        os.chmod(self.plan, 0o644)
        self.plan_default()
        self.assertEqual(os.stat(self.plan).st_mode & 0o777, 0o600)

    def test_apply_deletes_file_rows_with_a_private_backup_and_lists_synced_ones(self):
        self.plan_default()
        work_before, family_before = self.work.read_bytes(), self.family.read_bytes()
        out = self.run_cmd("apply", self.plan, "--yes")
        self.assertIsNone(self.code, out)
        self.assertEqual(users(self.personal), ["alex", "alex"])  # shop and android kept
        self.assertEqual(self.work.read_bytes(), work_before)  # synced: never edited
        self.assertEqual(self.family.read_bytes(), family_before)  # --skip
        rows = self.rows()
        self.assertEqual(rows["https://www.example.com/login"]["action"], "done")
        self.assertEqual(rows["https://news.example.org/"]["action"], "done")
        self.assertEqual(rows["https://github.com/session"]["action"], "delete")
        self.assertIn('--profile-directory="Profile 1" chrome://password-manager/passwords', out)
        self.assertIn("[ ] github.com  octo", out)

    def test_checklist_lists_a_login_saved_under_several_pages_once(self):
        con = sqlite3.connect(self.work)
        con.execute("insert into logins (origin_url, signon_realm, username_value, password_value) values "
                    "('https://github.com/login', 'https://github.com/', 'octo', x'01')")
        con.commit()
        con.close()
        self.plan_default()
        out = self.run_cmd("apply", self.plan, "--yes")
        self.assertEqual(out.count("github.com  octo"), 1)
        self.assertIn("[ ] github.com  octo  (2 saved)", out)
        [bak] = self.backups(self.personal)
        self.assertEqual(os.stat(bak).st_mode & 0o777, 0o600)
        self.assertEqual(len(users(bak)), 4)
        for secret in SECRETS.values():
            self.assertNotIn(secret.decode(), out)

    def test_children_of_deleted_logins_go_too(self):
        self.plan_default()
        self.run_cmd("apply", self.plan, "--yes")
        con = sqlite3.connect(self.personal)
        orphans = [con.execute(f"select count(*) from {t} where parent_id not in (select id from logins)").fetchone()[0]
                   for t in ("password_notes", "insecure_credentials")]
        con.close()
        self.assertEqual(orphans, [0, 0])

    def test_answering_no_changes_nothing(self):
        self.plan_default()
        before, plan_before = self.personal.read_bytes(), Path(self.plan).read_text()
        self.run_cmd("apply", self.plan, answer="no")
        self.assertIn("nothing changed", str(self.code))
        self.assertEqual(self.personal.read_bytes(), before)
        self.assertEqual(Path(self.plan).read_text(), plan_before)
        self.assertEqual(self.backups(self.personal), [])

    def test_running_browser_is_not_touched(self):
        self.plan_default()
        before = self.personal.read_bytes()
        out = self.run_cmd("apply", self.plan, "--yes", is_running=True)
        self.assertEqual(self.code, 1)
        self.assertIn("is running", out)
        self.assertEqual(self.personal.read_bytes(), before)

    def test_apply_refuses_unknown_action_or_how(self):
        self.plan_default()
        before = self.personal.read_bytes()
        for field, value in (("action", "delte"), ("how", "sqlite")):
            self.plan_default()
            self.edit_plan(lambda r: r.update({field: value}) if r["url"] == "https://news.example.org/" else None)
            self.run_cmd("apply", self.plan, "--yes")
            self.assertIn(value, str(self.code))
            self.assertEqual(self.personal.read_bytes(), before)

    def test_changed_login_is_not_deleted(self):
        self.plan_default()
        con = sqlite3.connect(self.personal)
        con.execute("update logins set username_value = 'someone-else' where origin_url = 'https://news.example.org/'")
        con.commit()
        con.close()
        out = self.run_cmd("apply", self.plan, "--yes")
        self.assertEqual(self.code, 1)
        self.assertIn("changed since plan", out)
        self.assertEqual(users(self.personal), ["alex", "alex", "someone-else"])

    def test_database_that_started_syncing_is_left_alone(self):
        self.plan_default()
        con = sqlite3.connect(self.personal)
        con.execute("insert into sync_model_metadata (id, model_metadata) values (1, 'state')")
        con.commit()
        con.close()
        out = self.run_cmd("apply", self.plan, "--yes")
        self.assertEqual(self.code, 1)
        self.assertIn("syncs now", out)
        self.assertEqual(len(users(self.personal)), 4)

    def test_failure_mid_transaction_deletes_nothing(self):
        self.plan_default()
        con = sqlite3.connect(self.personal)
        con.execute("create trigger boom before delete on logins when old.username_value = 'alex-news' "
                    "begin select raise(abort, 'boom'); end")
        con.commit()
        con.close()
        out = self.run_cmd("apply", self.plan, "--yes")
        self.assertEqual(self.code, 1)
        self.assertIn("nothing deleted in this profile", out)
        self.assertEqual(len(users(self.personal)), 4)
        self.assertEqual(self.rows()["https://www.example.com/login"]["action"], "delete")

    def test_username_differing_only_in_case_is_kept_for_review(self):
        self.op.items_by_account["my.1password.com"].append(item("sh", "Shop", "https://shop.example.net", "Alex"))
        self.run_cmd("plan", self.plan, "--account", "my.1password.com", "--skip", "Family", "--delete-unmatched")
        shop = self.rows()["https://shop.example.net/"]
        self.assertEqual(shop["action"], "keep", "the browser's 'alex' may be a different account from 'Alex'")
        self.assertIn("different username case: Shop", shop["note"])
        self.assertEqual(shop["op_item_id"], "")

    def test_failed_integrity_check_fails_the_rows(self):
        self.plan_default()
        real_connect = sqlite3.connect

        class Corrupt:
            def __init__(self, con):
                self.con = con

            def execute(self, sql, *args):
                if sql == "pragma quick_check":
                    return real_connect(":memory:").execute("select '*** in database main *** Page 5: corrupt'")
                return self.con.execute(sql, *args)

            def backup(self, target, **kwargs):
                return self.con.backup(getattr(target, "con", target), **kwargs)

            def __getattr__(self, name):  # everything else goes to the real connection
                return getattr(self.con, name)

        with mock.patch.object(clear.sqlite3, "connect", lambda *a, **k: Corrupt(real_connect(*a, **k))):
            out = self.run_cmd("apply", self.plan, "--yes")
        self.assertEqual(self.code, 1)
        self.assertIn("integrity check failed after deleting (*** in database main *** Page 5: corrupt)", out)
        self.assertIn(".bak-clear-", out, "names the backup")
        self.assertEqual(self.rows()["https://www.example.com/login"]["action"], "delete", "not marked done")

    def test_rerun_after_a_stop_before_the_plan_was_saved(self):
        self.plan_default()
        with mock.patch.object(clear, "save", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.run_cmd("apply", self.plan, "--yes")
        self.assertEqual(users(self.personal), ["alex", "alex"])  # deleted, but the plan still says delete
        out = self.run_cmd("apply", self.plan, "--yes")
        self.assertIsNone(self.code, out)
        self.assertEqual(self.rows()["https://news.example.org/"]["action"], "done")
        self.assertEqual(len(self.backups(self.personal)), 1)  # nothing left to delete, so no second backup

    def test_verify_marks_browser_deletions_and_catches_returned_logins(self):
        self.plan_default()
        self.run_cmd("apply", self.plan, "--yes")
        con = sqlite3.connect(self.work)  # the user deletes it in the browser
        con.execute("delete from logins where username_value = 'octo'")
        con.commit()
        con.close()
        out = self.run_cmd("verify", self.plan)
        self.assertIsNone(self.code, out)
        self.assertEqual(self.rows()["https://github.com/session"]["action"], "done")
        self.assertIn("still to delete", out)  # work.example.com is still in the synced profile
        con = sqlite3.connect(self.personal)
        con.execute("insert into logins (origin_url, signon_realm, username_value, password_value) values "
                    "('https://news.example.org/', 'https://news.example.org/', 'alex-news', x'01')")
        con.commit()
        con.close()
        out = self.run_cmd("verify", self.plan)
        self.assertEqual(self.code, 1)
        self.assertIn("RETURNED", out)
        news = self.rows()["https://news.example.org/"]
        self.assertEqual((news["action"], news["how"]), ("delete", "browser"))

    def test_running_matches_the_browser_with_arguments(self):
        calls = []
        with mock.patch.object(clear.subprocess, "run", lambda argv, capture_output: calls.append(argv)
                               or mock.Mock(returncode=0)):
            clear.running("Google Chrome.app/Contents/MacOS/Google Chrome")
        self.assertEqual(calls[0][-1], "Google Chrome.app/Contents/MacOS/Google Chrome( |$)")


if __name__ == "__main__":
    unittest.main()
