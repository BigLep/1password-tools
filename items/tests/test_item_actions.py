"""Tests for item-actions.py with a fake `op`. Run from the repo root with ./test.sh."""

import csv
import importlib.util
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

spec = importlib.util.spec_from_file_location("item_actions", Path(__file__).resolve().parent.parent / "item-actions.py")
actions = importlib.util.module_from_spec(spec)
spec.loader.exec_module(actions)

FIELDS = ["action", "item_id", "title", "value"]


class FakeOp:
    """Stands in for subprocess.run for `op`, keeping the changing commands it was given."""

    def __init__(self, items, otp=(), fail=()):
        self.items, self.otp, self.fail, self.changes = items, set(otp), set(fail), []

    def __call__(self, argv, capture_output=True, text=True, stdin=None):
        assert argv[0] == "op" and stdin is subprocess.DEVNULL, "op must not inherit stdin"
        command = argv[1:-2]
        if command[:2] == ["item", "list"]:
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(self.items), stderr="")
        if command[:2] == ["item", "get"]:
            fields = [{"type": "OTP" if command[2] in self.otp else "STRING", "value": "Fake-Secret"}]
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps({"fields": fields}), stderr="")
        if command[2] in self.fail:
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="[ERROR] nope")
        self.changes.append(command)
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")


class ItemActionsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / "actions.csv")
        self.items = [{"id": "a", "title": "example.com", "tags": ["Old"]},
                      {"id": "p", "title": "Passkey site", "tags": ["Sort/HasPasskey"]}]

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, *rows):
        with open(self.path, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(FIELDS)
            w.writerows(rows)

    def run_main(self, fake, answer="yes"):
        out = io.StringIO()
        self.code = None
        with mock.patch.object(actions.subprocess, "run", fake), mock.patch("builtins.input", lambda p="": answer), \
                mock.patch.object(sys, "argv", ["item-actions.py", self.path]), redirect_stdout(out), redirect_stderr(out):
            try:
                actions.main()
            except SystemExit as e:
                self.code = e.code
        return out.getvalue()

    def statuses(self):
        with open(self.path, newline="") as f:
            return [r.get("status") or "" for r in csv.DictReader(f)]

    def test_each_action_and_several_rows_for_one_item(self):
        self.write(["title", "a", "example.com", "Example (alex)"], ["tag", "a", "example.com", "New"],
                   ["url", "a", "example.com", "https://example.com"], ["field", "a", "example.com", "phone=555"],
                   ["archive", "a", "example.com", "Archive/Merged"])
        fake = FakeOp(self.items)
        out = self.run_main(fake)
        self.assertEqual(fake.changes, [
            ["item", "edit", "a", "--title", "Example (alex)"], ["item", "edit", "a", "--tags", "Old,New"],
            ["item", "edit", "a", "--url", "https://example.com"], ["item", "edit", "a", "phone[text]=555"],
            ["item", "edit", "a", "--tags", "Old,New,Archive/Merged"], ["item", "delete", "a", "--archive"]])
        self.assertEqual(self.statuses(), ["done"] * 5)
        self.assertNotIn("Fake-Secret", out + Path(self.path).read_text())
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)

    def test_passkey_items_may_only_be_renamed_or_tagged(self):
        self.write(*[[a, "p", "Passkey site", v] for a, v in
                     (("delete", ""), ("archive", ""), ("field", "n=1"), ("url", "https://x.example"), ("tag", "T"))])
        fake = FakeOp(self.items)
        self.run_main(fake)
        self.assertEqual([c[3] for c in fake.changes], ["--tags"])
        self.assertEqual(self.code, 1)

    def test_untag_removes_only_the_named_tags(self):
        self.items[0]["tags"] = ["Old", "Import 1", "Keep", "Import 2"]
        self.items[1]["tags"] = ["Sort/HasPasskey", "Import 1"]
        self.write(["untag", "a", "example.com", "Import 1, Import 2,Absent"], ["tag", "a", "example.com", "New"],
                   ["untag", "a", "example.com", "Absent"], ["untag", "p", "Passkey site", "Import 1"])
        fake = FakeOp(self.items)
        self.run_main(fake)
        self.assertEqual(fake.changes, [["item", "edit", "a", "--tags", "Old,Keep"],
                                        ["item", "edit", "a", "--tags", "Old,Keep,New"],
                                        ["item", "edit", "p", "--tags", "Sort/HasPasskey"]])
        self.assertEqual(self.statuses(), ["done"] * 4)

    def test_untag_refuses_to_remove_every_tag(self):
        self.write(["untag", "a", "example.com", "Old"])
        fake = FakeOp(self.items)
        self.run_main(fake)
        self.assertEqual((fake.changes, self.statuses(), self.code), ([], [""], 1))

    def test_an_item_with_a_one_time_password_is_not_archived_or_deleted(self):
        self.write(["delete", "a", "example.com", ""], ["archive", "a", "example.com", ""])
        fake = FakeOp(self.items, otp=["a"])
        self.run_main(fake)
        self.assertEqual((fake.changes, self.statuses()), ([], ["", ""]))

    def test_a_changed_title_or_missing_item_is_refused(self):
        self.write(["delete", "a", "something else", ""], ["delete", "gone", "x", ""])
        fake = FakeOp(self.items)
        self.run_main(fake)
        self.assertEqual((fake.changes, self.code), ([], 1))

    def test_answering_no_changes_nothing(self):
        self.write(["delete", "a", "example.com", ""])
        fake = FakeOp(self.items)
        self.run_main(fake, answer="no")
        self.assertEqual((fake.changes, self.statuses()), ([], [""]))

    def test_a_bad_row_stops_everything(self):
        for row in (["remove", "a", "example.com", ""], ["field", "a", "example.com", "password=x"],
                    ["field", "a", "example.com", "a.b=x"], ["title", "a", "example.com", ""],
                    ["tag", "a", "example.com", "a,b"], ["untag", "a", "example.com", ""],
                    ["untag", "p", "Passkey site", "Sort/HasPasskey"], ["delete", "--vault", "example.com", ""]):
            self.write(["delete", "a", "example.com", ""], row)
            fake = FakeOp(self.items)
            self.run_main(fake)
            self.assertEqual(fake.changes, [], row)
            self.assertIn("row 2", str(self.code), row)

    def test_rerun_applies_only_what_failed(self):
        self.items.append({"id": "b", "title": "B"})
        self.write(["title", "a", "example.com", "A"], ["title", "b", "B", "Bee"])
        self.run_main(FakeOp(self.items, fail=["b"]))
        self.assertEqual(self.statuses(), ["done", ""])
        again = FakeOp(self.items)
        self.run_main(again)
        self.assertEqual(again.changes, [["item", "edit", "b", "--title", "Bee"]])


if __name__ == "__main__":
    unittest.main()
