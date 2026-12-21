"""Tests for item-renew.py with a fake `op`. Run from the repo root with ./test.sh."""

import copy
import importlib.util
import io
import json
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

spec = importlib.util.spec_from_file_location("item_renew", Path(__file__).resolve().parent.parent / "item-renew.py")
renew = importlib.util.module_from_spec(spec)
spec.loader.exec_module(renew)

# One distinct secret per field, so any leak or swap names where it came from.
SECRETS = ["Pw-Current-1", "Pw-Old-2", "Pw-Older-3", "SecretKey-A3-4", "Notes-Private-5",
           "otpauth://totp/x?secret=JBSWY3DPEHPK3PX6", "Note-Only-7", "Pw-Other-8"]


def login(item_id="old1", tags=(), files=None, category="LOGIN"):
    item = {
        "id": item_id, "title": "Alex 1Password", "category": category, "tags": list(tags),
        "vault": {"id": "vault1", "name": "Private"}, "version": 7, "created_at": "2025-01-01T00:00:00Z",
        "urls": [{"label": "website", "primary": True, "href": "https://my.example.com"}],
        "sections": [{"id": "add more"}, {"id": "s1", "label": "Account"}],
        "fields": [
            {"id": "username", "type": "STRING", "purpose": "USERNAME", "label": "username",
             "value": "alex@example.com", "reference": "op://Private/old1/username"},
            {"id": "password", "type": "CONCEALED", "purpose": "PASSWORD", "label": "password",
             "value": SECRETS[0], "reference": "op://Private/old1/password",
             "password_details": {"strength": "GOOD", "history": [SECRETS[1], SECRETS[2]]}},
            {"id": "notesPlain", "type": "STRING", "purpose": "NOTES", "label": "notesPlain", "value": SECRETS[4]},
            {"id": "k1", "type": "CONCEALED", "label": "Secret Key", "value": SECRETS[3],
             "section": {"id": "s1", "label": "Account"}},
            {"id": "TOTP_1", "type": "OTP", "label": "one-time password", "value": SECRETS[5], "totp": "123456",
             "section": {"id": "add more"}},
            {"id": "empty1", "type": "STRING", "label": "unused"},
        ],
    }
    if files is not None:
        item["files"] = files
    return item


class FakeOp:
    """Stands in for subprocess.run running `op`: holds items, creates copies from templates, deletes.

    mangle(template) can change what a create stores, to simulate `op` dropping or altering something.
    fail_create: the create fails, echoing every secret in the template, as a worst case for leaks.
    """

    def __init__(self, items, mangle=None, fail_create=False, fail_delete=False, echo="ascii", readback=None):
        """echo: how a failed create echoes the template: "ascii" (JSON with \\u escapes), "unicode" (JSON
        without them) or "raw" (each value as is). readback: "fail" (reading the new copy fails, echoing its
        password) or "garbage" (reading it prints something that isn't an item)."""
        self.items = {i["id"]: i for i in items}
        self.mangle, self.fail_create, self.fail_delete = mangle, fail_create, fail_delete
        self.echo, self.readback = echo, readback
        self.creates, self.deletes, self.calls = [], [], []

    def __call__(self, argv, input=None, stdin=None, capture_output=True, text=True):
        assert argv[0] == "op"
        assert input is not None or stdin is subprocess.DEVNULL, "op must not inherit stdin"
        assert argv[-2:] == ["--account", "my.1password.com"]
        args = argv[1:-2]
        self.calls.append(args)
        if args[:2] == ["item", "get"]:
            assert input is None, "item get must not get a template"
            item = self.items.get(args[2])
            if item and args[2].startswith("new") and self.readback == "fail":
                pw = next(f["value"] for f in item["fields"] if f["id"] == "password")
                return subprocess.CompletedProcess(argv, 1, "", "[ERROR] could not read item, password " + pw)
            if item and args[2].startswith("new") and self.readback == "garbage":
                return subprocess.CompletedProcess(argv, 0, "<html>not json", "")
            if not item:
                return subprocess.CompletedProcess(argv, 1, "", f"[ERROR] \"{args[2]}\" isn't an item")
            return subprocess.CompletedProcess(argv, 0, json.dumps(item), "")
        if args[:2] == ["item", "create"]:
            assert args[-1] == "-" and input is not None, "the template goes on stdin"
            t = json.loads(input)
            self.creates.append((args, t))
            if self.fail_create:
                shown = {"ascii": json.dumps(t), "unicode": json.dumps(t, ensure_ascii=False),
                         "raw": " ".join(str(f.get("value", "")) for f in t["fields"])}[self.echo]
                return subprocess.CompletedProcess(argv, 1, "", "[ERROR] bad template: " + shown)
            new = copy.deepcopy(t)
            if self.mangle:
                self.mangle(new)
            new["id"] = f"new{len(self.creates)}"
            new["vault"] = {"id": args[args.index("--vault") + 1], "name": "Private"}
            self.items[new["id"]] = new
            return subprocess.CompletedProcess(argv, 0, json.dumps({"id": new["id"]}), "")
        if args[:2] == ["item", "delete"]:
            assert input is None
            if self.fail_delete:
                return subprocess.CompletedProcess(argv, 1, "", "[ERROR] delete refused")
            self.deletes.append(args)
            self.items.pop(args[2], None)
            return subprocess.CompletedProcess(argv, 0, "", "")
        raise AssertionError(argv)


class ItemRenewTest(unittest.TestCase):
    def run_cmd(self, fake, *argv, answer="yes"):
        """Run main() and return stdout + stderr; the exit code is kept in self.code (None for a normal return)."""
        out = io.StringIO()
        self.code = None
        with mock.patch.object(renew.subprocess, "run", fake), mock.patch.object(renew.time, "sleep", lambda s: None), \
                mock.patch.object(sys, "argv", ["item-renew.py", *argv]), \
                mock.patch("builtins.input", lambda prompt="": answer), redirect_stdout(out), redirect_stderr(out):
            try:
                renew.main()
            except SystemExit as e:
                self.code = e.code
        text = out.getvalue()
        for s in SECRETS:
            self.assertNotIn(s, text)
            self.assertNotIn(json.dumps(s)[1:-1], text)
        return text

    def test_copy_carries_every_field_and_no_history(self):
        fake = FakeOp([login()])
        text = self.run_cmd(fake, "old1", "--no-passkey")
        self.assertIsNone(self.code)
        (args, t), = fake.creates
        self.assertEqual(args[:4], ["item", "create", "--vault", "vault1"])
        values = {f.get("label"): f.get("value") for f in t["fields"]}
        self.assertEqual(values["password"], SECRETS[0])
        self.assertEqual(values["Secret Key"], SECRETS[3])
        self.assertEqual(values["notesPlain"], SECRETS[4])
        self.assertEqual(values["one-time password"], SECRETS[5])
        sent = json.dumps(t)
        for gone in ("password_details", "history", SECRETS[1], SECRETS[2], "reference", "\"totp\":", "old1", "created_at"):
            self.assertNotIn(gone, sent)
        self.assertEqual(t["urls"], [{"label": "website", "primary": True, "href": "https://my.example.com"}])
        self.assertEqual(t["sections"], [{"id": "add more"}, {"id": "s1", "label": "Account"}])
        self.assertIn("old1", fake.items, "old item kept without --delete-old")
        self.assertEqual(fake.deletes, [])
        self.assertIn("-> new1", text)
        self.assertIn("drops 2 earlier passwords", text)

    def test_delete_old_after_the_copy_checks_out(self):
        fake = FakeOp([login()])
        self.run_cmd(fake, "old1", "--no-passkey", "--delete-old")
        self.assertIsNone(self.code)
        self.assertEqual(fake.deletes, [["item", "delete", "old1", "--vault", "vault1"]])
        self.assertLess([c[:2] for c in fake.calls].index(["item", "create"]),
                        [c[:2] for c in fake.calls].index(["item", "delete"]))

    def test_refuses_without_no_passkey(self):
        fake = FakeOp([login()])
        text = self.run_cmd(fake, "old1", "--delete-old")
        self.assertIn("--no-passkey", str(self.code))
        self.assertEqual(fake.calls, [])
        self.assertEqual(text, "")

    def test_refuses_items_tagged_with_a_passkey(self):
        fake = FakeOp([login(tags=["Family", "HasPasskey"])])
        text = self.run_cmd(fake, "old1", "--no-passkey", "--delete-old")
        self.assertEqual(self.code, 1)
        self.assertIn("passkey", text)
        self.assertEqual((fake.creates, fake.deletes), ([], []))

    def test_refuses_items_with_attachments(self):
        fake = FakeOp([login(files=[{"id": "f1", "name": "scan.pdf", "size": 10}])])
        text = self.run_cmd(fake, "old1", "--no-passkey")
        self.assertEqual(self.code, 1)
        self.assertIn("attachments", text)
        self.assertEqual(fake.creates, [])

    def test_refuses_documents(self):
        fake = FakeOp([login(category="DOCUMENT")])
        self.run_cmd(fake, "old1", "--no-passkey")
        self.assertEqual(self.code, 1)
        self.assertEqual(fake.creates, [])

    def test_a_refused_item_does_not_stop_the_others(self):
        fake = FakeOp([login(), login("old2", tags=["HasPasskey"])])
        text = self.run_cmd(fake, "old1", "old2", "--no-passkey")
        self.assertEqual(self.code, 1)
        self.assertEqual(len(fake.creates), 1)
        self.assertIn("1 renewed, 1 failed or skipped", text)

    def test_stops_unless_confirmed(self):
        fake = FakeOp([login()])
        self.run_cmd(fake, "old1", "--no-passkey", "--delete-old", answer="no")
        self.assertIn("nothing changed", str(self.code))
        self.assertEqual((fake.creates, fake.deletes), ([], []))

    def test_keeps_the_old_item_when_the_copy_lost_a_field(self):
        def drop_secret_key(t):
            t["fields"] = [f for f in t["fields"] if f.get("label") != "Secret Key"]
        fake = FakeOp([login()], mangle=drop_secret_key)
        text = self.run_cmd(fake, "old1", "--no-passkey", "--delete-old")
        self.assertEqual(self.code, 1)
        self.assertIn("Account.Secret Key", text)
        self.assertEqual(fake.deletes, [])

    def test_keeps_the_old_item_when_a_value_changed(self):
        def change_password(t):
            next(f for f in t["fields"] if f["id"] == "password")["value"] = SECRETS[7]
        fake = FakeOp([login()], mangle=change_password)
        text = self.run_cmd(fake, "old1", "--no-passkey", "--delete-old")
        self.assertEqual(self.code, 1)
        self.assertIn("values differ", text)
        self.assertEqual(fake.deletes, [])

    def test_keeps_the_old_item_when_websites_or_tags_differ(self):
        for name, mangle in (("websites", lambda t: t.update(urls=[])), ("tags", lambda t: t.update(tags=["x"]))):
            with self.subTest(name):
                fake = FakeOp([login(tags=["Family"])], mangle=mangle)
                text = self.run_cmd(fake, "old1", "--no-passkey", "--delete-old")
                self.assertEqual(self.code, 1)
                self.assertIn(name, text)
                self.assertEqual(fake.deletes, [])

    def test_keeps_the_old_item_when_the_copy_has_history(self):
        def add_history(t):
            next(f for f in t["fields"] if f["id"] == "password")["password_details"] = {"history": [SECRETS[1]]}
        fake = FakeOp([login()], mangle=add_history)
        text = self.run_cmd(fake, "old1", "--no-passkey", "--delete-old")
        self.assertEqual(self.code, 1)
        self.assertIn("still has password history", text)
        self.assertEqual(fake.deletes, [])

    def test_create_errors_are_redacted_in_every_spelling(self):
        for echo in ("ascii", "unicode", "raw"):
            with self.subTest(echo=echo):
                item = login()
                item["fields"][2]["value"] = SECRETS[6] + " café \"quoted\""
                fake = FakeOp([item], fail_create=True, echo=echo)
                text = self.run_cmd(fake, "old1", "--no-passkey", "--delete-old")
                self.assertEqual(self.code, 1)
                self.assertIn("<secret>", text)
                self.assertNotIn("café", text)
                self.assertEqual(fake.deletes, [])

    def test_failed_read_back_keeps_both_items_and_is_redacted(self):
        fake = FakeOp([login()], readback="fail")
        text = self.run_cmd(fake, "old1", "--no-passkey", "--delete-old")
        self.assertEqual(self.code, 1)
        self.assertIn("could not read back new1", text)
        self.assertIn("<secret>", text)
        self.assertEqual(fake.deletes, [])
        self.assertEqual(set(fake.items), {"old1", "new1"})

    def test_read_back_that_is_not_an_item_fails_that_item_only(self):
        fake = FakeOp([login(), login("old2")], readback="garbage")
        text = self.run_cmd(fake, "old1", "old2", "--no-passkey", "--delete-old")
        self.assertEqual(self.code, 1)
        self.assertEqual(text.count("op's output was not an item"), 2, "the second item is still tried")
        self.assertIn("0 renewed, 2 failed", text)
        self.assertEqual(fake.deletes, [])

    def test_a_failed_delete_is_reported(self):
        fake = FakeOp([login()], fail_delete=True)
        text = self.run_cmd(fake, "old1", "--no-passkey", "--delete-old")
        self.assertEqual(self.code, 1)
        self.assertIn("could not delete old item old1", text)

    def test_conflict_retries_warn_about_a_possible_extra_copy(self):
        fake = FakeOp([login()])
        real_call, answers = fake.__call__, iter([True])

        def conflict_once(argv, **kw):
            if argv[1:3] == ["item", "create"] and next(answers, False):
                return subprocess.CompletedProcess(argv, 1, "", "[ERROR] (409) Conflict")
            return real_call(argv, **kw)
        text = self.run_cmd(conflict_once, "old1", "--no-passkey")
        self.assertIsNone(self.code)
        self.assertIn("answered Conflict 1 times", text)
        self.assertEqual(len(fake.creates), 1)

    def test_item_that_isnt_json_is_skipped_without_stopping_the_rest(self):
        fake = FakeOp([login()])
        real_call = fake.__call__

        def garbled(argv, **kw):
            if argv[1:4] == ["item", "get", "bad1"]:
                return subprocess.CompletedProcess(argv, 0, "<html>", "")
            return real_call(argv, **kw)
        text = self.run_cmd(garbled, "bad1", "old1", "--no-passkey")
        self.assertEqual(self.code, 1)
        self.assertIn("SKIP  bad1: op's output was not an item", text)
        self.assertEqual(len(fake.creates), 1)

    def test_item_missing_category_or_vault_is_skipped_without_stopping_the_rest(self):
        no_category, no_vault = login("bad1"), login("bad2")
        del no_category["category"]
        del no_vault["vault"]["id"]
        fake = FakeOp([no_category, no_vault, login()])
        text = self.run_cmd(fake, "bad1", "bad2", "old1", "--no-passkey")
        self.assertEqual(self.code, 1)
        self.assertIn("SKIP  bad1: op's output was not an item", text)
        self.assertIn("SKIP  bad2: op's output was not an item", text)
        self.assertEqual(len(fake.creates), 1)

    def test_unknown_item_is_skipped(self):
        fake = FakeOp([])
        text = self.run_cmd(fake, "nope", "--no-passkey")
        self.assertEqual(self.code, 1)
        self.assertIn("SKIP  nope", text)
        self.assertEqual(fake.creates, [])

    def test_op_relabelling_a_built_in_field_is_a_note_not_a_difference(self):
        def relabel(t):  # op calls the USERNAME field "username" whatever the template says
            next(f for f in t["fields"] if f.get("purpose") == "USERNAME")["label"] = "username"
        item = login()
        item["fields"][0]["label"] = "email"
        fake = FakeOp([item], mangle=relabel)
        text = self.run_cmd(fake, "old1", "--no-passkey", "--delete-old")
        self.assertIsNone(self.code)
        self.assertIn("email -> username", text)
        self.assertEqual(len(fake.deletes), 1)

    def test_a_relabelled_custom_field_is_a_difference(self):
        def relabel(t):
            next(f for f in t["fields"] if f.get("label") == "Secret Key")["label"] = "Key"
        fake = FakeOp([login()], mangle=relabel)
        text = self.run_cmd(fake, "old1", "--no-passkey", "--delete-old")
        self.assertEqual(self.code, 1)
        self.assertIn("Account.Secret Key", text)
        self.assertEqual(fake.deletes, [])

    def test_empty_fields_do_not_count_as_differences(self):
        def drop_empty(t):
            t["fields"] = [f for f in t["fields"] if f.get("value")]
        fake = FakeOp([login()], mangle=drop_empty)
        self.run_cmd(fake, "old1", "--no-passkey")
        self.assertIsNone(self.code)


if __name__ == "__main__":
    unittest.main()
