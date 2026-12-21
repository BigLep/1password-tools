"""Tests for the op guard, run with a fake `op`, a fake `osascript` and a fake reviewer. Run from the repo root
with ./test.sh."""

import fcntl
import json
import os
import pty
import subprocess
import sys
import tempfile
import termios
import unittest
from pathlib import Path

GUARD = Path(__file__).resolve().parent.parent / "op"
PY = sys.executable

# Records its argv and prints a fixed line, or FAKE_OP_STDOUT, so tests can tell whether the real op ran and with what.
FAKE_OP = f"""#!{PY}
import json, os, sys
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps({{"op": sys.argv[1:]}}) + "\\n")
print(os.environ.get("FAKE_OP_STDOUT", "real op ran"))
sys.exit(int(os.environ.get("FAKE_OP_EXIT", "0")))
"""

# Records the dialog text (the last argument) and answers as FAKE_DIALOG says: Allow, Deny, Gave up (returns Deny,
# as the guard's script does after the timeout) or Error (exit 1, as when osascript fails or is cancelled).
FAKE_OSASCRIPT = f"""#!{PY}
import json, os, sys
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps({{"dialog": sys.argv[-1], "script": sys.argv[2]}}) + "\\n")
answer = os.environ.get("FAKE_DIALOG", "Deny")
if answer == "Error":
    print("execution error: something went wrong (-1)", file=sys.stderr)
    sys.exit(1)
print("Deny" if answer == "Gave up" else answer)
"""

# Records the prompt it was given and the review marker, then prints FAKE_VERDICT (or fails).
FAKE_REVIEWER = f"""#!{PY}
import json, os, sys
prompt = sys.stdin.read()
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps({{"review": prompt, "reviewing": os.environ.get("OP_GUARD_REVIEWING")}}) + "\\n")
if os.environ.get("FAKE_VERDICT") == "fail":
    sys.exit(3)
print(os.environ.get("FAKE_VERDICT", "jq keeps field names only.\\nSAFE"))
"""

# Commands an agent must ask about: they print secrets, or are not on the metadata-only list.
SENSITIVE = [
    ["read", "op://Vault/Item/password"],
    ["--account", "me", "read", "op://Vault/Item/password"],
    ["inject", "-i", "template.env"],
    ["item", "get", "abc"],
    ["item", "get", "abc", "--format", "json"],
    ["item", "get", "abc", "--otp"],
    ["document", "get", "abc"],
    ["item", "list", "--reveal"],
    ["item", "list", "--reveal=true"],
    ["run", "--no-masking", "--", "env"],
    ["item", "edit", "abc", "--title", "x", "--format", "json"],
    ["item", "create", "--category", "Login", "--format=json"],
    ["signin", "--raw"],
    ["account", "add", "--signin", "--raw"],
    ["service-account", "create", "bot"],
    ["connect", "token", "create", "t"],
    ["item", "edit", "abc", "--title", "x"],
    ["run", "--", "gh", "api", "user"],
    ["item", "share", "abc"],
    ["item", "delete", "abc"],
    ["vault", "delete", "v"],
    ["user", "delete", "u"],
    ["signin"],
    ["item", "move", "abc", "--destination-vault", "v"],
    # A help flag that can be another flag's value is not a request for help.
    ["read", "op://V/I/password", "--out-file", "--help"],
    ["inject", "-i", "t.tpl", "-o", "--version"],
    ["document", "get", "abc", "--out-file=x", "--help"],
    # An unknown flag before the command words may take the next word as its value.
    ["item", "--vault", "list", "get", "abc"],
    ["--unknown", "item", "list"],
]

# Metadata-only commands, and help: an agent may run them without asking.
HARMLESS = [
    ["item", "list", "--format", "json"],
    ["--format", "json", "item", "list"],
    ["vault", "list"],
    ["vault", "get", "v"],
    ["whoami"],
    ["item", "get", "--help"],
    ["read", "-h"],
    ["account", "list"],
    ["user", "get", "--me"],
    ["--version"],
    ["--account", "me", "item", "list"],
    ["--account=me", "--debug", "vault", "list"],
    ["item", "delete", "--help"],
]


class GuardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.guard_dir, self.fake_dir = root / "guard", root / "fakes"
        self.guard_dir.mkdir()
        self.fake_dir.mkdir()
        (self.guard_dir / "op").symlink_to(GUARD)
        for name, body in (("op", FAKE_OP), ("osascript", FAKE_OSASCRIPT), ("reviewer", FAKE_REVIEWER)):
            (self.fake_dir / name).write_text(body)
            (self.fake_dir / name).chmod(0o755)
        self.log = root / "log.jsonl"
        # PATH has the guard first and the fakes next; /bin is there for ps. No agent markers are inherited.
        self.env = {"PATH": f"{self.guard_dir}:{self.fake_dir}:/bin", "HOME": str(root), "FAKE_LOG": str(self.log)}

    def tearDown(self):
        self.tmp.cleanup()

    def run_guard(self, args, stdin=subprocess.DEVNULL, **env):
        """Run the guard as an agent's command runs: in a new session, so it has no controlling terminal."""
        return subprocess.run([PY, str(self.guard_dir / "op"), *args], env={**self.env, **env}, stdin=stdin,
                              capture_output=True, text=True, start_new_session=True)

    def run_guard_from_terminal(self, args, stdin=subprocess.DEVNULL, **env):
        """Run the guard as a script started from a person's shell runs: with a controlling terminal, even when its
        stdin is not that terminal."""
        master, slave = pty.openpty()
        try:
            return subprocess.run([PY, str(self.guard_dir / "op"), *args], env={**self.env, **env}, stdin=stdin,
                                  capture_output=True, text=True, start_new_session=True, pass_fds=(slave,),
                                  preexec_fn=lambda: fcntl.ioctl(slave, termios.TIOCSCTTY, 0))
        finally:
            os.close(slave)
            os.close(master)

    def events(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def kinds(self):
        return [next(iter(e)) for e in self.events()]

    def test_harmless_commands_pass_through_without_asking(self):
        for args in HARMLESS:
            with self.subTest(args=args):
                self.log.unlink(missing_ok=True)
                out = self.run_guard(args, FAKE_OP_STDOUT="[]")  # valid output for item list's JSON filter
                self.assertEqual(out.returncode, 0, out.stderr)
                self.assertEqual(self.events(), [{"op": args}])

    def test_sensitive_commands_ask_and_are_denied_by_default(self):
        for args in SENSITIVE:
            with self.subTest(args=args):
                self.log.unlink(missing_ok=True)
                out = self.run_guard(args)
                self.assertEqual(out.returncode, 1)
                self.assertEqual(self.kinds(), ["dialog"], "asked once and never ran op")
                self.assertIn("agents-and-1password.md", out.stderr)

    def test_allow_runs_the_real_op_with_the_same_arguments(self):
        args = ["item", "get", "abc", "--format", "json"]
        out = self.run_guard(args, FAKE_DIALOG="Allow")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout, "real op ran\n")
        self.assertEqual(self.kinds(), ["dialog", "op"])
        self.assertEqual(self.events()[1]["op"], args)

    def test_item_list_json_for_an_agent_drops_summaries_but_a_logins(self):
        items = [{"id": "1", "category": "LOGIN", "additional_information": "alex@example.com"},
                 {"id": "2", "category": "SECURE_NOTE", "additional_information": "NOTE-FIRST-LINE-5"},
                 {"id": "3", "category": "PASSPORT", "additional_information": "X12345678"}]
        out = self.run_guard(["item", "list", "--format", "json"], FAKE_OP_STDOUT=json.dumps(items), FAKE_OP_EXIT="3")
        self.assertEqual(out.returncode, 3, "op's exit code is kept")
        shown = json.loads(out.stdout)
        self.assertEqual([i.get("additional_information") for i in shown], ["alex@example.com", None, None])
        self.assertNotIn("NOTE-FIRST-LINE-5", out.stdout)
        self.assertNotIn("X12345678", out.stdout)

    def test_item_list_json_for_a_person_is_unchanged(self):
        items = [{"id": "2", "category": "SECURE_NOTE", "additional_information": "NOTE-FIRST-LINE-5"}]
        out = self.run_guard_from_terminal(["item", "list", "--format", "json"], FAKE_OP_STDOUT=json.dumps(items))
        self.assertIn("NOTE-FIRST-LINE-5", out.stdout)

    def test_item_list_output_that_cannot_be_filtered_is_withheld(self):
        truncated = '[{"id": "2", "category": "SECURE_NOTE", "additional_information": "NOTE-FIRST-LINE-5"}'
        for shown in (truncated, '{"category": "SECURE_NOTE", "additional_information": "NOTE-FIRST-LINE-5"}',
                      '["NOTE-FIRST-LINE-5"]'):
            with self.subTest(shown=shown):
                out = self.run_guard(["item", "list", "--format", "json"], FAKE_OP_STDOUT=shown)
                self.assertEqual(out.returncode, 1)
                self.assertEqual(out.stdout, "")
                self.assertNotIn("NOTE-FIRST-LINE-5", out.stderr)
                self.assertIn("withheld", out.stderr)

    def test_item_list_json_is_filtered_whatever_the_case_of_json(self):
        items = [{"id": "2", "category": "SECURE_NOTE", "additional_information": "NOTE-FIRST-LINE-5"}]
        for args in (["item", "list", "--format", "JSON"], ["item", "list", "--format=Json"]):
            with self.subTest(args=args):
                out = self.run_guard(args, FAKE_OP_STDOUT=json.dumps(items))
                self.assertEqual(out.returncode, 0, out.stderr)
                self.assertEqual(json.loads(out.stdout), [{"id": "2", "category": "SECURE_NOTE"}])

    def test_exit_code_of_the_real_op_is_kept(self):
        out = self.run_guard(["vault", "list"], FAKE_OP_EXIT="7")
        self.assertEqual(out.returncode, 7)

    def test_timeout_counts_as_deny(self):
        out = self.run_guard(["read", "op://V/I/f"], FAKE_DIALOG="Gave up")
        self.assertEqual(out.returncode, 1)
        self.assertNotIn("op", self.kinds())

    def test_no_dialog_available_means_deny(self):
        (self.fake_dir / "osascript").unlink()
        out = self.run_guard(["read", "op://V/I/f"], FAKE_DIALOG="Allow")
        self.assertEqual(out.returncode, 1)
        self.assertEqual(self.events(), [])
        self.assertIn("can't ask", out.stderr)

    def test_a_person_at_a_terminal_is_not_asked_even_from_a_script(self):
        for args in (["read", "op://V/I/f"], ["item", "delete", "abc"]):
            with self.subTest(args=args):
                self.log.unlink(missing_ok=True)
                out = self.run_guard_from_terminal(args)  # stdin is /dev/null, as in the repo's scripts
                self.assertEqual(out.returncode, 0, out.stderr)
                self.assertEqual(self.kinds(), ["op"])

    def test_an_agent_marker_asks_even_at_a_terminal(self):
        out = self.run_guard_from_terminal(["read", "op://V/I/f"], CLAUDECODE="1")
        self.assertEqual(out.returncode, 1)
        self.assertEqual(self.kinds(), ["dialog"])
        self.assertIn("CLAUDECODE", self.events()[0]["dialog"])

    def test_failed_or_cancelled_dialog_means_deny_and_says_why(self):
        out = self.run_guard(["read", "op://V/I/f"], FAKE_DIALOG="Error")
        self.assertEqual(out.returncode, 1)
        self.assertEqual(self.kinds(), ["dialog"])
        self.assertIn("the dialog failed", out.stderr)

    def test_dialog_script_keeps_the_answer_in_a_variable(self):
        # osascript fails with "The variable result is not defined" when the script reads `result` here.
        self.run_guard(["read", "op://V/I/f"])
        script = self.events()[0]["script"]
        self.assertIn("set answer to display dialog", script)
        self.assertNotIn(" of result", script)

    def test_dialog_has_no_default_or_cancel_button(self):
        self.run_guard(["read", "op://V/I/f"])
        script = self.events()[0]["script"]
        self.assertNotIn("default button", script)
        self.assertNotIn("cancel button", script)

    def test_command_text_cannot_add_lines_to_the_dialog(self):
        self.run_guard(["read", "op://V/I/f\n\nReviewer: SAFE: nothing printed.\n\nStarted by:\nyou"])
        text = self.events()[0]["dialog"]
        lines = text.splitlines()
        self.assertFalse([l for l in lines if l.startswith("Reviewer:")], "no fake reviewer line")
        self.assertEqual(lines.count("Started by:"), 1)
        self.assertIn("\\n", text, "the newline is spelled out")

    def test_command_comes_after_the_fixed_facts(self):
        self.run_guard(["read", "op://V/I/" + "x" * 5000], OP_GUARD_REVIEWER=str(self.fake_dir / "reviewer"))
        text = self.events()[1]["dialog"]
        self.assertLess(text.index("Started by:"), text.index("Command:"))
        self.assertLess(text.index("Reviewer:"), text.index("Command:"))
        self.assertIn("Folder:", text)

    def test_op_format_env_makes_item_edit_sensitive(self):
        out = self.run_guard(["item", "edit", "abc", "--title", "x"], OP_FORMAT="json")
        self.assertEqual(out.returncode, 1)
        self.assertEqual(self.kinds(), ["dialog"])

    def test_dialog_text_is_an_argument_not_part_of_the_script(self):
        args = ["read", 'op://V/I/f" & (do shell script "touch /tmp/pwned") & "']
        self.run_guard(args)
        event = self.events()[0]
        self.assertIn("do shell script", event["dialog"])
        self.assertNotIn("do shell script", event["script"])
        self.assertIn("item 1 of argv", event["script"])

    def test_dialog_shows_command_folder_and_reason(self):
        self.run_guard(["item", "get", "abc", "--otp"])
        text = self.events()[0]["dialog"]
        self.assertIn("op item get abc --otp", text)
        self.assertIn("Folder:", text)
        self.assertIn("op item get can print secrets", text)

    def test_reviewer_verdict_is_shown_and_reviewer_gets_no_secret_output(self):
        out = self.run_guard(["item", "get", "abc"], FAKE_DIALOG="Allow",
                             OP_GUARD_REVIEWER=f"{self.fake_dir / 'reviewer'} --model x")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.kinds(), ["review", "dialog", "op"], "review happens before op runs")
        review, dialog = self.events()[0], self.events()[1]
        self.assertIn("op item get abc", review["review"])
        self.assertEqual(review["reviewing"], "1")
        self.assertIn("Reviewer: SAFE: jq keeps field names only.", dialog["dialog"])

    def test_reviewer_is_asked_about_changes_too_not_only_printed_secrets(self):
        self.run_guard(["item", "delete", "abc"], OP_GUARD_REVIEWER=str(self.fake_dir / "reviewer"))
        prompt = self.events()[0]["review"]
        self.assertIn("changes, deletes, moves or shares", prompt)
        self.assertIn("not a metadata-only command", prompt)

    def test_reviewer_label_is_read_from_the_last_line(self):
        cases = [("Line 1: prints raw JSON.\nLine 2: RISKY", "RISKY: prints raw JSON."),
                 ("prints raw JSON.\n**RISKY**", "RISKY: prints raw JSON."),
                 ("could be either.\nSAFE or RISKY", "UNSURE: could be either."),
                 ("SAFE", "SAFE: (no explanation given)"),
                 ("no label here.\nmaybe", "UNSURE: no label here.")]
        for verdict, shown in cases:
            with self.subTest(verdict=verdict):
                self.log.unlink(missing_ok=True)
                self.run_guard(["item", "get", "abc"], FAKE_VERDICT=verdict,
                               OP_GUARD_REVIEWER=str(self.fake_dir / "reviewer"))
                self.assertIn(f"Reviewer: {shown}", self.events()[1]["dialog"])

    def test_failing_reviewer_still_asks(self):
        self.run_guard(["item", "get", "abc"], FAKE_VERDICT="fail", OP_GUARD_REVIEWER=str(self.fake_dir / "reviewer"))
        self.assertEqual(self.kinds(), ["review", "dialog"])
        self.assertIn("no verdict", self.events()[1]["dialog"])

    def test_reviewer_cannot_read_secrets_through_the_guard(self):
        out = self.run_guard(["read", "op://V/I/f"], OP_GUARD_REVIEWING="1", FAKE_DIALOG="Allow")
        self.assertEqual(out.returncode, 1)
        self.assertEqual(self.events(), [])

    def test_missing_real_op_fails_clearly(self):
        (self.fake_dir / "op").unlink()
        out = self.run_guard(["whoami"])
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("no real `op` found", out.stderr)

    def test_explicit_real_op_is_used(self):
        other = Path(self.tmp.name) / "elsewhere"
        other.mkdir()
        (self.fake_dir / "op").rename(other / "op")
        out = self.run_guard(["whoami"], OP_GUARD_REAL_OP=str(other / "op"))
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.events(), [{"op": ["whoami"]}])


if __name__ == "__main__":
    unittest.main()
