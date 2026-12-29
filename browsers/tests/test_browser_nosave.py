"""Tests for browser-nosave.py with fake browser profile folders. Run from the repo root with ./test.sh."""

import importlib.util
import io
import json
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

spec = importlib.util.spec_from_file_location("browser_nosave", Path(__file__).resolve().parent.parent / "browser-nosave.py")
nosave = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nosave)

OFF = {"credentials_enable_service": False, "credentials_enable_autosignin": False}


class BrowserNosaveTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "Chrome"
        for prof, name in (("Default", "Personal"), ("Profile 1", "Work"), ("Guest Profile", "Guest")):
            (self.root / prof).mkdir(parents=True)
            self.prefs(prof).write_text(json.dumps({"profile": {"name": name}, "other": 1}))

    def tearDown(self):
        self.tmp.cleanup()

    def prefs(self, prof):
        return self.root / prof / "Preferences"

    def load(self, prof):
        return json.loads(self.prefs(prof).read_text())

    def run_main(self, *argv, is_running=False):
        out = io.StringIO()
        with mock.patch.dict(nosave.BROWSERS, {"Chrome": (self.root, "Chrome.app/Contents/MacOS/Chrome")}, clear=True), \
                mock.patch.object(nosave, "running", lambda path: is_running), \
                mock.patch.object(sys, "argv", ["browser-nosave.py", *argv]), redirect_stdout(out):
            nosave.main()
        return out.getvalue()

    def test_without_apply_changes_nothing(self):
        before = self.prefs("Default").read_text()
        out = self.run_main()
        self.assertEqual(self.prefs("Default").read_text(), before)
        self.assertIn("ON:", out)

    def test_apply_turns_saving_off_and_keeps_a_backup(self):
        before = self.prefs("Default").read_text()
        self.run_main("--apply")
        self.assertEqual({k: self.load("Default")[k] for k in OFF}, OFF)
        self.assertEqual(self.load("Default")["other"], 1)
        self.assertEqual((self.root / "Default" / "Preferences.bak-nosave").read_text(), before)
        self.assertNotIn("credentials_enable_service", self.load("Guest Profile"))

    def test_skip_leaves_a_profile_alone(self):
        before = self.prefs("Profile 1").read_text()
        out = self.run_main("--apply", "--skip", "Work")
        self.assertEqual(self.prefs("Profile 1").read_text(), before)
        self.assertIn("left alone (--skip)", out)
        self.assertEqual(self.load("Default")["credentials_enable_service"], False)

    def test_profile_changes_only_that_profile(self):
        before = self.prefs("Default").read_text()
        for wanted in ("Work", "Profile 1"):
            self.run_main("--apply", "--profile", wanted)
            self.assertEqual(self.load("Profile 1")["credentials_enable_service"], False, wanted)
            self.assertEqual(self.prefs("Default").read_text(), before, wanted)

    def test_unknown_profile_changes_nothing(self):
        before = self.prefs("Default").read_text()
        with self.assertRaises(SystemExit) as cm:
            self.run_main("--apply", "--profile", "Work", "--profile", "Wrok")
        self.assertIn("Wrok", str(cm.exception.code))
        self.assertEqual(self.prefs("Default").read_text(), before)
        self.assertNotIn("credentials_enable_service", self.load("Profile 1"))

    def test_running_browser_is_not_touched(self):
        before = self.prefs("Default").read_text()
        out = self.run_main("--apply", is_running=True)
        self.assertEqual(self.prefs("Default").read_text(), before)
        self.assertIn("still running", out)

    def test_running_matches_the_browser_with_arguments(self):
        calls = []
        with mock.patch.object(nosave.subprocess, "run", lambda argv, capture_output: calls.append(argv)
                               or mock.Mock(returncode=0)):
            nosave.running("Google Chrome.app/Contents/MacOS/Google Chrome")
        pattern = calls[0][-1]
        self.assertTrue(re.search(pattern, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome --flag"))
        self.assertTrue(re.search(pattern, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"))
        helper = ("/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/"
                  "Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper --type=renderer")
        self.assertFalse(re.search(pattern, helper))


if __name__ == "__main__":
    unittest.main()
