#!/usr/bin/env python3
"""Turn off "Offer to save passwords and passkeys" and auto sign-in in every Chrome, Brave and Dia profile (macOS).

  python3 -I browsers/browser-nosave.py          show each profile's current setting (changes nothing)
  python3 -I browsers/browser-nosave.py --apply  turn saving off in every profile
  ... --apply --skip Work --skip Kids          leave some profiles alone
  ... --apply --profile Kids                   change only these profiles

The browser must be quit first: it rewrites its Preferences file on exit and
would undo the change. Each changed Preferences file is backed up next to it as
Preferences.bak-nosave first. Run without --apply after reopening the browser to
confirm the setting stuck (sync can bring a profile's old setting back).
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

SUPPORT = Path.home() / "Library" / "Application Support"
BROWSERS = {
    "Chrome": (SUPPORT / "Google" / "Chrome", "Google Chrome.app/Contents/MacOS/Google Chrome"),
    "Brave": (SUPPORT / "BraveSoftware" / "Brave-Browser", "Brave Browser.app/Contents/MacOS/Brave Browser"),
    "Dia": (SUPPORT / "Dia" / "User Data", "Dia.app/Contents/MacOS/Dia"),
}
PREFS = {"credentials_enable_service": False, "credentials_enable_autosignin": False}


def running(process_path):
    """True if the browser's main executable is running, with or without arguments (helpers have other paths)."""
    return subprocess.run(["pgrep", "-f", process_path + "( |$)"], capture_output=True).returncode == 0


def profiles(browser_dir):
    for prefs in sorted(browser_dir.glob("*/Preferences")):
        if prefs.parent.name in ("System Profile", "Guest Profile"):
            continue
        yield prefs


def name_of(prefs, data):
    return (data.get("profile") or {}).get("name") or prefs.parent.name


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--apply", action="store_true", help="turn saving off (browsers must be quit)")
    ap.add_argument("--skip", action="append", default=[], metavar="PROFILE",
                    help="profile name to leave alone (repeatable), for example --skip Work")
    ap.add_argument("--profile", action="append", default=[], metavar="PROFILE",
                    help="only these profiles, by name or folder (repeatable; default all)")
    args = ap.parse_args()

    known = set()
    for bdir, _ in BROWSERS.values():
        for path in profiles(bdir):
            known |= {path.parent.name, name_of(path, json.loads(path.read_text()))}
    missing = [p for p in args.profile if p not in known]
    if missing:  # a typo must not look like "done"
        sys.exit(f"No browser profile called {', '.join(map(repr, missing))}; use a profile's name or folder.")

    for name, (bdir, proc) in BROWSERS.items():
        if not bdir.is_dir():
            continue
        if args.apply and running(proc):
            print(f"{name}: still running; quit it (Cmd-Q) and run again. Skipped.")
            continue
        for path in profiles(bdir):
            data = json.loads(path.read_text())
            pname = name_of(path, data)
            if args.profile and pname not in args.profile and path.parent.name not in args.profile:
                continue
            before = {k: data.get(k, "default (on)") for k in PREFS}
            off = all(data.get(k) is False for k in PREFS)
            if args.apply and pname in args.skip:
                print(f"  {name:6s} {path.parent.name:12s} {pname:28s} left alone (--skip)")
                continue
            if not args.apply or off:
                state = "off" if off else "ON: " + ", ".join(f"{k}={v}" for k, v in before.items() if v is not False)
                print(f"  {name:6s} {path.parent.name:12s} {pname:28s} {state}")
                continue
            shutil.copy2(path, path.with_name("Preferences.bak-nosave"))
            data.update(PREFS)
            tmp = path.with_name("Preferences.nosave-tmp")
            tmp.write_text(json.dumps(data, separators=(",", ":")))
            os.replace(tmp, path)
            print(f"  {name:6s} {path.parent.name:12s} {pname:28s} turned off")
    if args.apply:
        print("Done. Reopen the browsers, then run without --apply to confirm every profile still says off.")


if __name__ == "__main__":
    sys.exit(main())
