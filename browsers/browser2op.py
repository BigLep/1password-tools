#!/usr/bin/env python3
# /// script
# requires-python = ">=3.15"
# dependencies = ["cryptography==51.0.1"]
# ///
"""Copy saved passwords from Chrome, Brave and Dia profiles (macOS) into 1Password.

Two steps, like lpa2op.py:

  1. plan:  lists every saved login in every Chrome, Brave and Dia profile (site,
            username, profile name; no passwords are read), compares them with
            your 1Password logins, and writes a CSV. Logins 1Password already
            has (same site and username) are marked skip.
  2. apply: for each CSV row marked create, decrypts that one password and
            creates a 1Password login, tagged with the browser and profile.

plan reads no passwords; apply and check do. They ask macOS for each browser's "Safe Storage"
key (macOS shows a prompt; click Allow), decrypts in this process, and sends
each item to `op` on stdin as a JSON template, so passwords are never printed,
written to disk, or put on a command line.

Usage:
  uv run browsers/browser2op.py plan  [PLAN.csv] [--account ACCOUNT]
  uv run browsers/browser2op.py apply [PLAN.csv] [--account ACCOUNT] [--vault Private] [--yes]

Edit the `action` column before applying: create or skip. Optional `account` and `vault`
columns send a row to a different 1Password account or vault.

  uv run browsers/browser2op.py check [PLAN.csv]   compares the browser password
  with the matching 1Password login for rows marked "already in 1Password"
  and reports only same or DIFFERENT.
"""

import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlparse

DEFAULT_ACCOUNT = "my.1password.com"
SUPPORT = Path.home() / "Library" / "Application Support"
BROWSERS = {
    "chrome": {"label": "Chrome", "dir": SUPPORT / "Google" / "Chrome", "service": "Chrome Safe Storage"},
    "brave": {"label": "Brave", "dir": SUPPORT / "BraveSoftware" / "Brave-Browser", "service": "Brave Safe Storage"},
    "dia": {"label": "Dia", "dir": SUPPORT / "Dia" / "User Data", "service": "Dia Safe Storage"},
}
STORES = {"local": "Login Data", "google-account": "Login Data For Account"}
PLAN_FIELDS = ["row", "browser", "profile_dir", "profile_name", "store", "login_id", "url", "username",
               "action", "note", "op_item_id", "account", "vault"]
ACTIONS = ("create", "skip", "done")


def profile_names(browser_dir):
    try:
        cache = json.loads((browser_dir / "Local State").read_text()).get("profile", {}).get("info_cache", {})
    except (OSError, ValueError):
        cache = {}
    return {d: (v.get("name") or d) for d, v in cache.items()}


def copy_db(path, tmpdir, attempts=5):
    """Browsers lock their databases; work on a private copy.

    The write-ahead log (`-wal`) is copied too, since recent saves can still be in it rather than in the main
    file. The two files are copied at different moments, so if the browser changes either one meanwhile (for
    example by moving the log into the main file), the copy is thrown away and taken again.
    """
    path = Path(path)
    wal = Path(f"{path}-wal")
    dst = Path(tmpdir) / f"{abs(hash(str(path)))}.sqlite"
    dst_wal = Path(f"{dst}-wal")

    def state():
        return tuple((p.stat().st_size, p.stat().st_mtime_ns) if p.exists() else None for p in (path, wal))

    for _ in range(attempts):
        before = state()
        shutil.copy2(path, dst)
        if dst_wal.exists():
            dst_wal.unlink()
        if wal.is_file():
            shutil.copy2(wal, dst_wal)
        if state() == before:
            return dst
        time.sleep(0.5)
    raise OSError(f"{path} kept changing while it was being copied; quit the browser and try again")


def scan(tmpdir, browsers=BROWSERS):
    """Yield one dict per saved login (no password), across all profiles."""
    for key, b in browsers.items():
        if not b["dir"].is_dir():
            continue
        names = profile_names(b["dir"])
        for prof in sorted(p for p in b["dir"].iterdir() if p.is_dir()):
            for store, fname in STORES.items():
                db = prof / fname
                if not db.is_file():
                    continue
                con = sqlite3.connect(copy_db(db, tmpdir))
                try:
                    q = ("select id, origin_url, signon_realm, username_value from logins "
                         "where blacklisted_by_user = 0 and length(password_value) > 0")
                    for login_id, origin, realm, user in con.execute(q):
                        yield {"browser": key, "profile_dir": prof.name, "profile_name": names.get(prof.name, prof.name),
                               "store": store, "login_id": str(login_id), "url": origin or realm or "",
                               "username": user or ""}
                finally:
                    con.close()


def site_key(url):
    """The login's host without a leading www., so separate sites (bank.co.uk, shop.co.uk) never match."""
    host = (urlparse(url if "://" in url else "http://" + url).hostname or "").lower()
    return host[4:] if host.startswith("www.") else host


def op(args, account, stdin=None):
    """Run `op`. stdin is empty unless given: some `op` commands read a piped stdin as an item template."""
    stdin_arg = {"input": stdin} if stdin is not None else {"stdin": subprocess.DEVNULL}
    p = subprocess.run(["op", *args, "--account", account], capture_output=True, text=True, **stdin_arg)
    err = (p.stderr or "").strip().splitlines()
    return p.returncode == 0, p.stdout, (err[-1] if err else f"exit {p.returncode}")


def write_plan(path, rows, fields=PLAN_FIELDS):
    """Write the plan in one step, so an interruption never leaves half a file.

    The rows go to a new, uniquely named mode-600 file next to the plan (mkstemp: never an existing file or
    symlink), which then replaces the plan.
    """
    fd, tmp = tempfile.mkstemp(prefix=".plan-", suffix=".tmp", dir=os.path.dirname(os.path.abspath(path)))
    try:
        with open(fd, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            w.writeheader()
            w.writerows(rows)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def cmd_plan(args):
    ok, out, err = op(["item", "list", "--categories", "Login", "--format", "json"], args.account)
    if not ok:
        sys.exit(f"op item list failed: {err}")
    have = {}
    for i in json.loads(out):
        user = (i.get("additional_information") or "").lower()
        for u in i.get("urls") or []:
            have.setdefault((site_key(u.get("href") or ""), user), i)

    rows, seen = [], {}
    with tempfile.TemporaryDirectory() as tmp:
        wanted = {k: v for k, v in BROWSERS.items() if not args.browser or k in args.browser}
        for n, r in enumerate(scan(tmp, wanted), 1):
            r["row"] = str(n)
            k = (site_key(r["url"]), r["username"].lower())
            if r["url"].startswith("android://"):
                r.update(action="skip", note="Android app login")
            elif k in have:
                r.update(action="skip", note=f"already in 1Password: {have[k]['title']}", op_item_id=have[k]["id"])
            elif k in seen:
                r.update(action="skip", note=f"same site and username as row {seen[k]}")
            else:
                r.update(action="create", note="")
                seen[k] = r["row"]
            rows.append(r)

    write_plan(args.plan, rows)
    print(f"{len(rows)} saved logins -> {args.plan}")
    by = {}
    for r in rows:
        key = (BROWSERS[r["browser"]]["label"], r["profile_name"])
        by.setdefault(key, [0, 0])[0 if r["action"] == "create" else 1] += 1
    for (b, p), (c, s) in sorted(by.items()):
        print(f"  {b:6s} {p:30s} create {c:3d}  skip {s:3d}")
    print("Review the CSV (set action to skip for profiles or logins you don't want), then run apply.")


def safe_storage_key(service):
    """Read the browser's encryption password from the macOS keychain (macOS asks the user)."""
    p = subprocess.run(["security", "find-generic-password", "-w", "-s", service], capture_output=True, text=True)
    if p.returncode != 0:
        return None
    return hashlib.pbkdf2_hmac("sha1", p.stdout.strip().encode(), b"saltysalt", 1003, 16)


def decrypt(blob, key):
    """Chromium on macOS: b'v10' + AES-128-CBC(iv=16 spaces) with PKCS7 padding."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    if not blob.startswith(b"v10"):
        raise ValueError("unknown encryption version")
    dec = Cipher(algorithms.AES(key), modes.CBC(b" " * 16)).decryptor()
    data = dec.update(blob[3:]) + dec.finalize()
    pad = data[-1]
    if not 1 <= pad <= 16 or data[-pad:] != bytes([pad]) * pad:
        raise ValueError("bad padding")
    return data[:-pad].decode("utf-8")


class PasswordReader:
    """Reads one saved password at a time from the browsers' databases (macOS asks for each browser's key)."""

    def __init__(self, tmp):
        self.tmp, self.keys, self.dbs = tmp, {}, {}

    def get(self, r):
        """Return one saved password. Every failure is raised as ValueError, so callers can report it per row."""
        try:
            return self._get(r)
        except (OSError, sqlite3.Error) as e:
            raise ValueError(f"could not read the browser's saved logins: {e}") from None

    def _get(self, r):
        b = BROWSERS[r["browser"]]
        if r["browser"] not in self.keys:
            print(f"Asking macOS for the {b['label']} key; click Allow if prompted.")
            self.keys[r["browser"]] = safe_storage_key(b["service"])
        key = self.keys[r["browser"]]
        if key is None:
            raise ValueError(f"could not read the {b['service']} key")
        src = b["dir"] / r["profile_dir"] / STORES[r["store"]]
        if src not in self.dbs:
            self.dbs[src] = sqlite3.connect(copy_db(src, self.tmp))
        hit = self.dbs[src].execute("select origin_url, signon_realm, username_value, password_value from logins "
                                    "where id = ?", (int(r["login_id"]),)).fetchone()
        if not hit:
            raise ValueError("login no longer in the browser")
        origin, realm, user, blob = hit
        if (origin or realm or "", user or "") != (r["url"], r["username"]):
            raise ValueError("the saved login changed since plan (site or username); run plan again")
        return decrypt(blob, key)

    def close(self):
        for con in self.dbs.values():
            con.close()


def label_of(r):
    return f"{BROWSERS[r['browser']]['label']} / {r['profile_name']}: {r['url']} ({r['username'] or 'no username'})"


def cmd_apply(args):
    with open(args.plan, newline="") as f:
        all_rows = list(csv.DictReader(f))
    unknown = sorted({r["action"] for r in all_rows} - set(ACTIONS))
    if unknown:
        sys.exit(f"Unknown action {', '.join(map(repr, unknown))} in the plan; use one of {', '.join(ACTIONS)}.")
    todo = [r for r in all_rows if r["action"] == "create"]
    for r in todo:
        r["op_account"] = (r.get("account") or "").strip() or args.account
        r["op_vault"] = (r.get("vault") or "").strip() or args.vault
    where = {}
    for r in todo:
        k = f"{r['op_account']} / {r['op_vault']}"
        where[k] = where.get(k, 0) + 1
    print(f"About to create {len(todo)} logins: " + ", ".join(f"{k}: {n}" for k, n in where.items()))
    if not todo:
        return
    if not args.yes and input("Type yes to continue: ").strip().lower() != "yes":
        sys.exit("Stopped; nothing changed.")

    done, failed = 0, 0
    with tempfile.TemporaryDirectory() as tmp:
        reader = PasswordReader(tmp)
        for r in todo:
            label = label_of(r)
            try:
                password = reader.get(r)
            except ValueError as e:
                print(f"  FAIL  {label}: {e}")
                failed += 1
                continue
            item = {"title": site_key(r["url"]) or r["url"], "category": "LOGIN",
                    "fields": [{"id": "username", "type": "STRING", "purpose": "USERNAME", "label": "username",
                                "value": r["username"]},
                               {"id": "password", "type": "CONCEALED", "purpose": "PASSWORD", "label": "password",
                                "value": password}]}
            tag = f"Imported/{BROWSERS[r['browser']]['label']} {r['profile_name']}".replace(",", " ")
            for attempt in range(4):  # 1Password sometimes answers 409 Conflict to quick successive writes
                ok, _, err = op(["item", "create", "--vault", r["op_vault"], "--url", r["url"], "--tags", tag, "-"],
                                r["op_account"], stdin=json.dumps(item))
                if ok or "Conflict" not in err:
                    break
                time.sleep(2 * (attempt + 1))
            if password:  # also the escaped spellings, since the password reached op inside JSON
                for form in {password, json.dumps(password)[1:-1], json.dumps(password, ensure_ascii=False)[1:-1]}:
                    err = err.replace(form, "<password>")
            password = item = None
            if ok:
                print(f"  OK    {label}")
                done += 1
                r["action"] = "done"  # saved now, so a rerun skips it (only a stop between op and this save is missed)
                write_plan(args.plan, all_rows)
            else:
                print(f"  FAIL  {label}: {err}")
                failed += 1
        reader.close()
    print(f"Done: {done} created, {failed} failed." + (" Rerun apply to retry the failures." if failed else ""))
    if failed:
        sys.exit(1)


def cmd_check(args):
    """Compare browser passwords with the matching 1Password logins; report only same or different."""
    with open(args.plan, newline="") as f:
        rows = [r for r in csv.DictReader(f) if r.get("op_item_id")]
    print(f"Comparing {len(rows)} browser logins with their matching 1Password logins (no passwords are shown).")
    counts = {"same": 0, "DIFFERENT": 0, "FAIL": 0}
    with tempfile.TemporaryDirectory() as tmp:
        reader = PasswordReader(tmp)
        for r in rows:
            label = label_of(r)
            account = (r.get("account") or "").strip() or args.account
            try:
                browser_pw = reader.get(r)
            except ValueError as e:
                print(f"  FAIL       {label}: {e}")
                counts["FAIL"] += 1
                continue
            ok, out, err = op(["item", "get", r["op_item_id"], "--format", "json"], account)
            if not ok:
                print(f"  FAIL       {label}: {err}")
                counts["FAIL"] += 1
                continue
            op_pw = next((f.get("value") for f in json.loads(out).get("fields", []) if f.get("purpose") == "PASSWORD"), None)
            result = "same" if op_pw == browser_pw else "DIFFERENT"
            out = op_pw = browser_pw = None
            counts[result] += 1
            if result == "DIFFERENT" or args.verbose:
                print(f"  {result:10s} {label} vs 1Password item {r['op_item_id']}")
        reader.close()
    print("Done: " + ", ".join(f"{v} {k.lower()}" for k, v in counts.items()))
    if counts["FAIL"]:
        sys.exit(1)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("plan", "apply", "check"):
        p = sub.add_parser(name)
        p.add_argument("plan", nargs="?", default="browser-plan.csv", help="plan CSV (default browser-plan.csv)")
        if name == "plan":
            p.add_argument("--browser", action="append", choices=sorted(BROWSERS),
                           help="only these browsers (repeatable; default all)")
        p.add_argument("--account", default=DEFAULT_ACCOUNT,
                       help=f"1Password account for rows with no account set (default {DEFAULT_ACCOUNT})")
        if name == "apply":
            p.add_argument("--vault", default="Private", help="vault for rows with no vault set (default Private)")
            p.add_argument("--yes", action="store_true", help="don't ask for confirmation")
        if name == "check":
            p.add_argument("--verbose", action="store_true", help="also list logins that match")
    args = ap.parse_args()
    {"plan": cmd_plan, "apply": cmd_apply, "check": cmd_check}[args.cmd](args)


if __name__ == "__main__":
    main()
