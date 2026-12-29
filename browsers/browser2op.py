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
  uv run browsers/browser2op.py plan  [PLAN.csv] [--account ACCOUNT] [--profile PROFILE]...
  uv run browsers/browser2op.py apply [PLAN.csv] [--account ACCOUNT] [--vault Private] [--yes]

Edit the `action` column before applying: create, skip, or archive (import, then archive straight away, to keep an old
password findable without offering it when filling). Optional `account` and `vault`
columns send a row to a different 1Password account or vault.

  uv run browsers/browser2op.py check [PLAN.csv] [--report FILE]   compares each
  row's browser password with every matching 1Password login, and repeats with
  each other, and reports only verdicts (same, DIFFERENT, MISSING, ...).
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
               "action", "note", "op_item_id", "account", "vault", "website", "created_id"]
ACTIONS = ("create", "archive", "skip", "done")
REPORT_FIELDS = ["row", "profile_name", "url", "username", "action", "result", "items", "repeat_of"]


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


def require_profiles(browsers, wanted):
    """Stop when a --profile value names no profile folder or name, so a typo can't look like "nothing saved"."""
    known = set()
    for b in browsers.values():
        if b["dir"].is_dir():
            names = profile_names(b["dir"])
            for prof in (p for p in b["dir"].iterdir() if p.is_dir()):
                known |= {prof.name, names.get(prof.name, prof.name)}
    missing = [w for w in wanted if w not in known]
    if missing:
        sys.exit(f"No browser profile called {', '.join(map(repr, missing))}; use a profile's name or folder.")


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


def website_of(url):
    """The website to save in 1Password: scheme and host only, without a leading www. Anything that isn't a web
    address is kept as it is."""
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        return url
    host = p.netloc.rsplit("@", 1)[-1]
    return f"{p.scheme}://{host[4:] if host.lower().startswith('www.') else host}"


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
        require_profiles(wanted, args.profile)
        found = (r for r in scan(tmp, wanted)
                 if not args.profile or r["profile_name"] in args.profile or r["profile_dir"] in args.profile)
        for n, r in enumerate(found, 1):
            r["row"] = str(n)
            r["website"] = website_of(r["url"])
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


def retry_conflicts(args, account, stdin=None):
    """Run op, waiting and retrying while 1Password answers 409 Conflict to quick successive writes."""
    for attempt in range(4):
        ok, out, err = op(args, account, stdin=stdin)
        if ok or "Conflict" not in err:
            break
        time.sleep(2 * (attempt + 1))
    return ok, out, err


def create_login(reader, r, archive):
    """Create one row's login. Returns (ok, the new item's ID when it will be archived, error without secrets)."""
    try:
        password = reader.get(r)
    except ValueError as e:
        return False, "", str(e)
    website = (r.get("website") or "").strip() or r["url"]
    title = site_key(website) or website
    tags = [f"Imported/{BROWSERS[r['browser']]['label']} {r['profile_name']}".replace(",", " ")]
    if archive:
        title += " (old browser password)"
        tags.append("Archive/Old browser password")
    item = {"title": title, "category": "LOGIN",
            "fields": [{"id": "username", "type": "STRING", "purpose": "USERNAME", "label": "username",
                        "value": r["username"]},
                       {"id": "password", "type": "CONCEALED", "purpose": "PASSWORD", "label": "password",
                        "value": password}]}
    command = ["item", "create", "--vault", r["op_vault"], "--url", website, "--tags", ",".join(tags)]
    if archive:
        command += ["--format", "json"]  # for the new item's ID; the output holds the password, so only the ID is kept
    ok, out, err = retry_conflicts([*command, "-"], r["op_account"], stdin=json.dumps(item))
    if password:  # also the escaped spellings, since the password reached op inside JSON
        for form in {password, json.dumps(password)[1:-1], json.dumps(password, ensure_ascii=False)[1:-1]}:
            err = err.replace(form, "<password>")
    created_id = ""
    if ok and archive:
        try:
            created_id = json.loads(out)["id"]
        except (ValueError, KeyError, TypeError):
            ok, err = False, "created, but op returned no item ID; archive it in the 1Password app and set the row to done"
    out = password = item = None
    return ok, created_id, err


def cmd_apply(args):
    with open(args.plan, newline="") as f:
        all_rows = list(csv.DictReader(f))
    unknown = sorted({r["action"] for r in all_rows} - set(ACTIONS))
    if unknown:
        sys.exit(f"Unknown action {', '.join(map(repr, unknown))} in the plan; use one of {', '.join(ACTIONS)}.")
    todo = [r for r in all_rows if r["action"] in ("create", "archive")]
    for r in todo:
        r["op_account"] = (r.get("account") or "").strip() or args.account
        r["op_vault"] = (r.get("vault") or "").strip() or args.vault
    where = {}
    for r in todo:
        k = f"{r['op_account']} / {r['op_vault']}"
        where[k] = where.get(k, 0) + 1
    archiving = sum(r["action"] == "archive" for r in todo)
    note = f" ({archiving} of them archived straight away)" if archiving else ""
    print(f"About to create {len(todo)} logins{note}: " + ", ".join(f"{k}: {n}" for k, n in where.items()))
    if not todo:
        return
    if not args.yes and input("Type yes to continue: ").strip().lower() != "yes":
        sys.exit("Stopped; nothing changed.")

    done, failed = 0, 0
    with tempfile.TemporaryDirectory() as tmp:
        reader = PasswordReader(tmp)
        for r in todo:
            label = label_of(r)
            archive = r["action"] == "archive"
            if not (archive and r.get("created_id")):  # created on an earlier run, only the archiving is left
                ok, created_id, err = create_login(reader, r, archive)
                if not ok:
                    print(f"  FAIL  {label}: {err}")
                    failed += 1
                    continue
                if archive:
                    r["created_id"] = created_id
                    write_plan(args.plan, all_rows)
            if archive:
                ok, _, err = retry_conflicts(["item", "delete", r["created_id"], "--archive", "--vault", r["op_vault"]],
                                             r["op_account"])
                if not ok:
                    print(f"  FAIL  {label}: created but not archived: {err}")
                    failed += 1
                    continue
            print(f"  OK    {label}" + (" (archived)" if archive else ""))
            done += 1
            r["action"] = "done"  # saved now, so a rerun skips it (only a stop between op and this save is missed)
            write_plan(args.plan, all_rows)
        reader.close()
    print(f"Done: {done} created, {failed} failed." + (" Rerun apply to retry the failures." if failed else ""))
    if failed:
        sys.exit(1)


def op_logins(account, archived=()):
    """Every Login item in an account, keyed by (host, lowercased username). Metadata only."""
    ok, out, err = op(["item", "list", "--categories", "Login", "--format", "json", *archived], account)
    if not ok:
        sys.exit(f"op item list failed for {account}: {err}")
    have = {}
    for i in json.loads(out):
        user = (i.get("additional_information") or "").lower()
        for site in {site_key(u.get("href") or "") for u in i.get("urls") or []}:
            have.setdefault((site, user), []).append(i)
    return have


def keys_of(r):
    """(site, username) for the address the browser saved and for the website the plan imports it under."""
    user = r["username"].lower()
    return {(site_key(u), user) for u in (r["url"], (r.get("website") or "").strip()) if u}


def matches_for(logins, keys, named_id):
    """The 1Password logins to compare a browser login with: same site and username; every login for the site
    when the browser saved no username; and the item the plan's op_item_id names, so a row can be compared with a
    login on another host or under another username."""
    found = [i for site, user in sorted(keys) for (s, u), items in logins.items()
             if s == site and (u == user or not user) for i in items]
    found += [i for items in logins.values() for i in items if i["id"] == named_id]
    return list({i["id"]: i for i in found}.values())


def compare_row(reader, r, matches, first, account, archived=()):
    """Compare one saved login. Returns (result, items, error); none of them holds a password.

    With 1Password matches: same if any of them has the browser's password. Without: a repeat of an earlier
    browser row (`first`) is compared with that row, and anything else is MISSING.
    """
    if not matches and not first:
        return "MISSING", [], ""
    try:
        browser_pw = reader.get(r)
        if not matches:
            return ("repeat-same" if reader.get(first) == browser_pw else "repeat-DIFFERENT"), [], ""
    except ValueError as e:
        return "FAIL", [], str(e)
    items, error = [], ""
    for m in matches:
        where = f"{(m.get('vault') or {}).get('name', '?')}:{m['id']}"
        ok, out, err = op(["item", "get", m["id"], "--format", "json", *archived], account)
        if not ok:
            items.append(f"{where}=FAIL")
            error = err
            continue
        op_pw = next((f.get("value") for f in json.loads(out).get("fields", []) if f.get("purpose") == "PASSWORD"), None)
        items.append(f"{where}={'same' if op_pw == browser_pw else 'DIFFERENT'}")
        out = op_pw = None
    browser_pw = None
    if any(i.endswith("=same") for i in items):
        return "same", items, ""
    return ("FAIL" if error else "DIFFERENT"), items, error


def cmd_check(args):
    """Compare every row with 1Password (and repeats with each other); report verdicts, never passwords."""
    with open(args.plan, newline="") as f:
        rows = list(csv.DictReader(f))
    print(f"Comparing {len(rows)} browser logins with 1Password (no passwords are shown).")
    logins, firsts, report = {}, {}, []
    archived = ("--include-archive",) if args.include_archive else ()
    counts = dict.fromkeys(("same", "DIFFERENT", "MISSING", "repeat-same", "repeat-DIFFERENT", "FAIL"), 0)
    with tempfile.TemporaryDirectory() as tmp:
        reader = PasswordReader(tmp)
        for r in rows:
            account = (r.get("account") or "").strip() or args.account
            if account not in logins:
                logins[account] = op_logins(account, archived)
            key = (site_key(r["url"]), r["username"].lower())
            first = firsts.get(key)
            firsts.setdefault(key, r)
            matches = [] if r["url"].startswith("android://") else matches_for(logins[account], keys_of(r), r.get("op_item_id"))
            result, items, error = compare_row(reader, r, matches, first, account, archived)
            counts[result] += 1
            report.append({**r, "result": result, "items": "; ".join(items),
                           "repeat_of": first["row"] if first else ""})
            if args.verbose or result not in ("same", "repeat-same"):
                detail = error or "; ".join(items) or (f"row {first['row']}" if first else "")
                print(f"  {result:16s} row {r['row']} {label_of(r)}" + (f" [{detail}]" if detail else ""))
        reader.close()
    print("Done: " + ", ".join(f"{v} {k}" for k, v in counts.items() if v))
    if args.report:
        write_plan(args.report, report, REPORT_FIELDS)
        print(f"Report (no passwords) -> {args.report}")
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
            p.add_argument("--profile", action="append", default=[], metavar="PROFILE",
                           help="only these profiles, by name or folder (repeatable; default all)")
        p.add_argument("--account", default=DEFAULT_ACCOUNT,
                       help=f"1Password account for rows with no account set (default {DEFAULT_ACCOUNT})")
        if name == "apply":
            p.add_argument("--vault", default="Private", help="vault for rows with no vault set (default Private)")
            p.add_argument("--yes", action="store_true", help="don't ask for confirmation")
        if name == "check":
            p.add_argument("--verbose", action="store_true", help="also list logins that match")
            p.add_argument("--include-archive", action="store_true", help="also compare with archived logins")
            p.add_argument("--report", metavar="FILE", help="also write the verdicts (no passwords) to a CSV")
    args = ap.parse_args()
    {"plan": cmd_plan, "apply": cmd_apply, "check": cmd_check}[args.cmd](args)


if __name__ == "__main__":
    main()
