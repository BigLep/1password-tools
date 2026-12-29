#!/usr/bin/env python3
"""Delete saved passwords from Chrome, Brave and Dia profiles (macOS) once 1Password has them.

Three steps:

  1. plan:   lists every saved login in every profile (site, username, profile; no passwords are read),
             compares them with your 1Password logins and writes a CSV. A login 1Password already has
             (same site and username) is marked delete; everything else keep, or delete too with
             --delete-unmatched (apply then lists those by name before asking).
  2. apply:  deletes the reviewed delete rows. In a database that doesn't sync, this tool deletes them
             itself (browser quit, backup first). In one that syncs (Google account, Chrome Sync, Brave
             Sync) it prints a checklist for the browser's own password manager instead, because only a
             deletion made by the browser reaches the sync server.
  3. verify: rescans and marks the rows that are gone; reports any login that sync brought back.

Usage:
  python3 -I browsers/browser-clear.py plan   [PLAN.csv] [--browser chrome] [--account ACCOUNT]... [--profile PROFILE]... [--skip PROFILE]... [--delete-unmatched]
  python3 -I browsers/browser-clear.py apply  [PLAN.csv] [--yes]
  python3 -I browsers/browser-clear.py verify [PLAN.csv]

Nothing is decrypted and no browser key is requested.
"""

import argparse
import csv
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import browser2op as b2o  # noqa: E402

DEFAULT_PLAN = "browser-clear-plan.csv"
BROWSERS = {
    "chrome": {**b2o.BROWSERS["chrome"], "app": "Google Chrome", "scheme": "chrome",
               "process": "Google Chrome.app/Contents/MacOS/Google Chrome"},
    "brave": {**b2o.BROWSERS["brave"], "app": "Brave Browser", "scheme": "brave",
              "process": "Brave Browser.app/Contents/MacOS/Brave Browser"},
    "dia": {**b2o.BROWSERS["dia"], "app": "Dia", "scheme": "chrome", "process": "Dia.app/Contents/MacOS/Dia"},
}
STORES = b2o.STORES
SYNC_TABLES = ("sync_model_metadata", "sync_entities_metadata")
PLAN_FIELDS = ["row", "browser", "profile_dir", "profile_name", "store", "synced", "login_id", "url", "username",
               "action", "how", "note", "op_item_id", "op_account"]
ACTIONS = ("delete", "keep", "done")
HOWS = ("file", "browser")
UNMATCHED = "NOT in 1Password"
LOGINS_QUERY = ("select id, origin_url, signon_realm, username_value from logins "
                "where blacklisted_by_user = 0 and length(password_value) > 0")


def running(process_path):
    """True if the browser's main executable is running, with or without arguments (helpers have other paths)."""
    return subprocess.run(["pgrep", "-f", process_path + "( |$)"], capture_output=True).returncode == 0


def sync_state(con):
    """'yes' if the database holds sync bookkeeping, 'no' if its sync tables are empty, 'unknown' without them."""
    tables = {r[0] for r in con.execute("select name from sqlite_master where type = 'table'")}
    if not set(SYNC_TABLES) <= tables:
        return "unknown"
    return "yes" if any(con.execute(f"select 1 from {t} limit 1").fetchone() for t in SYNC_TABLES) else "no"


def scan(tmpdir, browsers):
    """Yield one dict per saved login (no password), with whether its database syncs."""
    for key, b in browsers.items():
        if not b["dir"].is_dir():
            continue
        names = b2o.profile_names(b["dir"])
        for prof in sorted(p for p in b["dir"].iterdir() if p.is_dir()):
            for store, fname in STORES.items():
                db = prof / fname
                if not db.is_file():
                    continue
                con = sqlite3.connect(b2o.copy_db(db, tmpdir))
                try:
                    synced = sync_state(con)
                    for login_id, origin, realm, user in con.execute(LOGINS_QUERY):
                        yield {"browser": key, "profile_dir": prof.name, "profile_name": names.get(prof.name, prof.name),
                               "store": store, "synced": synced, "login_id": str(login_id),
                               "url": origin or realm or "", "username": user or ""}
                finally:
                    con.close()


def key_of(r):
    return b2o.site_key(r["url"]), r["username"]


def save(path, rows):
    b2o.write_plan(path, rows, PLAN_FIELDS)


def read_plan(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def label_of(r):
    return f"{BROWSERS[r['browser']]['label']} / {r['profile_name']}: {r['url']} ({r['username'] or 'no username'})"


def cmd_plan(args):
    have, have_any_case = {}, {}
    for account in args.account or [b2o.DEFAULT_ACCOUNT]:
        ok, out, err = b2o.op(["item", "list", "--categories", "Login", "--format", "json"], account)
        if not ok:
            sys.exit(f"op item list failed for {account}: {err}")
        for i in json.loads(out):
            user = i.get("additional_information") or ""
            for u in i.get("urls") or []:
                site = b2o.site_key(u.get("href") or "")
                have.setdefault((site, user), (i, account))
                have_any_case.setdefault((site, user.lower()), (i, account))

    skip = set(args.skip)
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        wanted = {k: v for k, v in BROWSERS.items() if not args.browser or k in args.browser}
        b2o.require_profiles(wanted, args.profile)
        found = (r for r in scan(tmp, wanted)
                 if not args.profile or r["profile_name"] in args.profile or r["profile_dir"] in args.profile)
        for n, r in enumerate(found, 1):
            r["row"] = str(n)
            hit = have.get(key_of(r))
            # Usernames match exactly: on a site where "Alex" and "alex" are different accounts, a login 1Password
            # has only under the other case must not be deleted as if it were backed up.
            near = None if hit else have_any_case.get((key_of(r)[0], r["username"].lower()))
            how = "file" if r["synced"] == "no" else "browser"
            if r["profile_name"] in skip or r["profile_dir"] in skip:
                r.update(action="keep", note="--skip")
            elif hit and not r["url"].startswith("android://"):
                item, account = hit
                r.update(action="delete", how=how, note=f"in 1Password: {item['title']}", op_item_id=item["id"],
                         op_account=account)
            elif near and not r["url"].startswith("android://"):
                r.update(action="keep", note=f"in 1Password only with a different username case: {near[0]['title']} "
                         "(change to delete if it is the same account)")
            elif args.delete_unmatched:
                r.update(action="delete", how=how, note=UNMATCHED)
            else:
                r.update(action="keep", note="Android app login" if r["url"].startswith("android://")
                         else "not in 1Password")
            rows.append(r)

    save(args.plan, rows)
    print(f"{len(rows)} saved logins -> {args.plan}")
    by = {}
    for r in rows:
        k = (BROWSERS[r["browser"]]["label"], r["profile_name"])
        s = by.setdefault(k, {"file": 0, "browser": 0, "keep": 0, "synced": set(), "skip": False})
        if r["action"] == "delete":
            s[r["how"]] += 1
        else:
            s["keep"] += 1
        s["skip"] |= r["note"] == "--skip"
        if r["synced"] != "no":
            s["synced"].add(f"{r['store']} {'synced' if r['synced'] == 'yes' else 'sync unknown'}")
    for (b, p), s in sorted(by.items()):
        extra = "   --skip" if s["skip"] else ("   " + ", ".join(sorted(s["synced"])) if s["synced"] else "")
        print(f"  {b:6s} {p:30s} delete {s['file'] + s['browser']:3d} (file {s['file']}, browser {s['browser']})"
              f"  keep {s['keep']:3d}{extra}")
    print("Review the CSV (change delete to keep for anything you want left in the browser), then run apply.")


def backup(db):
    """Copy the database with SQLite's backup API to a new mode-600 file next to it; return its path."""
    stamp = time.strftime("%Y%m%d-%H%M%S")
    for n in range(100):
        dst = db.with_name(f"{db.name}.bak-clear-{stamp}" + (f"-{n}" if n else ""))
        try:
            fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        os.close(fd)
        src, out = sqlite3.connect(db), sqlite3.connect(dst)
        try:
            src.backup(out)
        finally:
            out.close()
            src.close()
        return dst
    raise OSError(f"could not pick a backup name next to {db}")


def delete_rows(db, rows):
    """Delete the plan rows from one database in one transaction. Returns (deleted rows, {row: error}, backup)."""
    con = sqlite3.connect(db, isolation_level=None, timeout=2)
    try:
        if sync_state(con) != "no":
            return [], {r["row"]: "this database syncs now; run plan again" for r in rows}, None
        con.execute("pragma foreign_keys = on")  # notes and leak warnings go with their login, as in Chromium
        todo, gone, errors = [], [], {}
        for r in rows:
            hit = con.execute("select origin_url, signon_realm, username_value from logins where id = ?",
                              (int(r["login_id"]),)).fetchone()
            if hit is None:
                again = con.execute("select 1 from logins where (origin_url = ? or signon_realm = ?) "
                                    "and username_value = ?", (r["url"], r["url"], r["username"])).fetchone()
                if again:
                    errors[r["row"]] = "saved again since plan; run plan again"
                else:
                    gone.append(r)  # already deleted, for example by a run stopped before it saved the plan
            elif (hit[0] or hit[1] or "", hit[2] or "") != (r["url"], r["username"]):
                errors[r["row"]] = "the saved login changed since plan (site or username); run plan again"
            else:
                todo.append(r)
        if not todo:
            return gone, errors, None
        bak = backup(db)
        con.execute("begin immediate")
        try:
            for r in todo:
                con.execute("delete from logins where id = ?", (int(r["login_id"]),))
            if con.execute("pragma foreign_key_check").fetchone():
                raise sqlite3.DatabaseError("foreign key check failed")
            con.execute("commit")
        except BaseException:
            con.execute("rollback")
            raise
        check = con.execute("pragma quick_check").fetchone()[0]
        if check != "ok":
            why = f"SQLite's integrity check failed after deleting ({check[:200]}); the backup is {bak}"
            return gone, {**errors, **{r["row"]: why for r in todo}}, bak
        left = [r for r in todo if con.execute("select 1 from logins where id = ?", (int(r["login_id"]),)).fetchone()]
        for r in left:
            errors[r["row"]] = "still there after deleting"
        return gone + [r for r in todo if r not in left], errors, bak
    finally:
        con.close()


def checklist(rows):
    by = {}
    for r in rows:
        by.setdefault((r["browser"], r["profile_dir"], r["profile_name"]), []).append(r)
    print("In the browser (these databases sync; only the browser's own delete reaches the sync server):")
    for (b, pdir, pname), rs in sorted(by.items()):
        info = BROWSERS[b]
        print(f"  {info['label']} / {pname} ({pdir}): open -na \"{info['app']}\" --args "
              f"--profile-directory=\"{pdir}\" {info['scheme']}://password-manager/passwords")
        logins, unmatched = {}, set()
        for r in rs:  # the same login saved under several pages of a site is one line
            k = (b2o.site_key(r["url"]) or r["url"], r["username"] or "(no username)")
            logins[k] = logins.get(k, 0) + 1
            if not r.get("op_item_id"):
                unmatched.add(k)
        for (site, user), n in sorted(logins.items()):
            print(f"    [ ] {site}  {user}" + (f"  ({n} saved)" if n > 1 else "")
                  + ("  (NOT in 1Password)" if (site, user) in unmatched else ""))
    print("  (Or open that profile's Settings and search for Passwords.) Delete one login at a time; avoid "
          "'Delete browsing data' and 'Delete all Google Password Manager data', which also delete passkeys.")


def cmd_apply(args):
    rows = read_plan(args.plan)
    bad = sorted({r["action"] for r in rows} - set(ACTIONS))
    bad += sorted({r["how"] for r in rows if r["action"] == "delete"} - set(HOWS))
    if bad:
        sys.exit(f"Unknown value {', '.join(map(repr, bad))} in the plan; action is one of {', '.join(ACTIONS)}, "
                 f"and how is one of {', '.join(HOWS)} for delete rows.")
    files = [r for r in rows if r["action"] == "delete" and r["how"] == "file"]
    manual = [r for r in rows if r["action"] == "delete" and r["how"] == "browser"]
    print(f"About to delete {len(files)} saved logins from browser files, and list {len(manual)} "
          "to delete in the browser.")
    if not files and not manual:
        return
    lost = [r for r in files + manual if not r.get("op_item_id")]
    if lost:
        print(f"{len(lost)} of them are NOT in 1Password; deleting them loses them (apart from the backups):")
        for r in lost:
            print(f"  NOT IN 1PASSWORD  {label_of(r)}")
    if files and not args.yes and input("Type yes to continue: ").strip().lower() != "yes":
        sys.exit("Stopped; nothing changed.")

    groups = {}
    for r in files:
        groups.setdefault((r["browser"], r["profile_dir"], r["store"]), []).append(r)
    deleted, failed = 0, 0
    for (b, pdir, store), rs in sorted(groups.items()):
        info = BROWSERS[b]
        db = info["dir"] / pdir / STORES[store]
        errors, done, bak = {}, [], None
        if running(info["process"]):
            errors = {r["row"]: f"{info['label']} is running; quit it (Cmd-Q) and run apply again" for r in rs}
        elif not db.is_file():
            errors = {r["row"]: f"{db.name} not found" for r in rs}
        else:
            try:
                done, errors, bak = delete_rows(db, rs)
            except (OSError, sqlite3.Error) as e:
                errors = {r["row"]: f"nothing deleted in this profile: {e}" for r in rs}
        for r in rs:
            if r in done:
                r["action"] = "done"
                print(f"  DELETED {label_of(r)}")
                deleted += 1
            else:
                print(f"  FAIL    {label_of(r)}: {errors.get(r['row'], 'not deleted')}")
                failed += 1
        if done:
            save(args.plan, rows)  # right after the commit; a stop before this is caught by the rerun
        if bak:
            print(f"  backup: {bak}")
    print(f"Done: {deleted} deleted, {failed} failed." + (" Rerun apply to retry the failures." if failed else ""))
    if manual:
        checklist(manual)
    print(f"Then run: python3 -I {Path(__file__).resolve()} verify {args.plan}")
    if failed:
        sys.exit(1)


def cmd_verify(args):
    rows = read_plan(args.plan)
    present = {}
    with tempfile.TemporaryDirectory() as tmp:
        wanted = {k: v for k, v in BROWSERS.items() if k in {r["browser"] for r in rows}}
        for s in scan(tmp, wanted):
            present.setdefault((s["browser"], s["profile_dir"], s["store"], s["url"], s["username"]), s["login_id"])
    gone, left, returned = 0, [], []
    for r in rows:
        here = (r["browser"], r["profile_dir"], r["store"], r["url"], r["username"]) in present
        if r["action"] == "delete" and not here:
            r["action"] = "done"
            gone += 1
        elif r["action"] == "delete":
            left.append(r)
        elif r["action"] == "done" and here:
            r.update(action="delete", how="browser")
            returned.append(r)
    save(args.plan, rows)
    print(f"{gone} newly confirmed gone, {len(left)} still to delete, {len(returned)} came back.")
    for r in returned:
        print(f"  RETURNED {label_of(r)} (sync restored it; delete it in the browser)")
    for r in left:
        print(f"  LEFT     {label_of(r)} ({'in the browser' if r['how'] == 'browser' else 'run apply'})")
    if returned:
        sys.exit(1)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("plan", "apply", "verify"):
        p = sub.add_parser(name)
        p.add_argument("plan", nargs="?", default=DEFAULT_PLAN, help=f"plan CSV (default {DEFAULT_PLAN})")
        if name == "plan":
            p.add_argument("--browser", action="append", choices=sorted(BROWSERS),
                           help="only these browsers (repeatable; default all)")
            p.add_argument("--account", action="append",
                           help=f"1Password account to compare with (repeatable; default {b2o.DEFAULT_ACCOUNT})")
            p.add_argument("--profile", action="append", default=[], metavar="PROFILE",
                           help="only these profiles, by name or folder (repeatable; default all)")
            p.add_argument("--skip", action="append", default=[], metavar="PROFILE",
                           help="profile name or folder to leave alone (repeatable), for example --skip Work")
            p.add_argument("--delete-unmatched", action="store_true",
                           help="also mark logins 1Password doesn't have as delete (apply lists them by name first)")
        if name == "apply":
            p.add_argument("--yes", action="store_true", help="don't ask for confirmation")
    args = ap.parse_args()
    {"plan": cmd_plan, "apply": cmd_apply, "verify": cmd_verify}[args.cmd](args)


if __name__ == "__main__":
    main()
