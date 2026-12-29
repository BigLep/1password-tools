#!/usr/bin/env python3
# /// script
# requires-python = ">=3.15"
# ///
"""Apply a reviewed CSV of changes to 1Password items: rename, tag, set the website, add a text field, archive, delete.

Usage:
  uv run items/item-actions.py ACTIONS.csv [--account ACCOUNT]

Columns: action, item_id, title (the item's title now), value, and optionally account. A status column is added,
and set to done as each row is applied. It lists the rows, asks you to type yes, then changes one row at a time.

Can do: title (rename), tag (add one), untag (remove some, separated by commas), url (set the main website),
field (set a text field), archive, delete.

Refused on purpose:
  - url, field, archive and delete on an item tagged as having a passkey: `op` can't see passkeys, so the tag is
    the only warning, and only renaming and changing other tags are allowed.
  - untag on a passkey tag, for the same reason, or on every tag an item has.
  - archive and delete on an item with a one-time password: do those in the app, where you can see what you lose.
  - field on username, password or notes, and field values that are secrets: the value goes on the `op` command
    line, where other processes can see it.

Not possible through `op`:
  - seeing, moving or restoring passkeys.
  - editing an item's additional websites, or the website of a "Sign in with" item (`op` refuses those).

Not built yet (add it here when a cleanup needs it; nothing is known to prevent it unless said):
  - changing a username. Passwords and notes would need a way to pass them other than the command line.
  - moving an item to another vault. The item gets a new ID, and ASSUMPTION: a passkey may not come along.
  - creating items, and restoring archived or deleted ones.
"""

import argparse
import csv
import json
import os
import subprocess
import sys
import tempfile
import time

DEFAULT_ACCOUNT = "my.1password.com"
ACTIONS = ("title", "tag", "untag", "url", "field", "archive", "delete")
NEEDS_VALUE = ("title", "tag", "untag", "url", "field")
PASSKEY_ALLOWED = ("title", "tag", "untag")  # everything else is refused on an item tagged as having a passkey
RESERVED_FIELDS = ("username", "password", "notesplain", "title", "url", "tags", "category")


def op(args, account):
    """Run `op` with an empty stdin, waiting and retrying while 1Password answers 409 Conflict."""
    for attempt in range(4):
        p = subprocess.run(["op", *args, "--account", account], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL)
        lines = p.stderr.strip().splitlines()
        err = lines[-1] if lines else f"exit {p.returncode}"
        if p.returncode == 0 or "Conflict" not in err:
            break
        time.sleep(2 * (attempt + 1))
    return p.returncode == 0, p.stdout, err


def shown(text):
    """Titles and values are text others wrote: keep control characters from reaching the terminal."""
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)


def problem(row):
    """Why a row can't be applied as written, or None."""
    action, value = row.get("action"), row.get("value") or ""
    if action not in ACTIONS:
        return f"unknown action {action!r}; use one of {', '.join(ACTIONS)}"
    if not (row.get("item_id") or "").strip() or row["item_id"].startswith("-"):
        return "no item_id"
    if action in NEEDS_VALUE and not value:
        return f"{action} needs a value"
    if action in ("tag", "archive") and "," in value:
        return "a tag can't contain a comma"
    if action == "untag" and "passkey" in value.lower():
        return "a passkey tag can't be removed here; it is the only warning that the item has one"
    if action == "field":
        name, sep, _ = value.partition("=")
        # `.`, `\` and `[` mean something to op's assignment syntax, and these names would overwrite built-in fields.
        if not sep or not name or any(c in name for c in ".\\[") or name.strip().lower() in RESERVED_FIELDS:
            return "field needs name=text, with a name of your own (no '.', '\\' or '[')"
    if action == "delete" and value:
        return "delete takes no value"
    return None


def write_rows(path, rows, fields):
    """Replace the file in one step with a new mode-600 one."""
    fd, tmp = tempfile.mkstemp(prefix=".actions-", suffix=".tmp", dir=os.path.dirname(os.path.abspath(path)))
    try:
        with open(fd, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            w.writeheader()
            w.writerows(rows)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def has_otp(item_id, account):
    """True or False, or None if the item couldn't be read. Its values are dropped as soon as they are checked."""
    ok, out, _ = op(["item", "get", item_id, "--format", "json"], account)
    if not ok:
        return None
    return any(f.get("type") == "OTP" for f in json.loads(out).get("fields", []))


def apply_row(row, item, account):
    """Make one change. Returns an error, or None; updates `item` so later rows see the new title, tags and state."""
    action, item_id, value = row["action"], row["item_id"], row.get("value") or ""
    tags = item.get("tags") or []
    if action not in PASSKEY_ALLOWED and any("passkey" in t.lower() for t in tags):
        return "tagged as having a passkey"
    if action in ("archive", "delete"):
        otp = has_otp(item_id, account)
        if otp is None:
            return "couldn't read the item to check for a one-time password"
        if otp:
            return "has a one-time password; do this one in the app if you mean it"
    if action == "title":
        args = ["item", "edit", item_id, "--title", value]
    elif action == "url":
        args = ["item", "edit", item_id, "--url", value]
    elif action == "field":
        name, _, text = value.partition("=")
        args = ["item", "edit", item_id, f"{name}[text]={text}"]
    elif action == "untag":
        remove = {t.strip() for t in value.split(",")}
        keep = [t for t in tags if t not in remove]
        if tags and not keep:
            return "that would remove every tag"
        args = ["item", "edit", item_id, "--tags", ",".join(keep)] if keep != tags else None
    elif action == "delete":
        args = ["item", "delete", item_id]
    else:  # tag, or archive with an optional tag; --tags replaces them all, so send the old ones too
        args = ["item", "edit", item_id, "--tags", ",".join([*tags, value])] if value and value not in tags else None
    if args:
        ok, _, err = op(args, account)
        if not ok:
            return err
    if action == "archive":
        ok, _, err = op(["item", "delete", item_id, "--archive"], account)
        if not ok:
            return err
    if action == "title":
        item["title"] = value
    elif action == "untag":
        item["tags"] = keep
    elif value and action in ("tag", "archive") and value not in tags:
        item["tags"] = [*tags, value]
    if action in ("archive", "delete"):
        item["gone"] = True
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("actions", help="CSV of reviewed changes")
    ap.add_argument("--account", default=DEFAULT_ACCOUNT,
                    help=f"1Password account for rows with no account set (default {DEFAULT_ACCOUNT})")
    args = ap.parse_args()

    with open(args.actions, newline="") as f:
        reader = csv.DictReader(f)
        fields = list(reader.fieldnames or [])
        rows = list(reader)
    if missing := {"action", "item_id", "title", "value"} - set(fields):
        sys.exit(f"Missing column {', '.join(sorted(missing))}.")
    bad = [f"row {n}: {why}" for n, r in enumerate(rows, 1) if (why := problem(r))]
    if bad:
        sys.exit("Nothing changed.\n" + "\n".join(bad))
    if "status" not in fields:
        fields.append("status")
    todo = [r for r in rows if r.get("status") != "done"]
    if not todo:
        print("Nothing to do: every row is done.")
        return
    account_of = lambda r: (r.get("account") or "").strip() or args.account
    items = {}
    for account in sorted({account_of(r) for r in todo}):
        ok, out, err = op(["item", "list", "--format", "json"], account)
        if not ok:
            sys.exit(f"op item list failed for {account}: {err}")
        items.update({(account, i["id"]): i for i in json.loads(out)})

    for r in todo:
        print(f"  {r['action']:8s} {shown(r['title'])}" + (f"  ->  {shown(r['value'])}" if r["value"] else ""))
    if input(f"Apply these {len(todo)} changes? Type yes: ").strip().lower() != "yes":
        sys.exit("Stopped; nothing changed.")

    # What each item's title was before this run, so a second row for it still matches after a rename.
    before = {k: i["title"] for k, i in items.items()}
    done = failed = 0
    for r in todo:
        key = (account_of(r), r["item_id"])
        item = items.get(key)
        label = f"{r['action']} {shown(r['title'])}"
        if item is None or item.get("gone"):
            why = "not an active item"
        elif r["action"] == "title" and item["title"] == r["value"]:
            why = None  # already applied, for example by a run that stopped before saving
        elif r["title"] not in (item["title"], before[key]):
            why = "the title changed since the file was written"
        else:
            why = apply_row(r, item, key[0])
        if why:
            print(f"  FAIL  {label}: {why}")
            failed += 1
            continue
        print(f"  OK    {label}")
        done += 1
        r["status"] = "done"
        write_rows(args.actions, rows, fields)
    print(f"Done: {done} applied, {failed} failed.")
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
