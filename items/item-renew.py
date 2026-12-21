#!/usr/bin/env python3
# /// script
# requires-python = ">=3.15"
# ///
"""Replace 1Password items with fresh copies that carry no password history.

1Password keeps every earlier password of a Login item, and `op item get` returns them in
`password_details.history`. Emptying the password field or duplicating the item keeps that history; only a
new item made from scratch drops it. item-renew makes that item: same vault, title, category, tags, websites,
sections and fields (current values included), then reads it back and checks it matches before anything else.

Usage:
  uv run items/item-renew.py ITEM_ID [ITEM_ID ...] --no-passkey [--delete-old] [--account ACCOUNT] [--yes]

  --no-passkey   required: you confirm none of the items holds a passkey. `op` can't see passkeys, and a
                 copy made through `op` would leave them behind. Items tagged with a passkey tag are refused
                 whatever you pass.
  --delete-old   after a copy checks out, delete the old item (it goes to Recently Deleted for 30 days;
                 empty it there to remove the history for good). Without it, the old item is left alone.

Item values are read and written inside this process only: the new item goes to `op` as a JSON template on
stdin, and nothing secret is printed.
"""

import argparse
import json
import subprocess
import sys
import time

DEFAULT_ACCOUNT = "my.1password.com"
FIELD_KEYS = ("id", "type", "purpose", "label", "value")
REFUSED_CATEGORIES = ("DOCUMENT",)


def op(args, account, stdin=None):
    """Run `op`. stdin is empty unless given: some `op` commands read a piped stdin as an item template."""
    stdin_arg = {"input": stdin} if stdin is not None else {"stdin": subprocess.DEVNULL}
    p = subprocess.run(["op", *args, "--account", account], capture_output=True, text=True, **stdin_arg)
    err = (p.stderr or "").strip().splitlines()
    return p.returncode == 0, p.stdout, (err[-1] if err else f"exit {p.returncode}")


def secrets_of(item):
    """Every field value, so an error message from `op` can be cleaned of them."""
    return [f["value"] for f in item.get("fields") or [] if isinstance(f.get("value"), str) and f["value"]]


def redact(text, secrets):
    """Blank out each secret, also in the escaped spellings it takes inside JSON."""
    for s in secrets:
        for form in {s, json.dumps(s)[1:-1], json.dumps(s, ensure_ascii=False)[1:-1]}:
            text = text.replace(form, "<secret>")
    return text


def history_count(item):
    return sum(len((f.get("password_details") or {}).get("history") or []) for f in item.get("fields") or [])


def refusal(item):
    """Why this item can't be renewed safely, or None."""
    if any("passkey" in t.lower() for t in item.get("tags") or []):
        return "tagged as holding a passkey, which a copy made through op would leave behind"
    if item.get("files"):
        return "has file attachments, which would have to pass through disk to be copied"
    if item.get("category") in REFUSED_CATEGORIES:
        return f"{item['category'].lower()} items aren't supported"
    return None


def template(item):
    """The new item: everything the old one shows except IDs, dates and password history."""
    t = {"title": item.get("title", ""), "category": item["category"], "tags": list(item.get("tags") or []),
         "sections": [{k: s[k] for k in ("id", "label") if k in s} for s in item.get("sections") or []],
         "urls": [{k: u[k] for k in ("label", "primary", "href") if k in u} for u in item.get("urls") or []],
         "fields": []}
    for f in item.get("fields") or []:
        nf = {k: f[k] for k in FIELD_KEYS if k in f}
        if f.get("section"):
            nf["section"] = {k: f["section"][k] for k in ("id", "label") if k in f["section"]}
        t["fields"].append(nf)
    return t


def shape(item):
    """What has to match between the old item and its copy. Empty fields count as absent."""
    def section(f):
        s = f.get("section") or {}
        return s.get("label") or s.get("id") or ""
    def name(f):  # op names the built-in username, password and notes fields itself, so match those on purpose
        return f"({f['purpose'].lower()})" if f.get("purpose") else (f.get("label") or f.get("id") or "")
    fields = sorted((section(f), name(f), f.get("type") or "", f["value"])
                    for f in item.get("fields") or [] if f.get("value") not in (None, ""))
    return {"title": item.get("title", ""), "category": item.get("category"), "tags": sorted(item.get("tags") or []),
            "websites": sorted(u.get("href", "") for u in item.get("urls") or []), "fields": fields}


def differences(old, new):
    """Names of what differs (never values)."""
    a, b = shape(old), shape(new)
    diff = [k for k in ("title", "category", "tags", "websites") if a[k] != b[k]]
    if a["fields"] != b["fields"]:
        names = {x[:3] for x in a["fields"]} ^ {x[:3] for x in b["fields"]}
        diff.append("fields " + (", ".join(sorted(f"{s + '.' if s else ''}{label}" for s, label, _ in names))
                                 if names else "(values differ)"))
    if history_count(new):
        diff.append("the copy still has password history")
    return diff


def relabelled(old, new):
    """Built-in fields whose label op changed, such as a username field labelled "email" coming back as "username"."""
    labels = {f["purpose"]: f.get("label") for f in new.get("fields") or [] if f.get("purpose")}
    return [f"{f.get('label')} -> {labels[f['purpose']]}" for f in old.get("fields") or []
            if f.get("purpose") in labels and f.get("label") != labels[f["purpose"]]]


def label_of(item):
    return f"{item.get('title') or '(no title)'} ({item.get('id')}, vault {item.get('vault', {}).get('name', '?')})"


def renew(item, account, delete_old):
    """Copy one item, check the copy, optionally delete the old one. Returns True on success."""
    secrets = secrets_of(item)
    vault = item["vault"]["id"]
    conflicts = 0
    for attempt in range(4):  # 1Password sometimes answers 409 Conflict to quick successive writes
        ok, out, err = op(["item", "create", "--vault", vault, "--format", "json", "-"], account,
                          stdin=json.dumps(template(item)))
        if ok or "Conflict" not in err:
            break
        conflicts += 1
        time.sleep(2 * (attempt + 1))
    if conflicts:
        # A Conflict answer doesn't say whether that attempt's item was saved anyway.
        print(f"  NOTE  {label_of(item)}: op answered Conflict {conflicts} times before this result; check the vault "
              "for an extra copy with the same title")
    if not ok:
        print(f"  FAIL  {label_of(item)}: create failed: {redact(err, secrets)}")
        return False
    try:
        new_id = json.loads(out)["id"]
    except (ValueError, KeyError, TypeError):
        print(f"  FAIL  {label_of(item)}: op created an item but its ID could not be read; find it in the app")
        return False
    print(f"  NEW   {label_of(item)} -> {new_id}")

    ok, out, err = op(["item", "get", new_id, "--format", "json"], account)
    if not ok:
        print(f"  FAIL  could not read back {new_id}: {redact(err, secrets)}; old item kept")
        return False
    try:
        new = json.loads(out)
        diff, renamed = differences(item, new), relabelled(item, new)
    except (ValueError, KeyError, TypeError, AttributeError):
        print(f"  FAIL  could not read back {new_id}: op's output was not an item; old item kept, check the copy in the app")
        return False
    out = new = None
    if diff:
        print(f"  FAIL  copy {new_id} differs from the old item: {'; '.join(diff)}. Both kept; check them in the app.")
        return False
    print(f"  OK    {new_id} matches and has no password history"
          + (f" (op renamed built-in fields: {', '.join(renamed)}; rename them in the app if you like)" if renamed else ""))

    if delete_old:
        ok, _, err = op(["item", "delete", item["id"], "--vault", vault], account)
        if not ok:
            print(f"  FAIL  could not delete old item {item['id']}: {redact(err, secrets)}")
            return False
        print(f"  GONE  {item['id']} moved to Recently Deleted; empty it there to remove its history for good")
    return True


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("ids", nargs="+", metavar="ITEM_ID", help="full 26-character item IDs")
    ap.add_argument("--no-passkey", action="store_true", help="confirm none of these items holds a passkey")
    ap.add_argument("--delete-old", action="store_true", help="delete each old item once its copy checks out")
    ap.add_argument("--account", default=DEFAULT_ACCOUNT, help=f"1Password account (default {DEFAULT_ACCOUNT})")
    ap.add_argument("--yes", action="store_true", help="don't ask for confirmation")
    args = ap.parse_args()
    if not args.no_passkey:
        sys.exit("Pass --no-passkey to confirm none of these items holds a passkey: op can't see passkeys, so a "
                 "copy would leave them behind. Check each item in the 1Password app first. Nothing changed.")

    items, refused = [], 0
    for item_id in dict.fromkeys(args.ids):
        ok, out, err = op(["item", "get", item_id, "--format", "json"], args.account)
        if not ok:
            # Shown as is: the item wasn't read, so this process holds none of its values to leak or to redact.
            print(f"  SKIP  {item_id}: {err}")
            refused += 1
            continue
        try:
            item = json.loads(out)
            item["category"], item["vault"]["id"]
        except (ValueError, KeyError, TypeError):
            print(f"  SKIP  {item_id}: op's output was not an item")
            refused += 1
            continue
        finally:
            out = None
        why = refusal(item)
        if why:
            print(f"  SKIP  {label_of(item)}: {why}")
            refused += 1
            continue
        items.append(item)
        fields = [f.get("label") or f.get("id") for f in item.get("fields") or [] if f.get("value") not in (None, "")]
        print(f"  COPY  {label_of(item)}: {item['category'].lower()}, fields {', '.join(fields) or 'none'}; "
              f"drops {history_count(item)} earlier passwords")
    if not items:
        sys.exit("Nothing to renew." if not refused else 1)

    what = "copy each, check the copy, then delete the old item" if args.delete_old else "copy each and check the copy"
    print(f"About to renew {len(items)} items: {what}.")
    if not args.yes and input("Type yes to continue: ").strip().lower() != "yes":
        sys.exit("Stopped; nothing changed.")

    done = sum(renew(item, args.account, args.delete_old) for item in items)
    failed = len(items) - done + refused
    print(f"Done: {done} renewed, {failed} failed or skipped.")
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
