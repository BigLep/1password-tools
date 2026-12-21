#!/usr/bin/env python3
# /// script
# requires-python = ">=3.15"
# dependencies = ["cryptography==51.0.1"]
# ///
"""Copy TOTP codes from an authenticator export into 1Password logins.

Reads either export format, detected from the file:
  - a LastPass Authenticator JSON export (plain JSON)
  - an Aegis vault, such as the one iauhty-export writes from Authy. If it is
    password-protected, the password is asked for (hidden) and the vault is
    decrypted in memory only. This needs the `cryptography` package, which
    `uv run` installs from the header above.

Two steps, so you can check the matching before anything is written:

  1. plan:  reads the export and your 1Password login list (titles, URLs,
            usernames only) and writes a CSV that pairs each code with a
            login. The CSV contains no secrets.
  2. apply: re-reads the export and, for each CSV row, adds the code to the
            matched login ("add") or creates a new login for it ("create").

Secrets are only ever held in this process and passed to `op`; nothing
secret is printed or written to disk. Each secret is passed to `op` as a
command-line argument, so it is briefly visible to other processes on this
computer (for example via `ps`) while that one `op` call runs.

Usage:
  uv run lpa2op.py plan  EXPORT.json PLAN.csv [--account ACCOUNT]
  uv run lpa2op.py apply EXPORT.json PLAN.csv [--account ACCOUNT] [--vault Private] [--yes] [--only ACCOUNT_ID]
(`python3 -I lpa2op.py ...` also works for LastPass exports.)

ACCOUNT is a sign-in address, email or ID from `op account list`
(default: my.1password.com).

Edit the `action` column of PLAN.csv before applying:
  add     add the code to the login in item_id
  create  create a new login (title from the issuer) holding just the code,
          tagged with the export's source ("LastPass Authenticator" or "Authy")
  skip    do nothing
apply marks each row it writes as "done" in PLAN.csv as it goes, so a rerun
skips every row recorded as done. If apply stops (or saving the CSV fails)
just after 1Password accepted a row, that row still says add or create:
check that login in 1Password before rerunning.
Fill the optional `account` column to send a row to a different 1Password
account than --account (for example a work account).
"""

import argparse
import base64
import csv
import getpass
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import warnings
from urllib.parse import quote, urlparse

DEFAULT_ACCOUNT = "my.1password.com"
OTP_LABEL = "one-time password"
LASTPASS_TAG = "LastPass Authenticator"
AEGIS_TAG = "Authy"  # the only Aegis vaults this is used for come from iauhty-export
AEGIS_PASSWORD_SLOT = 1
PLAN_FIELDS = ["account_id", "issuer", "username", "action", "item_id", "item_title", "item_vault", "note", "account"]
ACTIONS = ("add", "create", "skip", "done")


def op(args, account):
    """Run `op`, never echoing its stdout. Returns (ok, stdout, short_error).

    stdin is empty: `op item edit` reads a piped stdin as an item template, which replaces the item.
    The error has any otpauth URI blanked out, in case `op` echoes the field it was given.
    """
    p = subprocess.run(["op", *args, "--account", account], stdin=subprocess.DEVNULL, capture_output=True, text=True)
    err = (p.stderr or "").strip().splitlines()
    err = err[-1] if err else f"exit {p.returncode}"
    return p.returncode == 0, p.stdout, re.sub(r"otpauth://\S+", "otpauth://<hidden>", err)


def ask_password(prompt):
    """Read a password from the terminal without echo, or stop if hidden input isn't possible. Faked in tests."""
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt)
        except getpass.GetPassWarning:
            sys.exit("Can't read a password without echoing it here (no terminal); run this in a terminal.")


def load_export(path):
    """Read an export into a list of codes, each with its secret and TOTP parameters."""
    with open(path) as f:
        data = json.load(f)
    if isinstance(data, dict) and "header" in data and "db" in data:
        return load_aegis(path, data)
    accounts = data.get("accounts") if isinstance(data, dict) else None
    if not isinstance(accounts, list):
        sys.exit(f"{path}: neither a LastPass Authenticator export ('accounts' list) nor an Aegis vault.")
    out = []
    for a in accounts:
        secret = re.sub(r"\s", "", str(a.get("secret", ""))).upper()
        if not a.get("accountID") or not secret:
            sys.exit(f"{path}: an account is missing accountID or secret; unexpected format, stopping.")
        out.append({
            "account_id": str(a["accountID"]),
            "issuer": (a.get("originalIssuerName") or a.get("issuerName") or "").strip(),
            "username": (a.get("originalUserName") or a.get("userName") or "").strip(),
            "secret": secret,
            "algorithm": (a.get("algorithm") or "SHA1").upper(),
            "digits": int(a.get("digits") or 6),
            "period": int(a.get("timeStep") or 30),
            "source": LASTPASS_TAG,
        })
    return out


def decrypt_aegis(path, vault, password):
    """Return the decrypted `db` object of a password-protected Aegis vault.

    Format (Aegis docs/vault.md): a password slot holds the master key,
    AES-256-GCM encrypted under scrypt(password, salt, n, r, p); the master key
    AES-256-GCM decrypts the base64 `db`. Nonces and tags are hex in
    `key_params` (slot) and `header.params` (db).
    """
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    header = vault["header"]
    slots = [s for s in header.get("slots") or [] if s.get("type") == AEGIS_PASSWORD_SLOT]
    if not slots:
        sys.exit(f"{path}: the Aegis vault has no password slot.")
    master = None
    for s in slots:
        n, r, p = int(s["n"]), int(s["r"]), int(s["p"])
        key = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(s["salt"]), n=n, r=r, p=p,
                             maxmem=128 * r * (n + 2) + 128 * r * p + (1 << 20), dklen=32)
        kp = s["key_params"]
        try:
            master = AESGCM(key).decrypt(bytes.fromhex(kp["nonce"]),
                                         bytes.fromhex(s["key"]) + bytes.fromhex(kp["tag"]), None)
            break
        except InvalidTag:
            continue
    if master is None:
        sys.exit(f"{path}: wrong password for the Aegis vault.")
    params = header["params"]
    try:
        plain = AESGCM(master).decrypt(bytes.fromhex(params["nonce"]),
                                       base64.b64decode(vault["db"]) + bytes.fromhex(params["tag"]), None)
    except InvalidTag:
        sys.exit(f"{path}: the Aegis vault content failed authentication (corrupted file?).")
    return json.loads(plain)


def split_label(name, issuer):
    """Return (issuer, username) from an Aegis entry's name and issuer.

    Authy (via iauhty-export) names entries "Issuer: account", sometimes with no
    issuer field ("Robinhood") or with a name that is only a label ("BambooHR").
    """
    if ":" in name:
        prefix, rest = (s.strip() for s in name.split(":", 1))
        if not issuer or prefix.lower() == issuer.lower():
            return issuer or prefix, rest
    if not issuer:
        return name, ""
    return issuer, name if "@" in name else ""


def load_aegis(path, vault):
    if (vault["header"] or {}).get("slots"):
        db = decrypt_aegis(path, vault, ask_password(f"Password for {path} (input hidden): "))
    else:
        db = vault["db"]  # unencrypted vault
    entries = db.get("entries") if isinstance(db, dict) else None
    if not isinstance(entries, list):
        sys.exit(f"{path}: the Aegis vault has no 'entries' list; unexpected format, stopping.")
    out, other = [], 0
    for e in entries:
        if e.get("type") != "totp":
            other += 1  # HOTP, Steam and other kinds have no 1Password equivalent here
            continue
        info = e.get("info") or {}
        secret = re.sub(r"\s", "", str(info.get("secret", ""))).upper()
        if not e.get("uuid") or not secret:
            sys.exit(f"{path}: a TOTP entry lacks uuid or secret; unexpected format, stopping.")
        issuer, username = split_label((e.get("name") or "").strip(), (e.get("issuer") or "").strip())
        out.append({
            "account_id": str(e["uuid"]),
            "issuer": issuer,
            "username": username,
            "secret": secret,
            "algorithm": (info.get("algo") or "SHA1").upper(),
            "digits": int(info.get("digits") or 6),
            "period": int(info.get("period") or 30),
            "source": AEGIS_TAG,
        })
    if other:
        print(f"Skipped {other} entries that are not TOTP codes (for example HOTP or Steam); move those by hand.")
    return out


def norm(s):
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def site_keys(item):
    """Normalised names a login can be matched on: its title and URL domains."""
    keys = set()
    title = (item.get("title") or "").lower()
    keys.add(norm(title))
    keys.add(norm(re.sub(r"\.(com|org|net|io|co|us|gov|edu)\b.*$", "", title)))
    for u in item.get("urls") or []:
        href = u.get("href") or ""
        host = urlparse(href if "://" in href else "http://" + href).hostname or ""
        parts = [p for p in host.lower().split(".") if p not in ("www", "")]
        if len(parts) >= 2:
            keys.add(norm(parts[-2]))  # example.com -> example
            keys.add(norm(".".join(parts[-2:])))
    keys.discard("")
    return keys


def issuer_keys(issuer):
    base = issuer.lower()
    keys = {norm(base), norm(re.sub(r"\.(com|org|net|io|co|us|gov|edu)\b.*$", "", base))}
    first = re.split(r"[\s(:/-]", base.strip())[0] if base.strip() else ""
    if len(norm(first)) >= 4:
        keys.add(norm(first))  # "Google Workspace" -> google
    keys.discard("")
    return keys


def cmd_plan(args):
    codes = load_export(args.export)
    ok, out, err = op(["item", "list", "--categories", "Login", "--format", "json"], args.account)
    if not ok:
        sys.exit(f"op item list failed: {err}")
    items = json.loads(out)
    indexed = [(i, site_keys(i)) for i in items]

    rows = []
    for c in codes:
        ik = issuer_keys(c["issuer"])
        cands = [i for i, keys in indexed if ik & keys]
        user = c["username"].lower()
        if len(cands) > 1 and user:
            by_user = [i for i in cands if (i.get("additional_information") or "").lower() == user]
            if by_user:
                cands = by_user
        if len(cands) > 1:
            # Prefer logins whose title is just the site name ("github.com", "GitHub").
            by_title = [i for i in cands if issuer_keys(i.get("title") or "") & ik]
            if by_title:
                cands = by_title
        row = {"account_id": c["account_id"], "issuer": c["issuer"], "username": c["username"],
               "item_id": "", "item_title": "", "item_vault": "", "note": ""}
        if len(cands) == 1:
            i = cands[0]
            row.update(action="add", item_id=i["id"], item_title=i["title"], item_vault=i["vault"]["name"])
        elif len(cands) > 1:
            row.update(action="skip", note="several matches: " + "; ".join(
                f'{i["title"]} [{i["id"]}]' for i in cands[:6]))
        else:
            row.update(action="create", note="no matching login")
        rows.append(row)

    write_plan(args.plan, rows)
    counts = {}
    for r in rows:
        key = "skip (several matches)" if r["note"].startswith("several") else r["action"]
        counts[key] = counts.get(key, 0) + 1
    print(f"{len(rows)} codes -> {args.plan}")
    for k, v in sorted(counts.items()):
        print(f"  {v:4d} {k}")
    print("Review the CSV (fix item_id / action), then run apply.")


def write_plan(path, rows):
    """Write the plan in one step, so an interruption never leaves half a file.

    The rows go to a new, uniquely named mode-600 file next to the plan (mkstemp: never an existing file or
    symlink), which then replaces the plan.
    """
    fd, tmp = tempfile.mkstemp(prefix=".plan-", suffix=".tmp", dir=os.path.dirname(os.path.abspath(path)))
    try:
        with open(fd, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=PLAN_FIELDS, extrasaction="ignore")
            w.writeheader()
            w.writerows(rows)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def otpauth_uri(c):
    label = quote(f'{c["issuer"]}:{c["username"]}' if c["username"] else c["issuer"] or "account", safe=":@")
    q = f'secret={c["secret"]}&algorithm={c["algorithm"]}&digits={c["digits"]}&period={c["period"]}'
    if c["issuer"]:
        q += "&issuer=" + quote(c["issuer"], safe="")
    return f"otpauth://totp/{label}?{q}"


def has_otp(item_id, account):
    """True if the login already has a one-time password field. Reads the item in-process only."""
    ok, out, err = op(["item", "get", item_id, "--format", "json"], account)
    if not ok:
        return None
    return any((fld.get("type") or "").upper() == "OTP" for fld in json.loads(out).get("fields", []))


def cmd_apply(args):
    codes = {c["account_id"]: c for c in load_export(args.export)}
    with open(args.plan, newline="") as f:
        rows = list(csv.DictReader(f))
    unknown = sorted({r["action"] for r in rows} - set(ACTIONS))
    if unknown:
        sys.exit(f"Unknown action {', '.join(map(repr, unknown))} in the plan; use one of {', '.join(ACTIONS)}.")
    todo = [r for r in rows if r["action"] in ("add", "create")]
    if args.only:
        missing = sorted(set(args.only) - {r["account_id"] for r in todo})
        if missing:
            sys.exit(f"--only: no add or create row has account_id {', '.join(missing)}.")
        todo = [r for r in todo if r["account_id"] in args.only]
    bad = [r for r in todo if r["account_id"] not in codes or (r["action"] == "add" and not r["item_id"])]
    if bad:
        sys.exit(f"{len(bad)} rows have an unknown account_id or 'add' without item_id; fix the CSV first.")
    targets = [r["item_id"] for r in todo if r["action"] == "add"]
    dupes = sorted({t for t in targets if targets.count(t) > 1})
    if dupes:
        sys.exit(f"Several rows add a code to the same login ({', '.join(dupes)}); only one would land. Fix the CSV first.")
    for r in todo:
        r["op_account"] = (r.get("account") or "").strip() or args.account
    adds = sum(r["action"] == "add" for r in todo)
    per_account = {}
    for r in todo:
        per_account[r["op_account"]] = per_account.get(r["op_account"], 0) + 1
    print(f"About to add {adds} codes to existing logins and create {len(todo) - adds} new logins "
          f"(new logins go in vault '{args.vault}'). Rows per account: "
          + ", ".join(f"{a}: {n}" for a, n in per_account.items()))
    if not args.yes and input("Type yes to continue: ").strip().lower() != "yes":
        sys.exit("Stopped; nothing changed.")

    done, skipped, failed = 0, 0, 0
    for r in todo:
        c = codes[r["account_id"]]
        name = r["item_title"] or r["issuer"] or r["account_id"]
        field = f"{OTP_LABEL}[otp]={otpauth_uri(c)}"
        if r["action"] == "add":
            existing = has_otp(r["item_id"], r["op_account"])
            if existing is None:
                print(f"  FAIL  {name}: could not read item {r['item_id']}")
                failed += 1
                continue
            if existing:
                print(f"  SKIP  {name}: already has a one-time password")
                skipped += 1
                continue
            ok, _, err = op(["item", "edit", r["item_id"], field], r["op_account"])
        else:
            cmd = ["item", "create", "--category", "login", "--vault", args.vault,
                   "--title", r["issuer"] or f"{c['source']} code", "--tags", c["source"]]
            if c["username"]:
                cmd.append(f"username={c['username']}")
            cmd.append(field)
            ok, _, err = op(cmd, r["op_account"])
        if ok:
            print(f"  OK    {r['action']:6s} {name}")
            done += 1
            r["action"] = "done"  # saved now, so a rerun skips it (only a stop between op and this save is missed)
            write_plan(args.plan, rows)
        else:
            print(f"  FAIL  {name}: {err.replace(c['secret'], '<secret>')}")
            failed += 1
    print(f"Done: {done} written, {skipped} skipped (already had a code), {failed} failed.")
    if failed:
        sys.exit(1)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("plan", "apply"):
        p = sub.add_parser(name)
        p.add_argument("export", help="LastPass Authenticator JSON export or Aegis vault")
        p.add_argument("plan", nargs="?", default="lpa-plan.csv",
                       help="plan CSV written by plan, read by apply (default lpa-plan.csv)")
        p.add_argument("--account", default=DEFAULT_ACCOUNT, help=f"1Password account (default {DEFAULT_ACCOUNT})")
        if name == "apply":
            p.add_argument("--vault", default="Private", help="vault for newly created logins (default Private)")
            p.add_argument("--yes", action="store_true", help="don't ask for confirmation")
            p.add_argument("--only", action="append", metavar="ACCOUNT_ID",
                           help="apply only this row (repeatable), for a one-row test on the real plan")
    args = ap.parse_args()
    cmd_plan(args) if args.cmd == "plan" else cmd_apply(args)


if __name__ == "__main__":
    main()
