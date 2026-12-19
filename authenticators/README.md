# Moving TOTP codes into 1Password

`lpa2op.py` copies two-factor (TOTP) secrets from another authenticator app into 1Password logins, without the secrets ever being printed, written to disk in plain text, or seen by anyone helping with the move (including an AI agent).

Supported sources:

- **LastPass Authenticator:** its JSON export (Settings, Transfer accounts, Export to file).
- **Any Aegis vault**, encrypted or not. Entries that are not TOTP codes (HOTP, Steam) are skipped and counted, to move by hand.
- **Authy**, which has no export: [iauhty-export](https://github.com/BOTecko/iauhty-export) recovers the secrets from an encrypted Finder backup of an iPhone with Authy signed in and writes a password-protected Aegis vault, which `lpa2op.py` reads directly.

## Ground rules

- Whoever runs a command that touches secrets types the passwords. Passwords are read with `getpass`, never passed as arguments or environment variables, and the script stops rather than read a password where it can't hide the input (no terminal).
- Nothing secret is printed. `plan` writes a CSV of names, usernames and 1Password item IDs only, so it can be reviewed by anyone (or shown to an agent).
- Each secret reaches 1Password as an `otpauth://` URI in an `op item edit` or `op item create` argument. It is briefly visible to other processes on the same computer (for example via `ps`) while that one `op` call runs. `op item edit` has no way to take a single field on stdin: a piped template replaces the whole item, passkeys included. Errors from `op` are printed with any `otpauth://` URI blanked out.
- The plan CSV is created readable only by you (mode 600).
- Keep exports in a mode-700 folder outside any synced or version-controlled folder, and delete them once the codes are verified.

## Usage

Requirements: [uv](https://docs.astral.sh/uv/) (installs `cryptography` from the script header, needed only for encrypted Aegis vaults) and the 1Password CLI `op`, signed in. LastPass exports also work with plain `python3 -I lpa2op.py`.

```
uv run authenticators/lpa2op.py plan  EXPORT PLAN.csv [--account my.1password.com]
uv run authenticators/lpa2op.py apply EXPORT PLAN.csv [--account my.1password.com] [--vault Private] [--yes] [--only ACCOUNT_ID]
```

The export format is detected from the file. For an encrypted Aegis vault, `plan` and `apply` each ask for the vault password once.

**plan** reads the export and the 1Password login list (titles, URLs, usernames) and writes `PLAN.csv` with one row per code:

| Column | Meaning |
|---|---|
| `account_id` | ID of the code in the export. For Aegis vaults this is the entry UUID, which iauhty-export generates fresh on every run, so a new export needs a new plan. |
| `issuer`, `username` | From the export. Authy names entries "Issuer: account"; these are split into the two columns. |
| `action` | `add` (put the code on `item_id`), `create` (new login titled from the issuer, tagged with the source: "LastPass Authenticator", or "Authy" for any Aegis vault), or `skip`. `apply` sets it to `done` once written. |
| `item_id`, `item_title`, `item_vault` | The matched 1Password login. |
| `note` | Why a row was skipped or created, for example "several matches: ..." with candidate IDs. |
| `account` | Optional: send this row to another 1Password account than `--account`. |

Matching compares the issuer with login titles and URL domains, then narrows by username. It gets most rows right, but review every row: common failures are several logins for one site (duplicates, work vs personal), a code for a login whose title is a person's name, and logins whose URL points somewhere unrelated.

**apply** re-reads the export and the CSV, refuses to run if an action is unknown, two rows target the same login or an `add` row has no `item_id`, shows a summary, and asks for `yes`. It marks each row `done` in the CSV as soon as it is written, and skips a login that already has a one-time password, so a rerun after a failure or an interruption repeats nothing that was recorded as done. The one gap: if `apply` is stopped, or saving the CSV fails, just after 1Password accepted a row, that row still says `create`; check that login in 1Password before rerunning. It exits with status 1 if any row failed. `--only ACCOUNT_ID` applies just that row (repeatable).

## Process

1. **Export** into a private folder (for Authy, see [authy.md](authy.md)).
2. **Plan.** `uv run authenticators/lpa2op.py plan export.json plan.csv`.
3. **Review.** Go through every row, deciding `add`, `create` or `skip`. Keep the untouched plan as `plan.orig.csv` for comparison. For ambiguous rows, list the candidates' titles, usernames and URLs with `op item list --categories Login --format json` (no secrets) and pick one.
4. **One-row test.** Apply one row of the real plan with `--only ACCOUNT_ID`, and check the code with `op item get ITEM_ID --otp --account ACCOUNT` against the old app. Pass `--account`: without it `op` uses the default account, which may be a different one.
5. **Apply** the full plan. The test row is already `done`, so it isn't written again.
6. **Spot-check** several codes the same way, and sign in to a few sites with the 1Password codes. Keep the old authenticator app until then.
7. **Clean up.** Delete the export and any report or test plan. The plan CSVs hold no secrets but do hold account names; keep them private.

## Tests

`./test.sh` from the repo root. `op` is replaced by a fake, so no 1Password account is needed.
