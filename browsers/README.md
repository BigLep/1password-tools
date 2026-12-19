# Browser passwords into 1Password

Tools for Chromium browsers on macOS (Chrome, Brave and Dia): copy their saved passwords into 1Password, then stop them saving new ones.

## browser2op.py: copy saved passwords

```
uv run browsers/browser2op.py plan  [PLAN.csv] [--browser chrome] [--account ACCOUNT]
uv run browsers/browser2op.py apply [PLAN.csv] [--account ACCOUNT] [--vault Private] [--yes]
uv run browsers/browser2op.py check [PLAN.csv] [--verbose]
```

- **plan** lists every saved login in every profile of each browser (site, username, profile name; no passwords are read) and compares them with your 1Password logins. A login 1Password already has (same site and username) is marked `skip` with the matching item's ID, as are Android app logins and repeats across profiles. The CSV has no secrets.
- **apply** decrypts and imports only the rows marked `create`. It asks macOS for each browser's "Safe Storage" key (macOS shows a prompt; click Allow), decrypts in this process, and sends each item to `op item create` on stdin, so passwords are never printed, written to disk or put on a command line. New logins are tagged `Imported/<Browser> <profile>`. Optional `account` and `vault` columns send a row elsewhere. Imported rows are marked `done`, so a rerun creates nothing twice.
- **check** compares the browser's password with the matching 1Password login for rows already in 1Password and reports only `same` or `DIFFERENT`.

Review the plan before applying: set `action` to `skip` for profiles that belong to someone else, old jobs or test accounts. Where `check` says `DIFFERENT`, the browser copy is often an old password, but not always; decide per site.

The "Login Data" databases are copied before reading, so the browsers can stay open.

## browser-nosave.py: stop the browsers saving passwords

Once 1Password is the password manager, turn off each profile's "Offer to save passwords and passkeys" and auto sign-in, so passwords don't quietly pile up in the browser again:

```
python3 -I browsers/browser-nosave.py                     show each profile's current setting
python3 -I browsers/browser-nosave.py --apply             turn saving off in every profile
python3 -I browsers/browser-nosave.py --apply --skip Work leave a profile alone
```

Quit the browsers first: they rewrite their Preferences file on exit and would undo the change. Each changed file is backed up next to it as `Preferences.bak-nosave`. Run without `--apply` after reopening to confirm the setting stuck; sync can bring a profile's old setting back.

## Tests

```
uv run --no-project --with cryptography python -I -m unittest discover -s browsers/tests
```

The tests build fake browser profiles and replace the keychain and `op` with fakes.
