# Browser passwords into 1Password

Tools for Chromium browsers on macOS (Chrome, Brave and Dia): copy their saved passwords into 1Password, then stop them saving new ones.

## browser2op.py: copy saved passwords

```
uv run browsers/browser2op.py plan  [PLAN.csv] [--browser chrome] [--account ACCOUNT]
uv run browsers/browser2op.py apply [PLAN.csv] [--account ACCOUNT] [--vault Private] [--yes]
uv run browsers/browser2op.py check [PLAN.csv] [--verbose]
```

- **plan** lists every saved login in every profile of each browser (site, username, profile name; no passwords are read) and compares them with your 1Password logins. A login 1Password already has (same host, ignoring a leading `www.`, and same username) is marked `skip` with the matching item's ID, as are Android app logins and repeats across profiles. The CSV has no secrets and is created readable only by you.
- **apply** decrypts and imports only the rows marked `create`. It asks macOS for each browser's "Safe Storage" key (macOS shows a prompt; click Allow), decrypts in this process, and sends each item to `op item create` on stdin, so passwords are never printed, written to disk or put on a command line. Before importing a row it checks the saved login still has the reviewed site and username. New logins are tagged `Imported/<Browser> <profile>`. Optional `account` and `vault` columns send a row elsewhere. Each imported row is marked `done` in the CSV straight away, so a rerun after a failure or an interruption repeats nothing that was recorded as done. If `apply` is stopped, or saving the CSV fails, just after 1Password accepted a row, that row still says `create`; check for that login in 1Password before rerunning. It exits with status 1 if any row failed.
- **check** reads both passwords, the browser's and the matching 1Password login's, for rows already in 1Password, and reports only `same` or `DIFFERENT`.

Review the plan before applying: set `action` to `skip` for profiles that belong to someone else, old jobs or test accounts. Where `check` says `DIFFERENT`, the browser copy is often an old password, but not always; decide per site.

The "Login Data" databases, with their write-ahead logs, are copied before reading, and the copy is taken again if the browser changes either file meanwhile, so the browsers can stay open. If a browser keeps writing, the script stops and asks you to quit it.

## browser-nosave.py: stop the browsers saving passwords

Once 1Password is the password manager, turn off each profile's "Offer to save passwords and passkeys" and auto sign-in, so passwords don't quietly pile up in the browser again:

```
python3 -I browsers/browser-nosave.py                     show each profile's current setting
python3 -I browsers/browser-nosave.py --apply             turn saving off in every profile
python3 -I browsers/browser-nosave.py --apply --skip Work leave a profile alone
```

Quit the browsers first: they rewrite their Preferences file on exit and would undo the change. Each changed file is backed up next to it as `Preferences.bak-nosave`. Run without `--apply` after reopening to confirm the setting stuck; sync can bring a profile's old setting back.

## Tests

`./test.sh` from the repo root. The tests build fake browser profiles and replace the keychain and `op` with fakes.
