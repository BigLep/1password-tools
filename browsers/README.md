# Browser passwords into 1Password

Tools for Chromium browsers on macOS (Chrome, Brave and Dia): copy their saved passwords into 1Password, stop them saving new ones, then delete the browser copies.

## browser2op.py: copy saved passwords

```
uv run browsers/browser2op.py plan  [PLAN.csv] [--browser chrome] [--profile PROFILE]... [--account ACCOUNT]
uv run browsers/browser2op.py apply [PLAN.csv] [--account ACCOUNT] [--vault Private] [--yes]
uv run browsers/browser2op.py check [PLAN.csv] [--verbose] [--include-archive] [--report FILE] [--account ACCOUNT]
```

- **plan** lists every saved login in every profile of each browser (site, username, profile name; no passwords are read) and compares them with your 1Password logins. A login 1Password already has (same host, ignoring a leading `www.`, and same username) is marked `skip` with the matching item's ID, as are Android app logins and repeats across profiles. The `website` column is what `apply` saves and titles the item with: the address cut to scheme and host, without `www.`; edit it to drop a sign-in subdomain such as `login.`. `--profile` (a profile's name or folder, repeatable) limits the plan to those profiles. The CSV has no secrets and is created readable only by you.
- **apply** decrypts and imports only the rows marked `create` or `archive`. An `archive` row is imported and then moved to 1Password's Archive, titled `<site> (old browser password)` and tagged `Archive/Old browser password`: searchable there, but not offered when filling. If archiving fails, the row keeps the new item's ID in `created_id` and a rerun only archives it. It asks macOS for each browser's "Safe Storage" key (macOS shows a prompt; click Allow), decrypts in this process, and sends each item to `op item create` on stdin, so passwords are never printed, written to disk or put on a command line. Before importing a row it checks the saved login still has the reviewed site and username. New logins are tagged `Imported/<Browser> <profile>`. Optional `account` and `vault` columns send a row elsewhere. Each imported row is marked `done` in the CSV straight away, so a rerun after a failure or an interruption repeats nothing that was recorded as done. If `apply` is stopped, or saving the CSV fails, just after 1Password accepted a row, that row still says `create`; check for that login in 1Password before rerunning. It exits with status 1 if any row failed.
- **check** compares each row's browser password with every 1Password login that matches it now (same rule as `plan`; every login for the site when the browser saved no username; and the item in the row's `op_item_id`, which you can fill in to compare with a login on another host or under another username), so it works both before `apply` and afterwards to verify the import. It reports only verdicts: `same` (at least one match has this password), `DIFFERENT` (matches, none with this password), `MISSING` (no match), and for a row that repeats an earlier one and has no match, `repeat-same` or `repeat-DIFFERENT` against that earlier row. Archived items are left out unless you pass `--include-archive`. `--report FILE` also writes them to a CSV readable only by you, with each matching item's vault and ID and no passwords.

Review the plan before applying: set `action` to `skip` for profiles that belong to someone else, old jobs or test accounts. Where `check` says `DIFFERENT`, the browser copy is often an old password, but not always; decide per site.

The "Login Data" databases, with their write-ahead logs, are copied before reading, and the copy is taken again if the browser changes either file meanwhile, so the browsers can stay open. If a browser keeps writing, the script stops and asks you to quit it.

## browser-nosave.py: stop the browsers saving passwords

Once 1Password is the password manager, turn off each profile's "Offer to save passwords and passkeys" and auto sign-in, so passwords don't quietly pile up in the browser again:

```
python3 -I browsers/browser-nosave.py                     show each profile's current setting
python3 -I browsers/browser-nosave.py --apply             turn saving off in every profile
python3 -I browsers/browser-nosave.py --apply --skip Work leave a profile alone
python3 -I browsers/browser-nosave.py --apply --profile Kids change only that profile
```

Quit the browsers first: they rewrite their Preferences file on exit and would undo the change. Each changed file is backed up next to it as `Preferences.bak-nosave`. Run without `--apply` after reopening to confirm the setting stuck; sync can bring a profile's old setting back.

## browser-clear.py: delete the browser copies

Once 1Password has a browser's logins, delete them from the browser so there is one copy to keep current:

```
python3 -I browsers/browser-clear.py plan   [PLAN.csv] [--browser chrome] [--account ACCOUNT]... [--profile PROFILE]... [--skip PROFILE]... [--delete-unmatched]
python3 -I browsers/browser-clear.py apply  [PLAN.csv] [--yes]
python3 -I browsers/browser-clear.py verify [PLAN.csv]
```

The plan defaults to `browser-clear-plan.csv`. Nothing is decrypted and no "Safe Storage" key is requested; deleting a row doesn't need one.

- **plan** lists every saved login in every profile, as `browser2op.py plan` does (site, username, profile; no passwords are read), and compares them with the 1Password logins of each `--account` (repeatable; default `my.1password.com`), using the same rule: same host ignoring a leading `www.`, same username, except that the username must match exactly, case included. A login 1Password has is marked `delete`; one 1Password has only under a different username case (`Alex` and `alex`) is kept, with a note to change it to `delete` if it is the same account, since some sites treat those as different accounts; everything else `keep`, with the reason in `note`. With `--delete-unmatched`, logins 1Password doesn't have (Android app logins included) are marked `delete` too, with `note` `NOT in 1Password`. `--profile` limits the plan to the named profiles; `--skip` takes a profile name or folder and keeps all of that profile's logins. The `synced` column says whether the login's database syncs, and `how` says how it will be deleted: `file` (by this tool) or `browser` (by you, in the browser). The CSV has no secrets and is created readable only by you.
- **apply** lists by name every `delete` row that is not in 1Password (deleting those loses them, apart from the backups), confirms, then for `how=file` rows deletes them from the browser's database, one database at a time: it refuses while that browser is running, checks the database still doesn't sync, backs it up next to itself as `Login Data.bak-clear-<date>-<time>` (readable only by you), checks each row still has the reviewed site and username, deletes the rows in one transaction with SQLite foreign keys on (so the login's notes and leaked-password warnings go with it, as when the browser deletes it), and checks the result. If SQLite's integrity check fails after the commit, that database's rows are reported as failed, with the check's message and the backup's path, and are not marked `done`. The deletions did happen, so a rerun finds those rows gone and marks them `done` without warning: check the database, or restore the backup, before rerunning. If anything fails before the commit, nothing in that database changes. Each database's rows are marked `done` in the CSV right after its commit. If `apply` is stopped between the commit and saving the CSV, those rows still say `delete`; a rerun finds them gone and marks them `done` without deleting anything else. For `how=browser` rows it changes nothing and prints a checklist per profile of the logins to delete in the browser's own password manager. It exits with status 1 if any row failed.
- **verify** rescans (browsers may be open), marks `delete` rows whose login is gone as `done`, and reports any `done` login that is back as `RETURNED` (sync restored it), setting it back to `delete` with `how=browser`. Run it after deleting in the browsers, and again a day later, once sync has run.

Review the plan before applying: change `delete` to `keep` for anything you want left in the browser.

The backup holds the browser's passwords, still encrypted with the browser's key, exactly as the original file does. Delete the `.bak-clear-*` files once `verify` is clean. To undo, quit the browser and copy the backup over `Login Data` (or `Login Data For Account`).

### Why synced logins are deleted in the browser

A database syncs when it holds sync records (its `sync_model_metadata` or `sync_entities_metadata` table has rows, or the tables are missing so the tool can't tell). That covers logins saved to a Google account (`Login Data For Account`), Chrome Sync and Brave Sync. Deleting rows from such a file doesn't work:

- Chromium sends a deletion to the sync server only when its own password store deletes the login ([`password_sync_bridge.cc`](https://github.com/chromium/chromium/blob/43c646eb9ef637ff3c3f8b9f5a4a50e97ed5c59f/components/password_manager/core/browser/sync/password_sync_bridge.cc#L320-L377), `ActOnPasswordStoreChanges`).
- When it finds sync records for a row that is gone, it forgets the row locally and tells the server nothing ([`client_tag_based_data_type_processor.cc`](https://github.com/chromium/chromium/blob/43c646eb9ef637ff3c3f8b9f5a4a50e97ed5c59f/components/sync/model/client_tag_based_data_type_processor.cc#L1324-L1343), `ConsumeDataBatch`: "treat it as if UntrackEntity() had been called").
- A full resync adds back any login that "exists only in the remote model" (`MergeFullSyncData` in the same bridge), and Chrome forces one at startup in several ordinary cases, such as after a browser update adds password fields (`PasswordSyncBridge::Init`).

So the copy on Google's or Brave's servers, and on your other devices, would stay and could come back. Delete those logins in the browser instead, one at a time: for Chrome, Google Password Manager (`chrome://password-manager/passwords`) or [passwords.google.com](https://support.google.com/chrome/answer/95606) for Google account logins. Avoid "Delete browsing data" and "Delete all Google Password Manager data": they delete every login in the profile, and the second deletes passkeys too ([Google](https://support.google.com/chrome/answer/95606)), which `op` can't see. ASSUMPTION: a login deleted in desktop Chrome's password manager is deleted from the Google account and so from your other devices; Google's help says so only for Android ([Google](https://support.google.com/chrome/answer/2392709)).

Brave builds Chromium's password sync bridge unchanged on macOS ([brave-core](https://github.com/brave/brave-core/blob/732a95308cecf0b24b55916aaf244a28a9e23069/chromium_src/components/password_manager/core/browser/sync/password_sync_bridge.cc)), so the same applies to Brave Sync. Dia's databases are checked the same way; ASSUMPTION: Dia has no password sync (its help says nothing either way).

Things the tool can't see:

- Turning sync off keeps the local logins and deletes only the sync records (`ApplyDisableSyncChanges`). A profile that synced once and no longer does is marked `file`, and copies may still sit on the sync server.
- ASSUMPTION: the checklist's `open -na "<browser>" --args --profile-directory=... chrome://password-manager/passwords` command opens that profile's password manager; if it doesn't, open the profile's Settings and search for Passwords.

## Tests

`./test.sh` from the repo root. The tests build fake browser profiles and replace the keychain and `op` with fakes.
