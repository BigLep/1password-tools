# Using `op` as other members of a 1Password Families account

Cleaning up a family's passwords means reading more than your own vaults: each member's Private vault is visible only to them. If you hold the other members' sign-in details (for example for children's accounts, or with a partner's agreement), `opfam` lets the 1Password CLI act as each of them, alongside your own setup.

## Why this needs a tool

- The 1Password desktop app signs in to an account as one user. It will not add the same family account a second time as another member, so the app integration (Touch ID for `op`) only ever covers you.
- With the app integration on, `op account add` refuses: "1Password CLI is now connected with the 1Password app. Add an account through the 1Password app."
- With the integration turned off for a command (`OP_BIOMETRIC_UNLOCK_ENABLED=false`) and a separate config folder (`op --config DIR`), manual sign-in works, and your own `op` setup is left alone.

`opfam` wraps those two settings, names each member by a shorthand, and keeps a session token per member so a script or an agent can run `op` as them without ever handling their password. It also unsets `OP_ACCOUNT`, `OP_SERVICE_ACCOUNT_TOKEN` and `OP_CONNECT_*` for its commands, so it never silently acts as someone else.

## Where to keep each member's password and Secret Key

Signing in to a 1Password account on a new device takes both the account password and the Secret Key; neither alone is enough ([1Password](https://support.1password.com/secret-key-security/)). That protection only holds while they are kept apart, so keep them where different things can read them:

- **Secret Keys** in your own 1Password, where `signin` reads them with Touch ID.
- **Passwords** somewhere scripts can't read, from which you paste them at `signin`. On macOS the Passwords app is better than the login keychain; see [working with op](../docs/working-with-op.md#accounts) for what was checked.

If a member's password is already in your 1Password next to their Secret Key, emptying the field isn't enough: 1Password keeps the old value in the item's password history, which `op` returns. Empty it, then replace the item with [`items/item-renew.py`](../items/README.md).

## Use it one working session at a time

Nothing `opfam` stores is meant to outlive the session you need it for. Sign in the members you need, work, and end with `teardown`. Keep each member's Secret Key in your own 1Password, in an item you can reference (for example a Login item "Alex 1Password" in your Private vault with a `Secret Key` field). Run `signin` in your own terminal:

```
family/opfam signin alex alex@example.com "op://Private/Alex 1Password/Secret Key"   # optional fourth argument: sign-in address (default my.1password.com)
# with several accounts of your own: OP_ACCOUNT=my.1password.com family/opfam signin ...
family/opfam alex vault list
...
family/opfam teardown                             # sign everyone out and delete what opfam stored
```

When a command fails with "No session" or "could not find session token", the session has expired: run the same `signin` again. With an agent, that is the agent's cue to stop and ask you: only you approve the Touch ID prompt and type the member's password.

## How `signin` handles the Secret Key

1. It reads the member's Secret Key from your own 1Password with `op read`, through your normal `op` setup (the desktop app, so Touch ID). If you have several accounts of your own, prefix the command with `OP_ACCOUNT=<your account>` so the read uses the right one.
2. It hands the key to `op account add --signin` in the `OP_SECRET_KEY` environment variable, so it is never typed, printed or put on a command line. `op` asks for the member's password and returns a session token.
3. `op account add` writes the Secret Key into its config file in plain text (it has no option not to). `signin` removes it again straight away: from then on `op` needs only the session token (observed with `op` 2.43). The key is on disk for the moment of sign-in only.

Your own `op` doesn't do this because it uses the desktop app, which keeps your keys encrypted and does the unlocking itself. Other members of the same account can't go through the app (it holds one user per account), so `op` has to use manual sign-in, which keeps the key itself.

## What is stored, where, and for how long

On macOS everything lives on a small RAM disk that `signin` creates at `/Volumes/opfam`. Nothing on it reaches Time Machine or local snapshots, a restart erases it, and `teardown` wipes it by ejecting it. `signin` formats it owned by you with mode 700 and mounts it with ownership on (macOS otherwise mounts disk images with ownership off, which would let other accounts on the Mac read it), checks that took, adds a `.metadata_never_index` file to keep Spotlight out, and marks it with a `.opfam` file. None of this needs admin rights. ASSUMPTION, not checked: like any memory, the RAM disk's pages can be written to macOS's swap, which is encrypted. Setting `OP_FAMILY_DIR` uses an ordinary folder instead (mode 700, also marked), which is required off macOS.

| What | Where | Who can read it | Until |
|---|---|---|---|
| Each member's Secret Key, at rest | Your own 1Password | You, after Touch ID | You delete the item |
| The same key, during `signin` | `config/config` on the RAM disk, mode 600, in plain text | Anything running as your macOS user | The end of that `signin` |
| Each member's account details (email, sign-in address, IDs; no key) | `config/config` on the RAM disk | Same | `teardown` or a restart |
| Each member's session token | `sessions/<member>` on the RAM disk, mode 600, replaced by renaming so a symlink there can't redirect it | Same | `teardown` or a restart; the token itself stops working after 30 minutes without use, and each command resets that clock |
| Their passwords | Nowhere: you type them at `signin` | | |

Each `opfam <member> ...` command passes the token to `op` in the `OP_SESSION_<member>` environment variable (the variable `op` reads for an account with that shorthand; observed with `op` 2.43), never on the command line, where every local process could read it with `ps`. This is also why member names are letters, digits and `_` only.

`teardown` refuses to touch a disk or folder without the marker, so a volume of yours that happens to be called `opfam` is left alone. Otherwise it signs each member out, then ejects the RAM disk, even if a sign-out failed. With `OP_FAMILY_DIR` it instead deletes, one by one, the session tokens, `op`'s config file and the marker, never a folder recursively: it removes the folders only once empty, and lists anything else it finds for you to check. If any sign-out failed it names the members and exits 1; a session that had already expired has nothing to sign out, and any other stays valid until it has gone 30 minutes without use.

What that means:

- **A session token is as good as the member's sign-in until it expires.** Whoever can read `sessions/<member>`, or runs `opfam <member> ...`, can read every secret in that member's vaults (`item get --format json` included). An agent you let run `opfam` has that access; keep its other permissions tight (see the warning in the [top-level README](../README.md)).
- **Anything that can run `op` as you can read the Secret Keys in your 1Password**, an agent in a terminal where you approved Touch ID included. Rules (see [AGENTS.md](../AGENTS.md)) reduce that; only running the agent in a sandbox without access to the 1Password app prevents it.
- **Why the passwords stay typed:** if `opfam` also read each member's password from your 1Password, anything holding your `op` session could sign in as every member without asking you. See [where to keep each member's password and Secret Key](#where-to-keep-each-members-password-and-secret-key).

## Day to day

Give an agent a member's snapshot, not their session: sign in, save the list, tear down, and let the agent plan from the file.

```
family/opfam alex item list --format json | jq 'map(if .category == "LOGIN" then . else del(.additional_information) end)' > alex-snapshot.json
family/opfam teardown
```

To apply a plan you have reviewed, sign in again, run the apply tool yourself, and tear down. Each member's session can read everything in their vaults, Private included, so keep it open only while you need it.

Every member's own vault is called `Private`, so pass vault IDs (from `vault list`), not names.

## Notes

- Moving items out of a member's Private vault can only be done as that member: with `opfam <member> item move`, or in the app on their own device. See [working with op](../docs/working-with-op.md) for what `item move` does and does not carry.
- Before archiving a member's copy of a duplicate, check they can see the copy that stays; children often cannot see the parents' shared vaults.
