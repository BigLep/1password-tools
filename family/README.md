# Using `op` as other members of a 1Password Families account

Cleaning up a family's passwords means reading more than your own vaults: each member's Private vault is visible only to them. If you hold the other members' sign-in details (for example for children's accounts, or with a partner's agreement), `opfam` lets the 1Password CLI act as each of them, alongside your own setup.

## Why this needs a tool

- The 1Password desktop app signs in to an account as one user. It will not add the same family account a second time as another member, so the app integration (Touch ID for `op`) only ever covers you.
- With the app integration on, `op account add` refuses: "1Password CLI is now connected with the 1Password app. Add an account through the 1Password app."
- With the integration turned off for a command (`OP_BIOMETRIC_UNLOCK_ENABLED=false`) and a separate config folder (`op --config DIR`), manual sign-in works, and your own `op` setup is left alone.

`opfam` wraps those two settings, names each member by a shorthand, and keeps a session token per member so a script or an agent can run `op` as them without ever handling their password. It also unsets `OP_ACCOUNT`, `OP_SERVICE_ACCOUNT_TOKEN` and `OP_CONNECT_*` for its commands, so it never silently acts as someone else.

## Use it one working session at a time

Nothing `opfam` stores is meant to outlive the session you need it for. Start each session by adding the members you need, and end it with `teardown`. Run the `add` and `signin` lines in your own terminal; they ask for the member's Secret Key and password, which you look up yourself (for example in their Emergency Kit, or the item you keep it in):

```
family/opfam add alex alex@example.com            # optional third argument: sign-in address (default my.1password.com)
family/opfam signin alex
family/opfam alex vault list
...
family/opfam teardown                             # sign everyone out and delete what opfam stored
```

## What is stored, where, and for how long

Everything lives in `~/.config/op-family` (override with `OP_FAMILY_DIR`). `opfam` creates it with mode 700 and resets that on every run. `teardown` signs each member out, deletes `config/` and `sessions/` (even if a sign-out failed, since the Secret Keys on disk are the bigger risk), and removes the folder if nothing else is in it. If any sign-out failed it names the members and exits 1: their sessions stay valid until they have gone 30 minutes without use.

| What | Where | Who can read it | Until |
|---|---|---|---|
| Each added member's account details and **Secret Key, in plain text** (written by `op account add`; observed with `op` 2.43) | `config/config`, mode 600 | Anything running as your macOS user, an agent included | `teardown` |
| Each member's session token | `sessions/<member>`, mode 600, replaced by renaming so a symlink there can't redirect it | Same | `teardown`; the token itself stops working after 30 minutes without use, and each command resets that clock |
| Their passwords | Nowhere: you type them at `signin` | | |

How the token is used: each `opfam <member> ...` command reads `sessions/<member>` and passes it to `op` in the `OP_SESSION` environment variable, never on the command line, where every local process could read it with `ps`. ASSUMPTION: `op` reads `OP_SESSION` as its documentation says ([sign in manually](https://www.1password.dev/cli/sign-in-manually/)); this has not yet been run against a live session.

What that means:

- **The Secret Key is one of the two factors protecting the member's account.** With it on disk, anyone who also learns their password can sign in from anywhere. Keep it there only while you work, and never in a synced or backed-up folder you don't control. Time Machine will copy it if a backup runs during a session.
- **A session token is as good as the member's sign-in until it expires.** Whoever can read `sessions/<member>`, or runs `opfam <member> ...`, can read every secret in that member's vaults (`item get --format json` included). An agent you let run `opfam` has that access; keep its other permissions tight (see the warning in the [top-level README](../README.md)).

## Day to day

```
family/opfam alex item list --vault <vault ID> --format json
```

Every member's own vault is called `Private`, so pass vault IDs (from `vault list`), not names.

When a command fails with "no active session found", rerun `family/opfam signin <member>` in your own terminal. With an agent, that is the agent's cue to stop and ask you: only you type the member's password.

## Notes

- Moving items out of a member's Private vault can only be done as that member: with `opfam <member> item move`, or in the app on their own device. See [working with op](../docs/working-with-op.md) for what `item move` does and does not carry.
- Before archiving a member's copy of a duplicate, check they can see the copy that stays; children often cannot see the parents' shared vaults.
