# Using `op` as other members of a 1Password Families account

Cleaning up a family's passwords means reading more than your own vaults: each member's Private vault is visible only to them. If you hold the other members' sign-in details (for example for children's accounts, or with a partner's agreement), `opfam` lets the 1Password CLI act as each of them, alongside your own setup.

## Why this needs a tool

- The 1Password desktop app signs in to an account as one user. It will not add the same family account a second time as another member, so the app integration (Touch ID for `op`) only ever covers you.
- With the app integration on, `op account add` refuses: "1Password CLI is now connected with the 1Password app. Add an account through the 1Password app."
- With the integration turned off for a command (`OP_BIOMETRIC_UNLOCK_ENABLED=false`) and a separate config folder (`op --config DIR`), manual sign-in works, and your own `op` setup is left alone.

`opfam` wraps those two settings, names each member by a shorthand, and keeps a session token per member so a script or an agent can run `op` as them without ever handling their password. It also unsets `OP_ACCOUNT`, `OP_SERVICE_ACCOUNT_TOKEN` and `OP_CONNECT_*` for its commands, so it never silently acts as someone else.

**A session token is as good as the member's sign-in until it expires.** Whoever can read `sessions/<member>`, or runs `opfam <member> ...`, can read every secret in that member's vaults (`item get --format json` included). An agent you let run `opfam` therefore has that access; keep its other permissions tight (see the warning in the [top-level README](../README.md)).

## Setup, once per member

Run these in your own terminal; they ask for the member's Secret Key and password:

```
family/opfam add alex alex@example.com            # optional third argument: sign-in address (default my.1password.com)
family/opfam signin alex
family/opfam alex vault list
```

Config and tokens live in `~/.config/op-family` (override with `OP_FAMILY_DIR`), with folders mode 700 and files mode 600:

- `config/`: the `op` config holding the manually added accounts. It holds no passwords, but `op` stores each member's **Secret Key in plain text** there (observed with `op` 2.43), protected only by the file's mode. Anything running as you, an agent included, can read it, so tear this folder down when you are done.
- `sessions/<member>`: the member's current session token. `opfam` resets these modes on every run and replaces the token file by renaming, so a symlink placed there can't redirect it.

## Day to day

```
family/opfam alex item list --vault <vault ID> --format json
```

Every member's own vault is called `Private`, so pass vault IDs (from `vault list`), not names.

Session tokens expire after 30 minutes without use; each command resets that clock. When a command fails with "no active session found", rerun `family/opfam signin <member>` in your own terminal. With an agent, that is the agent's cue to stop and ask you: only you type the member's password.

## Tearing down

When you are done, sign each member out and delete the folder:

```
family/opfam alex signout
rm -r ~/.config/op-family
```

## Notes

- Moving items out of a member's Private vault can only be done as that member: with `opfam <member> item move`, or in the app on their own device. See [working with op](../docs/working-with-op.md) for what `item move` does and does not carry.
- Before archiving a member's copy of a duplicate, check they can see the copy that stays; children often cannot see the parents' shared vaults.
