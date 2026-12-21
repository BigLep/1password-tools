# Working with the 1Password CLI (`op`)

What I learned about `op` (version 2.43, December 2026) while sorting and de-duplicating about 1,000 family items, much of it driven by an AI agent. Where a point was observed rather than documented, it says so.

## Accounts

- Always pass `--account`. If you also have work accounts, `op` otherwise uses whichever you signed in to last.
- Your own account is easiest through the desktop app integration (Touch ID). Other members of the same family account need manual sign-in: see [family](../family/README.md).
- An account added manually (`op account add`) keeps its Secret Key in plain text in `op`'s config file, protected only by the file's mode (observed with `op` 2.43). The app integration doesn't store one there. Once signed in, `op` works with the key removed from the config (`accountKey`) and the session token passed as `OP_SESSION_<shorthand>`; a plain `OP_SESSION` is ignored.
- Keep a 1Password account's password and Secret Key apart: one alone can't sign in on a new device, both together can ([1Password](https://support.1password.com/secret-key-security/)). For passwords you want out of reach of scripts, the macOS Passwords app (iCloud Keychain) is better: an item saved there was not visible to the `security` command (observed). That is all that was checked; a password you paste passes through the clipboard, and an agent that controls your screen could open the app. The login keychain doesn't: items created there with `security` came back to `security` without any prompt, even when created with no trusted apps (`-T ""`), so it doesn't stop another process running as you.

## Reading items

- `op item list --format json` gives titles, websites, tags, vault and `updated_at`, and an `additional_information` summary that depends on the category (observed): a login's username, **a Secure Note's first line**, **a passport's full number**, a card's first and last four digits, a name for identity and Social Security number items. No password or concealed field is in it. Titles and URLs can still hold anything people typed or imported. For a snapshot an agent will read, drop the summary for everything but logins: `op item list --format json | jq 'map(if .category == "LOGIN" then . else del(.additional_information) end)'`.
- `op item get --format json` includes secret values (passwords, notes, TOTP seeds) even without `--reveal`. Use it only inside a script that keeps the values in memory and prints nothing secret.
- TOTP codes appear as a field with type `OTP`.
- A Login item's earlier passwords appear in its password field's `password_details.history`, even after the field is emptied, and in an item duplicated in the app (observed). To drop them, make a new item from scratch: see [`items/item-renew.py`](../items/README.md).
- **Passkeys do not appear in `op` output at all**, neither in `item list` nor `item get` (observed on items known to hold one). Find them in the app and tag them yourself (for example `HasPasskey`), and treat that tag as the only passkey signal in scripts. Anything not yet checked in the app may still hold a passkey.
- `op item get` needs the full 26-character item ID (or a title); a short prefix fails.
- `op item list --include-archive` adds archived items, with `state` set to `ARCHIVED`.
- `updated_at` changes on every edit, including title and tag changes, so after a rename pass it no longer says when the login itself last changed.
- Items imported from Apple Passwords with Credential Exchange (iPhone: Passwords, Export Data to Another App, 1Password) arrive with no tags, sometimes with a "Display Name" field, and with Apple's dates; passkeys came across too.

## Changing items

- Edit with flags only (`--title`, `--tags`, `--url`). Never pass a JSON template to `op item edit`: the docs say a template replaces the item, which would drop anything it doesn't list, such as a passkey.
- Run `op item edit` with `</dev/null` inside loops. When stdin is a pipe (for example in `... | while read`), it reads stdin as an item template; garbage input fails, but valid JSON would overwrite the item.
- `op item edit --tags` replaces the whole tag list; pass the existing tags plus the new one.
- `op item edit --url` replaces the primary website only, and the CLI cannot clear a website field; do that in the app.
- Archived items can still be edited (observed: tags added to archived items).
- Bursts of edits sometimes fail with `409 Conflict` or rate limits; retry with backoff.
- `op item delete` sends an item to Recently Deleted for 30 days; `op item delete --archive` moves it to the Archive. Prefer archiving for anything a script decided.
- Prefer moving items between vaults in the app. A moved item gets a new ID, so re-list before acting on IDs saved earlier.
- `op item move <id> --current-vault <id> --destination-vault <id>` works, and the moved item kept its title and tags (observed). ASSUMPTION, not checked against the docs: it may drop edit history and may not carry a passkey, so use it only for items you know have none.
- By default 1Password suggests a login anywhere on the website's registrable domain, so `amazon.com` shopping logins show up on `signin.aws.amazon.com` and the other way round. To keep them apart, set each website to "Only fill on this exact host" in the app ([1Password docs](https://support.1password.com/autofill-behavior/)); `op` output doesn't show that setting. iOS keyboard AutoFill ignores it.

## Finding duplicates

- Match on exact website host (with `www.` dropped) plus lowercased username, then compare passwords in memory. This is deliberately strict and misses the same account under other hosts of one site (`go.example.com` and `example.com`); a looser pass on the registrable domain finds those for a person to review.
- To compare passwords without exposing them, hash each one with HMAC under a random key made for that run; equal hashes mean equal passwords, and nothing reusable is kept. Report the result as letters ("password A", "password B") per group.
- Where passwords differ, which one is current is a guess. Dates help only if the items haven't been edited since.
- Before archiving one family member's copy, check they can see the copy that stays.
- Tag before archiving (for example `Archive/Merged with a duplicate`), so the Archive explains itself later.

## Letting an agent do the work without seeing secrets

What an agent with `op` can see, and the other ways to let agents near 1Password, are in [agents-and-1password.md](agents-and-1password.md). What worked here:

- **Metadata only.** The agent works from `op item list` output. Secret values are read only inside a script that compares or checks them in memory and prints nothing secret: password equality as letters, TOTP present yes or no. Better still, the agent works from a snapshot with no session at all; see [agents-and-1password.md](agents-and-1password.md#case-1-an-agent-organizes-your-vaults).
- **People type secrets.** You type every password, including other family members' (`opfam signin` in your own terminal, which reads their Secret Key from your 1Password with Touch ID). The agent only ever gets a session token, but that token reads every secret in the member's vaults until it has been idle for 30 minutes, so the agent's script discipline, not the token, is what keeps secrets out of its context.
- **Proposal, review, then apply.** Every change is first written as a Markdown or CSV proposal that a person reviews and edits. A script then applies exactly the approved rows, with a dry run first whose count is compared with the proposal.
- **Reversible by default.** Archive rather than delete, tag before archiving, never touch items tagged as having a passkey or with a TOTP code, and re-list after every batch to confirm the counts.
- **Private metadata goes no further than it must.** Titles, usernames and websites are private too. Everything the agent reads goes to its model provider; beyond that, keep them in local files, never in an issue or a chat message.
