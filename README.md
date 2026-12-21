# 1password-tools

Unofficial tools and notes for moving into and managing [1Password](https://1password.com) with the [`op` CLI](https://developer.1password.com/docs/cli/), including families and AI agents. Not affiliated with or endorsed by 1Password.

> [!WARNING]
> **Working with passwords and AI agents is risky. Use these tools at your own risk.**
>
> These scripts read and write the most sensitive data you have. An agent that can run `op` can read every secret your session can reach, and a mistake or a malicious instruction hidden in a web page, file or item can turn that into a leak or a wiped vault. The safeguards described here reduce that risk; they do not remove it. Before you use anything here:
>
> - **Read the code yourself, and have your agent review it for vulnerabilities before running it.** Don't trust it because it is public, or because an agent wrote or recommends it. That includes these scripts.
> - **Run agents in a sandbox.** For example, run the agent with [nono](https://nono.sh) so it has no network access beyond what it needs and can only write to one working folder, the way [`authenticators/authy.md`](authenticators/authy.md) runs a third-party export tool.
> - **Keep secrets out of the agent's context.** Let the agent work from metadata, type every password and Secret Key yourself, and never let it run `op read`, `op item get` or anything else that prints a secret; [`guard/`](guard/README.md) asks you before it does. [docs/agents-and-1password.md](docs/agents-and-1password.md) explains why and what else to use.
> - **Make changes reversible.** Dry-run first, archive rather than delete, and have a current backup (1Password's 1PUX export, kept offline and encrypted) before any bulk change.

Everything here was written while moving a family off LastPass, Apple Passwords, browser password stores and several authenticator apps, with an AI coding agent doing much of the work. The tools are built so that neither the agent nor the logs see a password or one-time-code secret: they work from metadata, keep secrets in memory inside one process, and write reviewable plans before changing anything. Two exceptions are worth knowing: `lpa2op.py` hands each TOTP secret to `op` on its command line, where other processes on the same Mac can briefly see it, and a family member's session token (`family/opfam`) gives whoever holds it every secret in that member's vaults until it expires.

## What's here

| Path | What it does |
|---|---|
| [`authenticators/`](authenticators/README.md) | `lpa2op.py`: copy TOTP codes from LastPass Authenticator or any Aegis vault into 1Password logins. [`authy.md`](authenticators/authy.md): export Authy codes (which Authy itself won't do) inside a no-network sandbox. |
| [`browsers/`](browsers/README.md) | `browser2op.py`: copy Chrome, Brave and Dia saved passwords into 1Password. `browser-nosave.py`: stop those browsers saving passwords afterwards. `browser-clear.py`: delete the browser copies once 1Password has them. |
| [`items/`](items/README.md) | `item-renew.py`: replace items with fresh copies that carry no password history, which 1Password keeps even when you empty the field or duplicate the item. |
| [`family/`](family/README.md) | `opfam`: run `op` as other members of a 1Password Families account, which the desktop app integration can't do. |
| [`guard/`](guard/README.md) | `op`: a stand-in for the 1Password CLI that asks you, in a macOS dialog, before an AI agent runs an `op` command that can print a secret. Works with any agent and with the scripts agents run. |
| [`docs/working-with-op.md`](docs/working-with-op.md) | What `op` can and can't see (passkeys are invisible to it), how to change items safely, finding duplicates, and letting an agent clean up a vault without seeing secrets. |
| [`docs/agents-and-1password.md`](docs/agents-and-1password.md) | What an agent with `op` can see (concealed fields included), and the options for each use: agents organizing your vaults, and agents using a credential (1Password for Claude, service accounts, OpenShell, Environments). |

Passwords from LastPass and Apple Passwords need no tools here. Use 1Password's own LastPass importer (it doesn't bring LastPass Authenticator codes; that's what `authenticators/` is for) and, for Apple, Credential Exchange on an iPhone (Passwords, Export Data to Another App, 1Password), which brought passkeys across too.

## Requirements

macOS, the 1Password CLI `op` (signed in), and [uv](https://docs.astral.sh/uv/) (or Python 3.15+ with `cryptography` 51.0.1 for the scripts that decrypt; uv installs the exact versions and hashes in each script's committed `.lock` file). `opfam` is a zsh script.

## Tests

```
./test.sh
```

`op`, the macOS keychain and browser profiles are replaced by fakes, so no 1Password account is needed. It needs uv, and zsh for the `opfam` tests. CI runs the same script.

## Contributing and security

Read [AGENTS.md](AGENTS.md) before changing anything: it holds the secret-handling rules, test expectations and commit conventions (Conventional Commits). Report vulnerabilities privately as [SECURITY.md](SECURITY.md) describes.

## License

[MIT](LICENSE)
