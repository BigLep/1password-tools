# 1password-tools

Unofficial tools and notes for moving into and managing [1Password](https://1password.com) with the [`op` CLI](https://developer.1password.com/docs/cli/), including families and AI agents. Not affiliated with or endorsed by 1Password.

Everything here was written while moving a family off LastPass, Apple Passwords, browser password stores and several authenticator apps, with an AI coding agent doing much of the work. The tools are built so that neither the agent nor the logs ever see a password or one-time-code secret: they work from metadata, keep secrets in memory inside one process, and write reviewable plans before changing anything.

## What's here

| Path | What it does |
|---|---|
| [`authenticators/`](authenticators/README.md) | `lpa2op.py`: copy TOTP codes from LastPass Authenticator or any Aegis vault into 1Password logins. [`authy.md`](authenticators/authy.md): export Authy codes (which Authy itself won't do) inside a no-network sandbox. |
| [`browsers/`](browsers/README.md) | `browser2op.py`: copy Chrome, Brave and Dia saved passwords into 1Password. `browser-nosave.py`: stop those browsers saving passwords afterwards. |
| [`family/`](family/README.md) | `opfam`: run `op` as other members of a 1Password Families account, which the desktop app integration can't do. |
| [`docs/working-with-op.md`](docs/working-with-op.md) | What `op` can and can't see (passkeys are invisible to it), how to change items safely, finding duplicates, and letting an agent clean up a vault without seeing secrets. |

Passwords from LastPass and Apple Passwords need no tools here. Use 1Password's own LastPass importer (it doesn't bring LastPass Authenticator codes; that's what `authenticators/` is for) and, for Apple, Credential Exchange on an iPhone (Passwords, Export Data to Another App, 1Password), which brought passkeys across too.

## Requirements

macOS, the 1Password CLI `op` (signed in), and [uv](https://docs.astral.sh/uv/) (or Python 3.9+ with `cryptography` for the scripts that decrypt). `opfam` is a zsh script.

## Tests

```
uv run --no-project --with cryptography python -I -m unittest discover -s authenticators/tests
uv run --no-project --with cryptography python -I -m unittest discover -s browsers/tests
```

`op`, the macOS keychain and browser profiles are replaced by fakes, so no 1Password account is needed. CI runs the same commands.

## License

[MIT](LICENSE)
