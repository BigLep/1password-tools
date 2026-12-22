# Export Authy TOTP codes to 1Password

With [iauhty-export](https://github.com/BOTecko/iauhty-export), run inside a [nono](https://nono.sh) sandbox.

Authy has no export. [iauhty-export](https://github.com/BOTecko/iauhty-export) recovers the TOTP secrets from an encrypted Finder backup of an iPhone with Authy signed in, and writes a password-protected Aegis vault that [`lpa2op.py`](README.md) reads. It does not register a fake Authy device, which other Authy export tools do and which can get the Authy account suspended.

iauhty-export is a young, single-author project, so this runs it inside [nono](https://nono.sh) with no network access, read-only access to the backups and its own code, and write access to one output folder only. It uses only the Python standard library (plus Apple's CommonCrypto through `ctypes`), so there is nothing to install.

## Prerequisites

- An **encrypted** Finder backup of an iPhone with Authy installed and signed in (Finder, the iPhone, "Back up all of the data on your iPhone to this Mac", "Encrypt local backup"). An older backup works if no Authy accounts have been added or re-enrolled since.
- The backup folder. Finder writes to `~/Library/Application Support/MobileSync/Backup`, which may be a symlink to another drive; the profile must name the real path.
- `brew install nono`, Python 3.12 or newer with `hashlib.scrypt` (Homebrew Python has it), and a clone of iauhty-export.

## Run

Edit the three `/path/to/...` entries in [`authy-nono-profile.json`](authy-nono-profile.json): the backup folder and the iauhty-export clone (under `filesystem.read`) and the output folder (under `filesystem.allow`). Create the output folder with mode 700, then from inside it:

```
PROFILE=/path/to/1password-tools/authenticators/authy-nono-profile.json
TOOL=/path/to/iauhty-export
BACKUPS="/path/to/MobileSync/Backup"
iauhty() { nono run --no-audit --no-rollback --allow-cwd -p "$PROFILE" -- /opt/homebrew/bin/python3 -I -B -c 'import sys; sys.path.insert(0, sys.argv.pop(1)); from iauhty_export.cli import main; sys.exit(main())' "$TOOL" "$@"; }
iauhty list --root "$BACKUPS"
iauhty extract --root "$BACKUPS" --output authy.json
```

`extract` asks for the backup password and a new export password (at least 8 characters; `lpa2op.py` asks for it later). It writes `authy.json` (an Aegis vault: scrypt N=2^15, r=8, p=1 protects a master key, which AES-256-GCM-encrypts the entries) and `authy-report.txt` (names, issuers and parameters per account, no secrets), and prints a summary of counts. Authy does not store algorithm, digits or period, so the tool assumes SHA1, 6 digits and 30 seconds; spot checks after importing confirm them. "Authy secrets without account record" are usually accounts deleted from Authy, and are not exported.

After a run, nono may list denied paths and offer to save them to a profile: deny them (`d`, then Enter). `/dev/dtracehelper` is Python registering DTrace probes, and the home folders (`~/Desktop`, `~/Documents`, `~/Library/CloudStorage`, ...) are iauhty-export checking whether its output is in a synced folder. The profile already suppresses these prompts. Accepting a prompt writes a profile under `~/.config/nono/profiles/`, which these commands do not use.

Then continue with `lpa2op.py plan authy.json plan.csv`.

## Why the profile looks like this

nono's built-in `default` profile, which this one extends, is not tight enough on its own:

- **Network is allowed by default.** The profile sets `network.block`.
- **DNS still works when the network is blocked**, through the mDNSResponder socket, which could carry data out in lookups. The profile denies `/var/run/mDNSResponder`.
- **The default profile can write to `/tmp`, `$TMPDIR`, `/private/var/folders` and `/dev`** (group `system_write_macos`). The profile excludes that group, and `user_tools`, and grants `/dev/tty` alone so password prompts work.
- **`~/Library/Application Support/MobileSync` is denied** by the default group `deny_macos_private`. Naming the backup's real path when it is on another drive avoids needing `bypass_protection`; if the backups are under MobileSync, add that path to `filesystem.bypass_protection` as well as `filesystem.read`.
- `--no-rollback` makes sure nono never snapshots the writable folder (snapshots go to `$XDG_STATE_HOME/nono/rollbacks/` and would copy the export there), and `--no-audit` turns off nono's session audit trail, which isn't needed here.

Check the policy without running anything using `nono profile show "$PROFILE"` and `nono why -p "$PROFILE" --path PATH --op write`. Before trusting a change, test it from inside the output folder with harmless commands, each of which must fail except the last:

```
nono run --allow-cwd -p "$PROFILE" -- /usr/bin/curl -sS -m 5 https://example.com -o /dev/null
nono run --allow-cwd -p "$PROFILE" -- /opt/homebrew/bin/python3 -I -c "import socket; print(socket.getaddrinfo('example.com', 443))"
nono run --allow-cwd -p "$PROFILE" -- /opt/homebrew/bin/python3 -I -c "open('/tmp/nono-test', 'w')"
nono run --allow-cwd -p "$PROFILE" -- /bin/cat ../some-file-next-to-the-output-folder
nono run --allow-cwd -p "$PROFILE" -- /opt/homebrew/bin/python3 -I -c "import os; open('t', 'w').close(); os.remove('t'); print('write in output folder OK')"
```
