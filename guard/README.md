# op guard

`op` here is a stand-in for the 1Password CLI that asks you before an AI agent runs an `op` command that can print a secret. It works with any agent (Claude Code, Codex, others) and with scripts an agent runs, because it sits on `PATH` in place of `op` instead of inside one agent's settings. Why it exists, and where it fits among the other ways to let agents near 1Password, is in [docs/agents-and-1password.md](../docs/agents-and-1password.md).

It is a guard against mistakes by agents that mean well, not a security boundary: an agent can still run the real `op` by its full path, or read secrets another way. Don't rely on it to stop an agent that is trying to get secrets.

## What it does

Every call goes to the real `op` with the same arguments, except a call that is both:

1. **One whose output can hold a secret value:**
   - `op read`, `op inject`, `op document get`
   - `op item get` (its JSON includes secret values without `--reveal`; `--otp` and `--fields` print values too)
   - `op item create` or `op item edit` with JSON output (`--format json` or `OP_FORMAT=json`). ASSUMPTION, not checked: their JSON output includes secret values the way `op item get`'s does.
   - anything with `--reveal` or `--no-masking`
   - commands that print new tokens: `op signin --raw`, `op account add --raw`, `op service-account create`, `op connect token create`

   `--help` and `-h` always pass.
2. **Made where no person is typing:** stdin is not a terminal, or one of `CLAUDECODE`, `CODEX_SANDBOX`, `CODEX_THREAD_ID` or `ORCA_AGENT_SESSION_ID` is set. Claude Code sets `CLAUDECODE` and runs commands without a terminal on stdin (observed with Claude Code in December 2026). ASSUMPTION, not checked: the Codex variable names. The terminal check doesn't depend on them.

For those calls it shows a macOS dialog with the reason, the full `op` command, the command line of the process that started it (which shows any pipe, such as `| jq ...`), the folder, which agent marker is set and, if configured, a reviewer's verdict. `op` runs only if you click **Allow**. **Deny**, closing the dialog, no answer within 5 minutes, or no way to show a dialog (not macOS) all deny. On deny the guard exits 1 and tells the agent to work from metadata and to read [docs/agents-and-1password.md](../docs/agents-and-1password.md).

You at your own terminal are never asked, because your stdin is a terminal and no agent marker is set.

## Second opinion from a model (optional)

Set `OP_GUARD_REVIEWER` to a command that reads a prompt on stdin and prints an answer. Before showing the dialog, the guard sends it the `op` command, the command line that started it and the folder (never `op` output, which hasn't been produced yet) and shows the answer as `SAFE`, `RISKY` or `UNSURE` with one sentence of explanation. For example, with Claude Code installed:

```sh
export OP_GUARD_REVIEWER='claude -p --model claude-haiku-5-5 --tools "" --no-session-persistence'
```

`--tools ""` gives the reviewer no tools, and `--no-session-persistence` keeps nothing on disk. The reviewer runs with `OP_GUARD_REVIEWING=1`, and the guard denies any secret-printing `op` call made with that set, so a reviewer can't read secrets through it.

Things to know:

- **What leaves your Mac:** the command line, which contains item IDs and sometimes titles or vault names, goes to the reviewer's provider. If the agent itself runs on the same provider, it already sent that text there.
- **It adds a wait:** about 15 seconds per check with the command above (observed).
- **It is advice, not a decision.** In a test on five made-up commands, Haiku 5.5 labelled `| head -c 200` and `| jq '.fields[].value'` RISKY and a `jq` filter that keeps only labels and types SAFE, but also labelled output sent to `/dev/null` RISKY, and a script it couldn't see RISKY rather than UNSURE. Read the command yourself.
- A reviewer that fails or times out (30 seconds) shows "no verdict"; you are still asked.

## Install

1. Put this folder's `op` first on `PATH` for the shells agents use, ahead of the real `op` (Homebrew's is `/opt/homebrew/bin/op`). For example, link it from a folder of your own that comes first:

   ```sh
   mkdir -p ~/bin && ln -s /path/to/1password-tools/guard/op ~/bin/op
   # in ~/.zshenv, so non-interactive shells get it too:
   export PATH="$HOME/bin:$PATH"
   ```

2. Check: `which op` shows the guard, and `op --version` still prints the real version.

The guard finds the real `op` as the first `op` on `PATH` that isn't the guard itself; set `OP_GUARD_REAL_OP` to its full path to choose one. It needs `python3` (any 3.9 or later, standard library only).

## Limits

- An agent can call the real `op` by its full path, or set `PATH` without the guard.
- A command that runs where a terminal is attached and no agent marker is set is not asked about.
- It only sees `op`. Secrets that reach an agent some other way (a file, the clipboard, another tool) are out of its reach.
- When you click Allow, whatever the command prints goes to the agent. Look at what the output is piped into before allowing.
