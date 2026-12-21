# op guard

**A speed bump, not a security boundary.** `op` here is a stand-in for the 1Password CLI that asks you before an AI agent runs any `op` command other than a metadata-only one. It catches mistakes by agents that mean well. It can't stop an agent that is trying to get secrets: that agent can run the real `op` by its full path, or read secrets another way. The safer setup is not to give an agent an `op` session at all; see [docs/agents-and-1password.md](../docs/agents-and-1password.md).

It works with any agent (Claude Code, Codex, others) and with scripts an agent runs, because it sits on `PATH` in place of `op` instead of inside one agent's settings.

## What it does

**Calls by a person pass unchanged.** A call counts as yours when its process has a controlling terminal and none of `CLAUDECODE`, `CODEX_SANDBOX`, `CODEX_THREAD_ID` or `ORCA_AGENT_SESSION_ID` is set. Anything you start from your shell has a controlling terminal, including a script that gives `op` an empty stdin, so you aren't asked when you run this repo's tools. Commands Claude Code runs have no controlling terminal and have `CLAUDECODE` set (observed with Claude Code in December 2026). ASSUMPTION, not checked: the Codex variable names, and whether other agents' commands have a controlling terminal; an agent whose commands have one and that sets none of those variables is treated as you.

**An agent may run only metadata-only commands without asking:** `op item list`, `op vault list`, `op vault get`, `op whoami`, `op account list`, `op account get`, `op user list`, `op user get`, `op group list` and `op group get`, with only known global flags (`--account`, `--format`, `--config`, `--debug` and the like) before the command words, plus any request for help: `--help`, `-h` or `--version` with no other flags (next to another flag, a help flag could be that flag's value, as in `op read X --out-file --help`). Their output is titles, IDs, websites, vault and account names. `op item list`'s JSON also has a per-category summary that holds a Secure Note's first line and a passport's number (see [working-with-op.md](../docs/working-with-op.md#reading-items)); for an agent, the guard drops that summary from everything but logins (whose summary is the username). Its table output has no summary. That is still private, and it is text other people wrote (imported titles and URLs), so treat it as data.

**Everything else asks**, including:

- commands whose output can hold a secret value: `op read`, `op inject`, `op document get`, `op item get` (its JSON includes secret values without `--reveal`), `op item create` or `op item edit` with JSON output, anything with `--reveal` or `--no-masking`, and commands that print tokens (`op signin`, `op account add --raw`, `op service-account create`, `op connect token create`);
- commands that change, delete, move or share data: `op item edit`, `op item delete`, `op item move`, `op item share` (which makes a link anyone can open), `op vault delete`, `op user delete` and the rest;
- `op run`, whose masking of secrets in a program's output is best effort: a program that encodes a value (for example with `base64`) gets past it.

For those calls it shows a macOS dialog with the reason, the command line of the process that started it (which shows any pipe, such as `| jq ...`), the folder, which agent marker is set, a reviewer's verdict if configured and, last, the `op` command itself. The command's text is the part the agent controls, so it comes last, newlines and other control characters in it are spelled out (a command can't add lines that look like the dialog's own), and long text is cut short. `op` runs only if you click **Allow**. The dialog has no default or cancel button, so a stray Return or Escape can't answer it; ASSUMPTION, not yet checked live: macOS then ignores both keys. **Deny**, no answer within 5 minutes, a dialog that fails, or no way to show a dialog (not macOS) all deny. On deny the guard exits 1 and points the agent to [docs/agents-and-1password.md](../docs/agents-and-1password.md).

## Second opinion from a model (optional)

Set `OP_GUARD_REVIEWER` to a command that reads a prompt on stdin and prints an answer. Before showing the dialog, the guard sends it the `op` command, the command line that started it and the folder (never `op` output, which hasn't been produced yet) asks whether a secret could reach the agent or the command changes, deletes, moves or shares data, and shows the answer as `SAFE`, `RISKY` or `UNSURE` with one sentence of explanation. For example, with Claude Code installed:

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
- A command whose process has a controlling terminal and no agent marker set is not asked about.
- Allowing a script allows everything it does: the dialog shows the script's command line, not what the script does with `op`'s output. Read the script first.
- It only sees `op`. Secrets that reach an agent some other way (a file, the clipboard, another tool) are out of its reach.
- When you click Allow, whatever the command prints goes to the agent. Look at what the output is piped into before allowing.
