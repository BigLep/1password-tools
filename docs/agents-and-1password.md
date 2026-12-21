# AI agents and 1Password

How an AI agent can work with your 1Password data, what it can see, and the options for keeping secrets out of its reach.

> [!NOTE]
> Written in December 2026 with `op` 2.43 and 2.44. 1Password's features for AI agents are changing quickly. Before relying on the options below, check 1Password's [secure AI access page](https://www.1password.dev/get-started/secure-ai-access) and [blog](https://1password.com/blog/categories/ai) for newer ones, and check `op`'s behaviour on your version with the commands in [Check it yourself](#check-it-yourself).

## The security model

**An agent sees text.** It sees the commands it writes and whatever those commands print. A secret enters the agent's context (and its provider's logs) only when something prints it. So the question for every command is whether a secret value can end up in its output.

**A signed-in `op` session reads everything you can.** When you approve the desktop app's prompt for `op`, that terminal can read every vault and every field your account can, for up to 12 hours (10 minutes idle ends it, as does locking 1Password) ([1Password](https://developer.1password.com/docs/cli/app-integration-security/)). The approval covers the whole account, not particular items. An agent working in that terminal has the same reach.

**"Password" fields are hidden only in the 1Password app.** Making a field a password (concealed) field puts dots over it on screen. It doesn't limit `op`:

| Command | Concealed field's value |
|---|---|
| `op item get <item>` | Hidden |
| `op item get <item> --fields label=<field>` | Hidden |
| `op item get <item> --format json` | **Printed**, no `--reveal` needed |
| `op read op://<vault>/<item>/<field>` | **Printed**; `op read` has no reveal flag |

`--reveal` only changes `op`'s human-readable output. A [community report](https://www.1password.community/1password-at-work-58/op-item-get-format-json-returns-concealed-field-values-without-reveal-flag-24388) describes the same JSON behaviour.

**`op run` keeps a secret out of the output, mostly.** `op run` replaces `op://` references in environment variables with the real values for the program it starts, and masks those values in that program's output. The agent writes only the reference:

```sh
GITHUB_TOKEN=op://Dev/GitHub/token op run -- gh api user
```

`op run --help` calls the masking best effort, "a safety net, not a guarantee": `--no-masking` turns it off, and a program that transforms the value (for example, encodes it) gets past it. The session behind `op run` can still read everything else.

So there are two levels of protection:

1. **The agent chooses not to look.** It has a session and follows rules about what it prints. Good tooling and prompts catch its mistakes. This doesn't stop an agent that sets out to read secrets, or one tricked into it by instructions hidden in a web page, file or item.
2. **The agent can't look.** It never holds a session that can read the secret. Something it doesn't control delivers the secret to where it's used, after you approve.

Which level is possible depends on what the agent is doing.

## Case 1: an agent organizes your vaults

Sorting, renaming, tagging, finding duplicates, moving items: the agent needs `op` with your session, so only level 1 is possible. The aim is to stop an agent that means well from printing a secret by mistake.

- **Work from metadata.** `op item list --format json` gives titles, websites, usernames, tags and vaults with no secrets; `op item edit` with flags (`--title`, `--tags`) changes items without reading them. Most of the work needs nothing else. See [working-with-op.md](working-with-op.md).
- **Read secret values only inside a script that prints nothing secret.** For example, compare passwords as HMAC hashes and print "password A" and "password B", or pipe `op item get --format json` into a `jq` filter that keeps only field names and types. Never print raw item JSON, not even with `head`.
- **Ask before anything that can print a secret.** Put the [op guard](../guard/README.md) on the agent's `PATH`: it shows you each such command, what it is piped into, and optionally a second model's opinion, and runs it only if you allow it. It works with any agent and with scripts the agent runs. Agent-specific settings can add to it, such as Claude Code permission rules or hooks ([Claude Code docs](https://code.claude.com/docs/en/permissions)), but they only cover that agent, and they see commands, not the `op` calls inside scripts.
- **Keep each 1Password account's password and Secret Key in different places,** so a leak of one store can't sign anyone in. You type passwords yourself; see [working-with-op.md](working-with-op.md#accounts).
- **Plan, review, then apply.** The agent writes proposed changes to a file you review; a script applies exactly the approved rows. Archive rather than delete.

## Case 2: an agent uses a credential from your vaults

Signing in to a website, calling an API, deploying: the agent needs a credential to *use*, not to manage. Here level 2 is often possible.

| Option | Where it works | What the agent gets | Level |
|---|---|---|---|
| [1Password for Claude](https://support.1password.com/1password-claude/) | Website sign-ins in the browser, from the Claude desktop app | Nothing to read: you approve specific items in the desktop app for that session, and the browser extension fills them in ([security](https://support.1password.com/1password-claude-security/)) | 2 |
| [1Password for Agents](https://1password.com/blog/1password-for-ai-agents) | Website sign-ins for other assistants, such as ChatGPT | The same approve-then-fill model, as 1Password describes it | 2 |
| [NVIDIA OpenShell](https://www.1password.dev/environments/nvidia-openshell) (beta) | Agents run inside an OpenShell sandbox | Placeholders only; OpenShell's gateway swaps in the real value on requests to hosts you approved, for a time you choose | 2 |
| [Environments MCP server](https://www.1password.dev/environments/mcp-server) | Agents managing a project's 1Password Environment | Secret names, never values ([1Password](https://www.1password.dev/environments/mcp-server)) | 2 for the MCP tools; ASSUMPTION, not checked: how the values reach your project, and whether an agent that can read files could read them there |
| [Service account](https://www.1password.dev/service-accounts/get-started/) with `op run` | Command line, scripts, CI | A token limited to the vaults you grant it, read-only if you choose; it can never be given your Private, Personal or Employee vault or the default Shared vault, and its access can't be changed after creation ([1Password](https://www.1password.dev/service-accounts/security/)) | 1 inside those vaults (it can read what it can reach; `op run` keeps values out of the output), 2 for everything else |
| Your own session with `op run` | Command line | Everything you can read | 1, with the [op guard](../guard/README.md) to catch mistakes |

ASSUMPTION, not checked: which 1Password plans include service accounts. The service account docs say only that account owners and administrators can create them.

OpenShell is the same kind of tool as [nono](https://nono.sh): a sandbox that limits what an agent can reach. A sandbox is also what level 2 takes for an agent that has no business in 1Password at all: if it can't reach the desktop app or `op`'s configuration, it can't get a session. ASSUMPTION, not checked: which files and sockets the desktop app integration uses, so a sandbox profile that blocks it needs testing.

## Check it yourself

Before trusting the table in [The security model](#the-security-model) on your `op` version, try it on a throwaway item holding a fake value. Run these yourself, with `--account` set to the account you mean (without it, `op` may pick a work account):

```sh
op item create --account <account> --vault Private --category "Secure Note" --title op-reveal-test 'canary[password]=CANARY-12345'
op item get op-reveal-test --account <account> --vault Private                       # canary hidden
op item get op-reveal-test --account <account> --vault Private --format json | grep CANARY   # printed?
op read "op://Private/op-reveal-test/canary" --account <account>                     # printed
op item delete op-reveal-test --account <account> --vault Private
```

## What none of this stops

- An agent that sets out to get a secret: it can call the real `op` by its full path, run a script that prints what it likes, or read a secret wherever else it lives.
- Instructions hidden in a web page, file, email or 1Password item that persuade an agent to do either. Treat everything an agent reads as data.
- Whatever an approved command prints. Allow a command only after reading what its output goes into.

For anything an agent must never reach, the only protections are that it holds no session that can read it (case 2's options, a sandbox) and that you don't approve one for it.
