# Items

## `item-actions.py`: apply a reviewed list of changes

Write the changes to a CSV (by hand, a spreadsheet, or an agent working from `op item list` metadata), review it, then run it yourself:

```
uv run items/item-actions.py actions.csv [--account ACCOUNT]
```

The columns are `action`, `item_id`, `title` (the item's title now), `value`, and optionally `account`:

| Action | `value` | Effect |
|---|---|---|
| `title` | new title | renames the item |
| `tag` | tag | adds the tag |
| `untag` | tags, separated by commas | removes those tags and keeps the rest; a tag the item doesn't have is ignored |
| `url` | website | sets the main website |
| `field` | `name=text` | sets a text field. The text goes on the `op` command line, where other processes can see it, so never use it for a secret |
| `archive` | tag, or empty | adds the tag if given, then moves the item to the Archive |
| `delete` | empty | moves the item to Recently Deleted for 30 days |

It checks every row before changing anything, lists them, and asks you to type `yes`. A row is refused if the item is no longer active or its title differs from `title`. On an item tagged with a passkey tag (any tag containing "passkey") only `title`, `tag` and `untag` run. `archive` and `delete` also read the item, inside the process, and refuse one with a one-time password. Each applied row is marked `done` in a `status` column straight away, so a rerun repeats nothing recorded as done; if it stops between a change and saving that mark, the rerun reports an archived or deleted item as not active. It exits with status 1 if any row failed.

### What it can't do, and why

| Can't | Why |
|---|---|
| `url`, `field`, `archive` or `delete` on an item tagged with a passkey tag | On purpose: `op` can't see passkeys, so the tag is the only warning |
| `untag` a passkey tag, or every tag an item has | On purpose: the first is the only passkey warning. ASSUMPTION: `op` may not clear all tags when given an empty list |
| `archive` or `delete` an item with a one-time password | On purpose: do it in the app, where you can see what you lose |
| Set a username, password or notes through `field`, or any secret | On purpose: the value goes on the `op` command line, where other processes can see it |
| See, move or restore passkeys | `op` doesn't show them ([working with op](../docs/working-with-op.md)) |
| Edit additional websites, or the website of a "Sign in with" item | `op` doesn't offer the first and refuses the second (observed) |
| Change a username, create or restore items | Not built yet |
| Move an item to another vault | Not built yet. A moved item gets a new ID. ASSUMPTION: a passkey may not come along |
| Change a password or notes | Not built yet: it needs a way to pass them other than the command line |

Add the "not built yet" ones when a cleanup needs them, with tests.

## `item-renew.py`: drop an item's password history

1Password keeps every earlier password of a Login item, and shows them in the apps as previously used passwords ([1Password](https://support.1password.com/item-history/)). `op item get --format json` returns them too, in the password field's `password_details.history` (observed with `op` 2.43). Two ways you might try to get rid of an old password keep it:

- **Emptying the password field.** The field is empty, but the history still lists every earlier value.
- **Duplicating the item in the app.** The duplicate gets a new ID and the same history.

A Login item's password field can be emptied but not removed. So when an item must no longer hold a password (for example a 1Password account item you want to keep only the Secret Key in, with the password kept somewhere else), the only way out is a new item made from scratch. `item-renew.py` makes it:

```
uv run items/item-renew.py <item ID> [<item ID> ...] --no-passkey               # copy and check
uv run items/item-renew.py <item ID> [<item ID> ...] --no-passkey --delete-old  # and then delete the old item
```

For each item it:

1. reads the item and lists its fields by name and how many earlier passwords it drops, then asks you to type `yes`;
2. creates a new item in the same vault with the same title, category, tags, websites, sections and fields, current values included, sent to `op item create` as a JSON template on stdin;
3. reads the new item back and checks that title, category, tags, websites and every non-empty field match, and that it has no password history. If anything differs it names what (never the values) and keeps both items;
4. with `--delete-old`, deletes the old item only once its copy checks out. `op item delete` moves it to Recently Deleted for 30 days ([1Password CLI](https://developer.1password.com/docs/cli/reference/management-commands/item/#item-delete)); `op` can no longer read it there, by ID or with `--include-archive` (observed), but the apps can restore it, so empty Recently Deleted to remove the history for good. Archiving would not help: archived items, history included, stay readable by ID.

It prints the old and new ID of each item: anything that refers to the old one (an `op://` reference in a script, for example) has to be updated.

To empty a password and lose its history, empty the field in the app first, then renew the item.

### What it won't copy

- **Passkeys.** `op` doesn't show them (see [working with op](../docs/working-with-op.md)), so a copy made through `op` would leave them behind, and deleting the old item would lose them. `item-renew.py` won't run without `--no-passkey`, your statement that you have checked each item in the app. Items tagged with a passkey tag (any tag containing "passkey", such as `HasPasskey`) are refused whatever you pass.
- **File attachments, and Document items.** Copying them would mean writing the files to disk. Those items are refused.
- **Anything else `op item get` doesn't show**, such as the item's edit history (the point of the exercise) and its creation date. The new item starts with today's dates.

`op` names the built-in username, password and notes fields itself: a username field labelled `email` comes back labelled `username` (observed). The check matches those fields on their purpose and prints any label change; rename them in the app if you like.

One-time password (`OTP`) fields come across intact, in a section or not (observed with `op` 2.43; the documentation shows them only as assignment statements).

### Safety

- Item values stay inside the process: the template goes to `op` on stdin, every other `op` call gets an empty stdin, and nothing secret is printed. An error from `op` is shown with every field value of the item blanked out.
- A stop between creating the copy and deleting the old item leaves both. The copy's ID was already printed; check it in the app, and delete one of them there rather than running `item-renew.py` again, which would make a second copy.
