- `macmonitor` streams Endpoint Security events from Mac Monitor's Security Extension to a terminal or a pipe, manages the saved mute set, the indicators and their signed packs, and checks traces against the [telemetry schema](https://github.com/Brandon7CC/mac-monitor/tree/main/Schema).
- You can run at most 3 streams at once.

## Install

- **Settings > Command Line** links the tool to `/usr/local/bin/macmonitor` after an administrator approves.
- **Tab completion** is optional. Run `macmonitor completion zsh` (or `bash`) for the one line to add to your shell's startup file. It completes commands, options and this Mac's event names.

## Commands

| Command | Description | Needs `sudo` |
| --- | --- | --- |
| `stream [EVENT...]` | Streams events until Ctrl-C, `--for` or `--count`. With no `EVENT`, the events Mac Monitor records by default. | Yes |
| `mute list\|add\|remove\|import\|export\|reset\|update` | Shows or changes the saved mute set Mac Monitor and every stream share. `import`, `reset` and `update` ask first unless you pass `--yes`. | Yes |
| `indicators list\|show\|add\|edit\|import\|remove\|enable\|disable\|export` | Shows or changes the indicators the Security Extension runs on every event. | Yes |
| `indicators pack status\|install` | Shows which indicator pack Mac Monitor's own indicators are, or installs a later signed pack's file. `install` asks first unless you pass `--yes`. | Yes |
| `indicators pack verify FILE` | Checks a signed pack as the Security Extension would, and says who signed it and what it holds. | No |
| `indicators test PACK --plan PLAN` | Replays a pack's recorded events through the Security Extension's own matching. | No |
| `status [--json]` | Shows what's installed, which indicator pack, whether the Security Extension is ready, and who is capturing. | No |
| `update check [--json]` | Says whether a newer Mac Monitor is out. It installs nothing. | No |
| `events` | Lists the events it can stream. `*` marks the defaults. | No |
| `schema` | Prints the telemetry schema, as Mac Monitor ships it. | No |
| `validate [--eslogger] TRACE` | Checks a trace against the schema. | No |
| `completion zsh\|bash`, `version`, `help <command>` | `completion` shows the line that turns on Tab completion, or the script when piped. `version` shows the tool's version, and `help` a command's options. | No |

Settings > Command Line > Without sudo lets any user stream, and separately change mutes and indicators, without `sudo`.

## Streaming

- **Output:** text on a terminal, JSONL when piped (`--format text|jsonl|pretty`).
- **Events:** short names (`exec`), full names (`ES_EVENT_TYPE_NOTIFY_EXEC`), or `all`.
- **Filters:** `--pid`, `--process`, `--signing-id`, `--target`, `--grep`, `--predicate` and `--indicator`. Repeating a filter matches any of its values. Repeating `--predicate` requires all of them. See [Predicate Search](https://github.com/Brandon7CC/mac-monitor/wiki/Predicate-Search).
- **Closes:** only closes of modified files, unless you pass `--every close`. As it starts, a stream names any indicator that leaves nothing to match.
- **Mutes:** the saved mute set applies unless you pass `--no-mutes`. `--include-self` shows the events of the stream's own pipeline, such as `jq`'s.

## Indicator packs

- Mac Monitor's own indicators are a signed pack. `sudo macmonitor indicators pack status` says which one this Mac has.
- `sudo macmonitor indicators pack install FILE` installs a later pack's file, once the Security Extension has verified that Swiftly Detecting signed it. It says what would change and asks first. An indicator you edited or deleted stays as it is.
- `macmonitor indicators pack verify FILE` runs the same check and installs nothing.
- For now, new packs ship with Mac Monitor updates.

## Examples

```bash
sudo macmonitor stream                                 # Mac Monitor's default events
sudo macmonitor stream exec fork exit --for 30s        # these three, for 30 seconds
sudo macmonitor stream all | jq -c .                   # every event, as JSONL

# an osascript script asking for a password, as macOS stealers do
sudo macmonitor stream exec --target '/osascript$' \
    --predicate 'event.exec.script_content CONTAINS[c] "display dialog" AND event.exec.script_content CONTAINS[c] "password"'

sudo macmonitor mute add /usr/libexec/diagnosticd --event open
sudo macmonitor indicators list                        # this Mac's indicators, with each one's severity
sudo macmonitor stream --indicator 'Property list modified'    # only the events that matched it
sudo macmonitor indicators pack status                 # which indicator pack this Mac has
macmonitor validate trace.jsonl
macmonitor status                                      # versions, and whether the Security Extension is ready
macmonitor update check                                # whether a newer Mac Monitor is out
```

## Exit statuses

`macmonitor` follows `sysexits.h`. `macmonitor help <command>` covers every option.

| Status | Means |
| --- | --- |
| `0` | Done. A closed pipe, such as `\| head`, counts as done, except for `validate`. |
| `1` | You answered no to "Continue?", so nothing changed. |
| `64` | An unknown command or option, a missing argument, or a change that asks first with no terminal to ask at. |
| `65` | Mutes or a trace it can't use, such as a trace with a record that doesn't follow the schema. |
| `66` | A file to import or validate that can't be read. |
| `69` | The Security Extension isn't running, is out of date, refused it, or lacks Full Disk Access. |
| `74` | Standard output or the saved mute set can't be written. |
| `75` | Too many streams at once, or GitHub couldn't be reached for `update check`. Try again later. |
| `77` | Not root. Run it with `sudo`. |
| `130` | Stopped with Ctrl-C. |
