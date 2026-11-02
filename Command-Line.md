* (`3.0.0+`) `macmonitor` streams Endpoint Security events from Mac Monitor's Security Extension to a terminal or a pipe, manages the saved mute set, and checks traces against the [telemetry schema](https://github.com/Brandon7CC/mac-monitor/tree/main/Schema).
* Each stream gets its own Endpoint Security clients, so Mac Monitor keeps recording while it runs. At most 3 streams run at once.

## Install

* **Settings ▸ Command Line** links the tool to `/usr/local/bin/macmonitor` after an administrator approves.
* The tool runs as root under `sudo`, so Mac Monitor links it only when no one but root can change it: the app in `/Applications`, owned by root, as the installer puts it. Without the link, run it from the app: `sudo "/Applications/Mac Monitor.app/Contents/MacOS/macmonitor"`.
* `macmonitor completion zsh|bash` prints a completion script for commands, options and this Mac's events.

## Commands

| Command | What it does | Needs `sudo` |
|---|---|---|
| `stream [EVENT...]` | Streams events until Ctrl-C, `--for` or `--count`. With no `EVENT`, the events Mac Monitor records by default. | Yes |
| `mute list\|add\|remove\|import\|export\|reset` | Shows or changes the saved mute set Mac Monitor and every stream share. `import` and `reset` ask first unless you pass `--yes`. | Yes |
| `events` | Lists the events it can stream. `*` marks the defaults. | No |
| `schema` | Prints the telemetry schema, as Mac Monitor ships it. | No |
| `validate [--eslogger] TRACE` | Checks a trace against the schema. | No |
| `completion zsh\|bash`, `version`, `help <command>` | | No |

## Streaming

* **Output:** text on a terminal, JSONL when piped (`--format text|jsonl|pretty`). JSONL is the same record Export Telemetry writes: an `eslogger` superset.
* **Events:** short names (`exec`), full names (`ES_EVENT_TYPE_NOTIFY_EXEC`), or `all`.
* **Filters:** `--pid`, `--process`, `--signing-id`, `--target`, `--grep` and `--predicate`. Repeating a filter matches any of its values. Repeating `--predicate` requires all of them. See [Predicate Search](Predicate-Search).
* **Mutes:** the saved mute set applies unless you pass `--no-mutes`. `--include-self` shows the events of the stream's own pipeline, such as `jq`'s.
* Events lost because Endpoint Security or `macmonitor` fell behind are counted on standard error.

## Examples

```
sudo macmonitor stream                                 # Mac Monitor's default events
sudo macmonitor stream exec fork exit --for 30s        # these three, for 30 seconds
sudo macmonitor stream all | jq -c .                   # every event, as JSONL

# an osascript script asking for a password, as macOS stealers do
sudo macmonitor stream exec --target '/osascript$' \
    --predicate 'event.exec.script_content CONTAINS[c] "display dialog" AND event.exec.script_content CONTAINS[c] "password"'

sudo macmonitor mute add /usr/libexec/diagnosticd --event open
macmonitor validate trace.jsonl
```

## Exit statuses

`macmonitor` follows `sysexits.h`. `macmonitor help <command>` covers every option.

| Status | Means |
|---|---|
| `0` | Done. A closed pipe (`\| head`) counts as done, except for `validate`. |
| `1` | You answered no to "Continue?", so nothing changed. |
| `64` | An unknown command or option, a missing argument, or a change that asks first with no terminal to ask at. |
| `65` | Mutes or a trace it can't use, such as a trace with a record that doesn't follow the schema. |
| `66` | A file to import or validate that can't be read. |
| `69` | The Security Extension isn't running, is out of date, refused it, or lacks Full Disk Access. |
| `74` | Standard output or the saved mute set can't be written. |
| `75` | Too many streams at once. Try again later. |
| `77` | Not root. Run it with `sudo`. |
| `130` | Stopped with Ctrl-C. |
