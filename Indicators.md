* (`3.0.0+`) Even a short trace has thousands of events, and most of them are a process doing exactly what it should. Indicators point at the few worth a look.
* Each indicator is a [predicate](Predicate-Search) on one event's record, with a name, an explanation, and an SF Symbol.

## Where they show

* **Event Facts ▸ Correlation**: cards for the indicators matched among the events of the process an exec created.
* **Event Facts ▸ Groups**: cards for the indicators matched among a process group's or session's execs.
* **Event tables**: an indicator can mark the events it matches with its symbol.
* **Filters ▸ Indicators**: shows only the events one indicator matches, or Any indicator. Only indicators that mark the tables are offered here.

## Mac Monitor's own

We ship 14. A few of them:

| Indicator | Predicate (abridged) |
|---|---|
| Quarantine removed | `DELETEEXTATTR` and `event.deleteextattr.extattr ENDSWITH "apple.quarantine"` |
| Reflective loading | `CREATE`/`WRITE`/`MMAP` and `target_path CONTAINS "/NSCreateObjectFileImageFromMemory-"` ([T1620](https://attack.mitre.org/techniques/T1620/)) |
| New executable | `EXEC` and `event.exec.executable_age_ms < 300000`: the binary was created less than five minutes before it ran |
| Adhoc or unsigned | `EXEC` and `event.exec.target.codesigning_type IN {"ADHOC", "UNSIGNED"}` |
| Non-Apple as root | `EXEC` and `event.exec.target.euid == 0` and not `PLATFORM` |

The rest cover background items, XProtect, AppleScript, keychains, logins, scripts, `osascript`, and download tools. You'll find them all in Settings ▸ Indicators.

## Your own

* **Settings ▸ Indicators** lists them. You can edit any indicator, turn it off, or use Restore Defaults… to bring Mac Monitor's own back.
* **Add Indicator…**: write the predicate as you would in the predicate editor. A preview shows what it matches among the events on screen.
  * **Choose Representative Event…** starts the predicate from a recorded event's key facts, one clause per line, for you to trim.
* An indicator compares one event at a time, so it can't use a `SUBQUERY`.
* The bold and colored text and signing seals the tables have always drawn are built in. They aren't listed in Settings.
