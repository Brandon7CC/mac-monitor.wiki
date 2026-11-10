* Even a short trace has thousands of events, and most of them are a process doing exactly what it should. Indicators point at the few worth a look.
* Each indicator is a [predicate](Predicate-Search) on one event's record, with a name, a description, a severity, an ATT&CK tactic and an SF Symbol.
* The Security Extension runs them on every event it captures, for Mac Monitor and for every `macmonitor` stream. Each record lists what it matched under `indicators`.

## Where they show

* **Event tables**: a dot, the indicator's symbol, the event's label in its color, or any mix. Edit an indicator to choose.
* **Event Facts**: the Indicators button in the toolbar lists what the event matched, and what its correlated events and its process group matched.
* **Event Facts > Correlation**: cards for the indicators matched among the events of the process an exec created.
* **Event Facts > Groups**: cards for the indicators matched among a process group's or session's execs.
* **Filters > Indicators > Any indicator**: shows only the events of every indicator that's on.
* **Notifications**: the bell button in Settings > Indicators turns on notifications for High and Medium matches while Mac Monitor records.
* **Command line**: `sudo macmonitor stream --indicator 'Plist modified'` streams only the events that matched one.

## Mac Monitor's own

We ship 43: 2 High, 18 Medium and 23 Low.

| Tactic | Indicators |
|---|---|
| Initial Access | Login |
| Execution | New executable, Ran a script, AppleScript / JXA, AppleScript written, Launch job loaded |
| Persistence | Background item added, BTM database modified, Shell startup file modified, Scheduled job added, SSH access modified, Browser extension sideloaded, Plug-in installed, Terminal startup command, Login hook set, Folder Action attached |
| Privilege Escalation | Elevated to root, Non-Apple driver opened |
| Defense Evasion | Unquarantined file from a File Quarantine-aware app, Quarantine removed, Reflective loading, Dylib inserted, Hidden Mach-O written, Hidden Mach-O executed, Adhoc signed, Unsigned, Plist modified, Configuration profile installed, TCC database modified, Remote thread created, Task port retrieved, Process traced, Code signature invalidated, Background item removed |
| Credential Access | Keychain opened, Authentication modified, Password checked with dscl |
| Collection | Archive written, HID device opened |
| Command and Control | Download tool, Mach-O written, Unsigned code resolved a name |
| None | XProtect detection |

A few of their predicates, abridged:

| Indicator | Predicate |
|---|---|
| Quarantine removed | `DELETEEXTATTR` and `event.deleteextattr.extattr ENDSWITH "apple.quarantine"` |
| Reflective loading | `CREATE`/`WRITE`/`MMAP` and `target_path CONTAINS "/NSCreateObjectFileImageFromMemory-"` ([T1620](https://attack.mitre.org/techniques/T1620/)) |
| New executable | `EXEC` and `event.exec.executable_age_ms < 1000`: the binary was created less than a second before it ran |
| Mach-O written | `CLOSE` and `event.close.mach_o_type IN {"MH_EXECUTE", "MH_DYLIB", "MH_BUNDLE"}` |

Settings > Indicators and `sudo macmonitor indicators show NAME` show each one in full.

## Your own

* **Settings > Indicators** lists them by tactic. You can edit any indicator, turn it off, or use Restore Defaults... to bring Mac Monitor's own back.
* **Add Indicator...**: write the predicate as you would in the predicate editor. A preview shows what it matches among the events on screen.
  * **Choose Representative Event...** starts the predicate from a recorded event's key facts, one clause per line, for you to trim.
* **Import... and Export...** share indicators as JSON. `sudo macmonitor indicators` does the same from a terminal.
* The set belongs to the Mac, not to each user. Indicators you made in 3.0 are offered for import once, in Settings > Indicators.
* A predicate has to name its event type, as `event.exec != nil` does, and compare keys the record has. It can't use `SUBQUERY`, `MATCHES`, `ALL` or `BETWEEN`, and `LIKE` takes `*` only. Settings and `macmonitor` say why when one can't run.
* Some marks are still built in and aren't listed in Settings, such as the signing seal, Root user and File Quarantine-aware.
