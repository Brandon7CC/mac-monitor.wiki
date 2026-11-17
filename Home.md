## Overview
Mac Monitor is an advanced, stand-alone system monitoring tool tailor-made for macOS security research, malware triage, and system troubleshooting. We'll encourage you to check out our blog resources on Mac Monitor as well:
* [Introducing: Red Canary Mac Monitor](https://redcanary.com/blog/mac-monitor/)
* [Finding and reporting a Gatekeeper bypass exploit with help from Mac Monitor](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)

Starting with [Endpoint Security](https://developer.apple.com/documentation/endpointsecurity), it collects and enriches [system events](https://developer.apple.com/documentation/endpointsecurity/event_types), displaying them graphically, with an expansive feature set designed to surface only the events that are relevant to you. The [artifacts collected include](https://github.com/Brandon7CC/mac-monitor/tree/main/Schema), but are not limited to process, interprocess, and file events in addition to rich metadata, allowing users to contextualize events and tell a story with ease. With an intuitive interface and a rich set of analysis features, Mac Monitor was designed for a wide range of skill levels and backgrounds to profile system activity that might otherwise go unnoticed (e.g. memory, exit/error codes, logins, XPC, etc).

## What you'll find here
* **Mac Monitor**: Our stand-alone system monitoring app for macOS. Similar to [Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon) from Microsoft for Windows.
  * **Download/install**:
    * **Homebrew**: `brew install --cask mac-monitor`
    * **Package download**: https://github.com/Brandon7CC/mac-monitor/releases/
  * **Source code**: https://github.com/Brandon7CC/mac-monitor/tree/main/ProjectSutro
  * **Managed Macs**: a configuration profile allows the Security Extension and Full Disk Access through MDM. See [Managed Deployment](Managed-Deployment).
  * **Command line**: `macmonitor` streams events to a terminal or a pipe and checks traces. See [Command Line](Command-Line).
  * **Telemetry schema**: every exported record follows a [JSON Schema](https://github.com/Brandon7CC/mac-monitor/tree/main/Schema).
  * **Predicate search**: filter events by any key in their record. See [Predicate Search](Predicate-Search).
  * **Indicators**: predicates that point out the events worth a look. See [Indicators](Indicators).
  * **Launched-by parent**: the process that really caused another to run, not just launchd. See [Launched-By Parent](Launched-By-Parent).
  * **Community development guidance**: [Community Development](Community-Development)
* **[AtomicESClient](https://github.com/Brandon7CC/mac-monitor/tree/main/AtomicESClient)**: Example code showing the basics of Endpoint Security development in Swift.
* **Mac Data Sources**: In-depth research on how macOS has/does implement security logging and authorization. This content will be more technical than our official Red Canary blogs we'd typically release on this topic.
  * [Common data sources](https://github.com/Brandon7CC/mac-monitor/wiki/2.-Common-Data-Sources)
  * [macOS system architecture](https://github.com/Brandon7CC/mac-monitor/wiki/3.-macOS-System-Architecture)
  * [User / kernel space communication](https://github.com/Brandon7CC/mac-monitor/wiki/3.-macOS-System-Architecture#user-space--kernel-space-communication)
  * [Legacy collection: KAuth, MACF, DTrace, OpenBSM](https://github.com/Brandon7CC/mac-monitor/wiki/4.-Security-Data-Sources)
  * (**Primary focus**) [Endpoint Security Extensions](https://github.com/Brandon7CC/mac-monitor/wiki/5.-Endpoint-Security-Overview) (System Extensions implementing Endpoint Security)
