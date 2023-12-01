## Overview
Mac Monitor is an advanced, stand-alone system monitoring tool tailor-made for macOS security research, malware triage, and system troubleshooting. We'll encourage you to check out our blog resources on Mac Monitor as well:
* [Introducing: Red Canary Mac Monitor](https://redcanary.com/blog/mac-monitor/)
* [Finding and reporting a Gatekeeper bypass exploit with help from Mac Monitor](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)

Starting with [Endpoint Security](https://developer.apple.com/documentation/endpointsecurity), it collects and enriches [system events](https://developer.apple.com/documentation/endpointsecurity/event_types), displaying them graphically, with an expansive feature set designed to surface only the events that are relevant to you. The [artifacts collected includes](https://github.com/redcanaryco/mac-monitor/tree/main/Telemetry%20reports), but is not limited to process, interprocess, and file events in addition to rich metadata, allowing users to contextualize events and tell a story with ease. With an intuitive interface and a rich set of analysis features, Red Canary Mac Monitor was designed for a wide range of skill levels and backgrounds to profile system activity that might otherwise go unnoticed (e.g. memory, exit/error codes, logins, XPC, etc).

## What you'll find here
* **Red Canary Mac Monitor**: Our stand-alone system monitoring app for macOS. Similar to [Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon) from Microsoft for Windows. [Total Endpoint Security (ES) events collected](https://github.com/redcanaryco/mac-monitor/tree/main/Telemetry%20reports): 41 on macOS 14 Sonoma and 32 on macOS 13 Ventura.
  * **Download/install**:
    * **Homebrew**: `brew install --cask red-canary-mac-monitor`
    * **Package download**: https://github.com/redcanaryco/mac-monitor/releases/
  * Overview of **[events collected](https://github.com/redcanaryco/mac-monitor/tree/main/Telemetry%20reports) and their properties**.
* **AtomicESClient**: Example code showing the basics of Endpoint Security development in Swift.
* [**Mac Data Sources**](https://github.com/redcanaryco/mac-monitor/wiki/Common-Data-Sources): In-depth research on how macOS has/does implement security logging and authorization. This content will be more technical than our official Red Canary blogs we'd typically release on this topic.
  * [Common data sources](https://github.com/redcanaryco/mac-monitor/wiki/Common-Data-Sources)
  * [macOS system architecture](https://github.com/redcanaryco/mac-monitor/wiki/macOS-System-Architecture)
  * [User / kernel space communication](https://github.com/redcanaryco/mac-monitor/wiki/macOS-System-Architecture#user-space--kernel-space-communication)
  * [Legacy collection: KAuth, MACF, DTrace, OpenBSM](https://github.com/redcanaryco/mac-monitor/wiki/Security-Data-Sources#legacy-dtrace)
  * (**Primary focus**) [Endpoint Security Extensions](https://github.com/redcanaryco/mac-monitor/wiki/Endpoint-Security-In%E2%80%90depth) (System Extensions implementing Endpoint Security)


