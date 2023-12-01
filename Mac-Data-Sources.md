# Mac Security Data Sources

## Summary
There a lot of data sources on macOS that're directly available to researchers. Here we'll first walk through a brief survey of what's currently available before diving into our primary topic: Endpoint Security Extension telemetry generation.

## Common Data Sources
While many of these data sources are well known we'll quickly review some of the most common ones here:

* (Eventing) **System Extensions**
    * Successor to the now deprecated Kernel Extensions (KEXTs) which previously allowed developers to integrate their solutions directly in the kernel. Specifically the Auxiliary Kernel Collection `AuxKC`.
    * System Extensions are implemented by developers with the opportunity to use a *high level* / *memory safe* language (see DriverKit exception). The idea here is to remove third party code from the kernel and protect them from tampering with System Integrity Protection (SIP). There are several types of System Extensions -- described in more technical depth in the table below:
        * **Endpoint Security Extension**: EDR / AV security solutions to identify malicious activity. These are replacements for the legacy Kernel Authorization KPI (KAuth) and the unsupported MACF.
        * **Network Extension**: Content filters, DNS proxies, and VPN clients.
        * **DriverKit**: (C++17) Drivers for USB, Serial, NIC, and HID devices.

    | **Successor** | **Legacy tech** |
    | - | - |
    | `Endpoint Security Extension` | **KAUTH** (`kauth_listen_scope`, `kauth_unlisten_scope`) |
    | `Network Extension` | **Socket** (`sock_accept`, `sock_bind`, ...) |
    | `Network Extension` | **Network filter** (`ipf_addv4`, `ipf_inject_input`, ...) |
    | `DriverKit` | **IOHIDFamily**, **IOUSBFamily** |
    | `DriverKit` | **USB networking** (`IOUSBHostFamily`, `IOUSBFamily`) |
    | `DriverKit` | **USB serial**  (`IOUSBHostFamily`, `IOUSBFamily`) |
    | `DriverKit`| **PCI networking** (`IOPCIFamily`) | 
    | `DriverKit`| `IOAudioFamily` / `IOBluetoothHIDDriver` / `IOSCSIParallelFamily` |

* (Eventing) **Apple System Logs (ASL)**
    * Legacy UNIX logging mechanism
    * `install.log` spcifically logs updates done through `/usr/bin/softwareupdate`
        * Viewable in `Console.app` from the "Log Reports" section
        * Located on-disk at: `/Library/Logs/*`
* (Eventing) **Apple Unified Log (AUL)**
    * Modern logging mechanism for Apple platforms.
    * Viewable in `Console.app` or through the `/usr/bin/log` command
    * AUL has a [wide range of applications](https://blog.kandji.io/mac-logging-and-the-log-command-a-guide-for-apple-admins). However, some specific ones currently outside Endpoint Security's purview are: 

        | **Event to Monitor** | **Subsystem** |
        | - | - |
        | Gatekeeper assessments | `com.apple.syspolicyd` |
        | Notarization ticket lookup | `com.apple.network` |
        | Screencaptures taken | `com.apple.screencapture` |
        | System Extension operations | `com.apple.sx` |
        | XProtect | `com.apple.xprotect` |
        | Launch Services app launch disambiguation | `com.apple.runningboard` |

* (Triage) **Diagnostic Reports** and specifically **Crash Reports**
    * Identifying *when and how* specific relevant processes crash (`.ips` files) is a key way to identify the use of exploits and the potential presence of advanced spyware. They're located at: `/Library/Logs/DiagnosticReports/*`
    * Specifically looking for [crashes from the following processes](https://www.amnesty.org/en/latest/research/2021/07/forensic-methodology-report-how-to-catch-nso-groups-pegasus/) dealing with memory corruption
        * `IMTransferAgent`
        * `ReportCrash`
* (Triage) **Sysdiagnose (`/usr/bin/Sysdiagnose`)**
    * A powerful record of system activity. 
    * Helpful for identifying system services and processes behaving badly, the use of exploits, and the potential presence spyware.
* (Triage) **SQLite databases on-disk**
    * Some high value ones include:
        * **Transparency, Consent, and Control (TCC)**:
            * System: `/Library/Application Support/com.apple.TCC/TCC.db` 
            * User: `~/Library/Application Support/com.apple.TCC/TCC.db`
        * [**Knowledge**](https://belkasoft.com/knowledgec-database-forensics-with-belkasoft)
            * System: `/private/var/db/CoreDuet/Knowledge/knowledgeC.db`
            * User: `~/Library/Application Support/Knowledge/knowledgeC.db`
        * [**Gatekeeper**](https://redcanary.com/blog/gatekeeper/): `/var/db/SystemPolicy`
        * **XProtect**: `/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Resources/gk.db`
        * **Passes**: `~/Library/Passes/passes23.sqlite`


