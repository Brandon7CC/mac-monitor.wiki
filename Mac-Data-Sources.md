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


## macOS Architecture
This is a high level refresher and is **not** exhaustive. macOS is no different from other operating systems in that it has a user space / kernel space boundary enforced by security controls. Fundamentally macOS boils down to the XNU hybrid kernel consisting of BSD and Mach components. 

### XNU (X is Not Unix) the kernel
> The *incomplete* XNU source code can be found on Apple's Open Source Software Distributions account on GitHub: https://github.com/apple-oss-distributions/xnu.

XNU is the hybrid heart (kernel) of macOS consisting of BSD and the Mach microkernel. A brief overview of each of these components is listed below and shown in the above diagram. 

#### Mach
> TODO: A detailed Mach / BSD diagram would be *awesome*!

Mach's role in the hybrid kernel architecture is multifaceted in that it provides abstractions from "process execution" to IOKit drivers to time primitives. Fundamentally, processes on macOS (exposed by the BSD side of the kernel) are made up of Mach Tasks / Threads. This tight relationship is exposed further by IPC primitives like ports, which facilitate secure communication channels for data exchange between tasks.

#### BSD
This is the primary section we're interested in here as it implements the **KAuth (Kernel Authorizatuon)** KPI, **BSM (Basic Security Module)**, and **MACF (Mandatory Access Control Framework)**. BSD's role in the kernel is also pretty vast. It exposes POSIX compliance via the BSD system call table, processes/threads, file permissions, etc in addition to manging system resources and the implementation of the file system ([APFS as of 2017](https://www.apple.com/newsroom/2017/09/macos-high-sierra-now-available-as-a-free-update/#:~:text=Apple%20File%20System%20(APFS)) with the introduction of 10.13 High Sierra). Additionally, here you'll notice each part of the BSD component registering their scopes to BSM using `kauth_register_scope`.


### User space → kernel space communication
Userspace has a few primary ways to communicate with the kernel (hands wave):

* **User Space → Process → Thread → IPC → System Call → Trap → Kernel Space**
* **User Space → Process → Thread → Exception → Trap → Kernel Space**
* **User Space → Process → Thread → Interrupt → Trap → Kernel Space**
* **User Space → Process → Thread → System Call → Trap → Kernel Space**


![macOS Architecture Overview](https://github.com/redcanaryco/mac-monitor/assets/22716543/f40260fe-52e1-457e-9c75-1e2b6e90e30d)


### System Boot: Security In-depth
We're including this section as brief overview for legacy data sources reliant on Kernel Extensions (KEXTs). KEXTs are denied from loading by the default LocalPolicy object on AppleSilicon (signed by the Secure Enclave) and the T2 chip on Intel. Apple Platforms leverage a defense in-depth approach for their secure boot (iBoot) implementation. Starting with hardware each stage in the boot chain validates the next. iBoot exists to help thwart downgrade attacks, boot time infection, and maintain system integrity. Changing the boot security level of macOS requires booting into recoveryOS (which can have it's own password).

#### [Apple Silicon](https://support.apple.com/guide/security/boot-modes-sec10869885b/web)
> These settings can be modified with ["Startup Security Utility"](https://support.apple.com/guide/mac-help/change-security-settings-startup-disk-a-mac-mchl768f7291/mac) in recoveryOS. To boot into recoveryOS on Apple Silicon hold the power button until you see a logo. You can then set the Security Policy for the boot disk.

* (*Default*) **Full Security**: Similar to the iOS boot process -- only allows booting the latest installed OS (disallows downgrades). Utilizes a personalized OS signature from Apple -- requires an internet connection at OS install time. Signatures are personalized when they include a specific [ECID (Exclusive Chip Identifier)](https://support.apple.com/guide/security/aside/sec21774ef95/1/web/1).
* **Reduced Security**: Instruct iBoot to allow for OS downgrades. The global signature needs to be trusted, but the OS does not need to be the latest. Utilizes the OS' global signatures for validation.
    * Allow loading of notarized kernel extensions.
    * Allow remote management of kernel extensions and automatic software updates.
* **Permissive Security** (requires that SIP is "disabled"): Allows for booting custom XNU kernels. To do this iBoot accepts objects signed by Secure Enclave with the same private key used to sign the LocalPolicy object. Once SIP is disabled this boot security option will be enabled in Startup Security Utility. 
    * Allow loading of notarized kernel extensions.
    * Allow remote management of kernel extensions and automatic software updates.

#### Intel
> These settings can be modified with "Startup Security Utility" in recoveryOS. To boot into recoveryOS [on Intel hold (⌘ + R)](https://support.apple.com/en-us/102603#:~:text=Intel%2Dbased%20Mac-,Command%20(%E2%8C%98)%2DR,-%3A%20Start%20up%20from) until you see a logo.

* (Default) **Full Security**: Similar to the iOS boot process -- only allows booting the latest installed OS (disallows downgrades). Utilizes personalized OS signature from Apple servers -- requires an internet connection at OS install time. 
* **Medium Security**: "Allows any version of signed operating system software ever trusted by Apple to run.
* **No Security**: Does not enforce any requirements on the bootable OS.
* **Boot media** options:
    * T2 external boot enforcement: Disallow USB, Thunderbolt, PCIe, or SATA.
    * Allow booting from any device / removable media.



| **Apple Silicon Boot** | **Intel Boot** |
| - | - |
| https://support.apple.com/guide/security/boot-process-secac71d5623/web | https://support.apple.com/guide/security/boot-process-sec5d0fab7c6/web |
| ![apple_silicon_boot_chain](https://github.com/redcanaryco/mac-monitor/assets/22716543/00217e4d-e055-4197-af95-d4185bc54be4) | ![intel_boot_chain-1](https://github.com/redcanaryco/mac-monitor/assets/22716543/5dae0b90-d910-4432-86df-943c5073df83) |

