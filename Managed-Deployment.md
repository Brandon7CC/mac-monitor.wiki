## Overview

Mac Monitor asks for two approvals the first time it opens: its Security Extension, and Full Disk Access for that extension. On a Mac enrolled in a device management service (MDM), one configuration profile grants both, so nobody is prompted.

The profile is in the repository: [`Profiles/Mac-Monitor.mobileconfig`](https://github.com/Brandon7CC/mac-monitor/blob/main/Profiles/Mac-Monitor.mobileconfig).

**Important:** macOS honors these two settings only when the profile comes from an MDM the Mac is enrolled in. Opening the profile by hand does not grant them, so an unmanaged Mac still gets the prompts.

## What the profile holds

| Payload | Type | What it does |
| --- | --- | --- |
| Mac Monitor Security Extension | `com.apple.system-extension-policy` | Allows the Endpoint Security extension `com.swiftlydetecting.agent.securityextension` from team `4HMJQ7V3SX`. |
| Mac Monitor Full Disk Access | `com.apple.TCC.configuration-profile-policy` | Allows `SystemPolicyAllFiles` for the same extension, by its bundle ID and code requirement. Endpoint Security refuses a client without it. |

The values, if your MDM has its own editor for these payloads:

* **Team ID:** `4HMJQ7V3SX`
* **Bundle ID:** `com.swiftlydetecting.agent.securityextension`
* **System extension type:** `EndpointSecurityExtension`
* **Code requirement:**

```
anchor apple generic and identifier "com.swiftlydetecting.agent.securityextension" and (certificate leaf[field.1.2.840.113635.100.6.1.9] /* exists */ or certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = "4HMJQ7V3SX")
```

You can read the code requirement from an installed copy yourself:

```
codesign -d -r- "/Applications/Mac Monitor.app/Contents/Library/SystemExtensions/com.swiftlydetecting.agent.securityextension.systemextension"
```

## Deploying it

1. Upload `Mac-Monitor.mobileconfig` to your MDM as a custom profile, scoped to the Macs that get Mac Monitor.
2. Install the profile before Mac Monitor first opens.
3. Install Mac Monitor (`brew install --cask mac-monitor`, or the installer package) and open it.

To check a Mac:

```
macmonitor status
```

`Activated` should read `yes` and `Full Disk Access` should read `granted`. The Requirements checklist in Mac Monitor shows the same.

## Notes

* The profile sets `AllowUserOverrides`, so a user can still allow other system extensions themselves. Remove the key if your policy is stricter.
* The profile only covers the released, Developer ID signed Mac Monitor. A build you sign yourself has another team ID and code requirement.
