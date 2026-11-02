(`3.0.0+`) On macOS, launchd (pid 1) starts most processes, whoever asked for them, so the Unix parent rarely says what caused one to run. Every exec and fork also names a **launched-by parent**: `event.exec.launched_by_parent` and `event.fork.launched_by_parent`, beside eslogger's own fields.

## Algorithm

### At a glance

```mermaid
flowchart TD
    start(["exec or fork event"]) --> c1

    subgraph A ["A. Ask the exec message: the first true check wins"]
        c1["1. A real parent?<br/>parent pid > 1"] -- yes --> o1["unix_parent<br/>parent_audit_token or ppid"]
        c1 -- no --> c2["2. An adopted orphan?<br/>parent pid == 1 AND original_ppid > 1<br/>AND original_ppid != own pid"]
        c2 -- yes --> o2["unix_parent<br/>original_ppid"]
        c2 -- no --> c3["3. A responsible process?<br/>responsible pid > 1<br/>AND responsible pid != own pid"]
        c3 -- yes --> o3["responsible_process<br/>responsible_audit_token"]
        c3 -- no --> c4["4. A launchd job?<br/>parent pid == 1 AND instigator == xpcproxy<br/>AND XPC_SERVICE_NAME is set"]
        c4 -- yes --> o4["launchd_job<br/>launchd + the job label"]
        c4 -- no --> o5["unix_parent<br/>launchd"]
    end

    o3 --> gate
    o4 --> gate

    subgraph B ["B. Ask Launch Services, for apps"]
        gate{"Job label starts<br/>with 'application'?"}
        gate -- yes --> hold["Hold the exec and read LSParentASN<br/>with _LSCopyApplicationInformation"]
        hold -- launcher named --> ls1["launch_services<br/>the launcher"]
        hold -- no launcher --> ls2["launch_services, no process<br/>(replaces launchd_job only)"]
        hold -- nothing in 0.5 s --> keep["Phase A answer stays"]
    end

    subgraph C ["C. Stamp it"]
        stamp["launched_by_parent + resolved_by"]
    end

    o1 --> stamp
    o2 --> stamp
    o5 --> stamp
    gate -- no --> stamp
    ls1 --> stamp
    ls2 --> stamp
    keep --> stamp

    classDef final fill:#e7f1fb,stroke:#2f6fde,stroke-width:1.5px,color:#111
    classDef maybe fill:#e7f1fb,stroke:#2f6fde,stroke-width:1.5px,stroke-dasharray:5 4,color:#111
    class o1,o2,o5,ls1,ls2,keep final
    class o3,o4 maybe
```

Solid answers are final. Dashed answers are final unless phase B replaces them.

### A. Ask the exec message

The exec message already provides us what we need. Return on the first true evaluation.

1. **A real parent:**
   * **In:** `parent_audit_token`, or `ppid` without a token
   * **If:** `parent pid > 1`
   * **Out:** `unix_parent`: `parent_audit_token` or `ppid` pid w/o a token
2. **An adopted "orphan":**
   * **In:** the parent pid and `original_ppid`
   * **If:** `parent pid == 1 AND original_ppid > 1 AND original_ppid != the process's own pid`
   * **Out:** `unix_parent`: `original_ppid`
3. **A responsible process:**
   * **In:** `responsible_audit_token`
   * **If:** `responsible pid > 1 AND responsible pid != the process's own pid`
   * **Out:** `responsible_process`: `responsible_audit_token` (an XPC service's host app). Final, unless the job label (from the `XPC_SERVICE_NAME` env var) starts with `application`, which sends it to phase B.
4. **A launchd job:**
   * **In:** the parent pid, the exec's instigator and the `XPC_SERVICE_NAME` env var
   * **If:** `parent pid == 1 AND instigator == xpcproxy AND XPC_SERVICE_NAME is set`
   * **Out:** `launchd_job`: launchd as the parent, plus the job's label (`com.example.agent`). Final, unless that label starts with `application`, which sends it to phase B.
5. **Otherwise:**
   * **Out:** `unix_parent`: launchd

### B. Ask Launch Services, for apps

Phase B runs only for an app: phase A answered `responsible_process` or `launchd_job`, and its job label (the `XPC_SERVICE_NAME` env var) starts with "application". The Security Extension then reads the app's `LSParentASN` with the private `_LSCopyApplicationInformation` call (the same one used by `lsappinfo`).

```bash
APP_NAME=Terminal
lsappinfo info -long "$APP_NAME" | grep -E 'LSLaunchedByLaunchServices|LSParentASN'
lsappinfo info "$(lsappinfo info -long "$APP_NAME" | sed -n 's/^"LSParentASN"=//p')" | head -1
```

**NOTE**: An app launched with `open` from a shell shows `LSLaunchedByLaunchServices=true` and no `LSParentASN` key at all.

* **A launcher is named.** `LSParentASN` is provided.
* **No launcher is named.** No `LSParentASN` is provided.

### C. Stamp it

The answer goes into the event as `launched_by_parent`, with `resolved_by` saying who worked it out.

* `security_extension`: stamped at capture. Only this one runs phase B.
* `app`: Mac Monitor resolved it for an event from an older Security Extension that carried none.
* `import`: resolved from an opened trace alone.

## Where it shows

* **Event Facts ▸ Parent**, with the parent process details, and beside an exec's pid.
* **View ▸ Process tree**: follow Unix parents (`⌥⌘U`) or launched-by parents (`⌥⌘L`). Settings ▸ General makes the same choice.
* **Any other event**: find the exec or fork whose target or child has that event's `process.audit_token`, and read its `launched_by_parent`.
