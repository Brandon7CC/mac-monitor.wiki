(`3.0.0+`) On macOS, launchd (pid 1) starts most processes, whoever asked for them, so the Unix parent rarely says what caused one to run. Every exec and fork also names a **launched-by parent**: `event.exec.launched_by_parent` and `event.fork.launched_by_parent`, beside eslogger's own fields.

## Algorithm

### At a glance

![How Mac Monitor resolves an exec's launched-by parent](images/launched-by-parent-algorithm.png)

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
