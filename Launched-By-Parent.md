(`3.0.0+`) On macOS, launchd (pid 1) starts most processes, whoever asked for them, so the Unix parent rarely says what caused one to run. Every exec and fork also names a **launched-by parent**: `event.exec.launched_by_parent` and `event.fork.launched_by_parent`, beside eslogger's own fields.

## How it's resolved

The Security Extension takes the first of these that applies, from the message's own fields (`source` says which):

1. `unix_parent`: the Unix parent, when it isn't launchd. If launchd adopted the process before its exec, its `original_ppid`.
2. `responsible_process`: the process the kernel holds responsible, when it isn't the process itself or launchd. An XPC service's host app, for example.
3. `launchd_job`: a direct launchd child that `xpcproxy` exec'd, named by the job's `XPC_SERVICE_NAME`.
4. Otherwise launchd itself.

For an app (a job labeled `application.…`), it then asks Launch Services which process asked for the launch (`launch_services`): Finder, the Dock, or an app opening a document. An app checks in a few milliseconds after its exec, so the extension holds that exec, at most half a second, and the events behind it wait so they stay in order. `macmonitor stream` gets the same answer.

`resolved_by` says who answered: `security_extension`, `app` (events from an older Security Extension), or `import` (an eslogger or 2.1 trace, resolved from the trace alone).

## Where it shows

* **Event Facts ▸ Parent**, with the parent process details, and beside an exec's pid.
* **View ▸ Process tree**: follow Unix parents (`⌥⌘U`) or launched-by parents (`⌥⌘L`). Settings ▸ General makes the same choice.
* **Any other event**: find the exec or fork whose target or child has that event's `process.audit_token`, and read its `launched_by_parent`.
