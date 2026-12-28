# build-spec desktop GUI

A desktop application that walks a guided five-step flow — connect, build the spec, scan, apply,
verify — over the same engine the command line runs. The captured spec is byte-identical to the
CLI's, and the scan and apply go through the same in-process code, so what the CLI refuses the app
refuses.

## What it is

The GUI connects to a FlashBlade export over the userspace NFSv4.1 transport, captures the ACLs of
one example folder and one example file into a spec (after proving safe reads on a probe folder),
checks a whole folder against that spec without changing anything, applies it behind a preview and
a confirmation screen, and verifies the result by scanning again. Everything runs through
`internal/run`, `internal/scan` and `internal/speccapture` — the same code paths as the CLI. The
full design is `docs/design-gui-linear-flow.md`.

## Prerequisites

- Go 1.25.0 or later
- Wails v2.15.0 CLI: `go install github.com/wailsapp/wails/v2/cmd/wails@v2.15.0`
- A C compiler. On macOS, Xcode Command Line Tools. On Windows, mingw-w64 — a stock
  Windows Server image has no compiler, so install MSYS2 and
  `pacman -S mingw-w64-x86_64-gcc`, then put `C:\msys64\mingw64\bin` on `PATH`.
- On Linux, the Ubuntu build packages `build-essential`, `pkg-config`, `libgtk-3-dev` and
  `libwebkit2gtk-4.0-dev`: `sudo apt-get install -y --no-install-recommends build-essential
  pkg-config libgtk-3-dev libwebkit2gtk-4.0-dev`
- Run `make gui-doctor` to verify the build environment

The frontend is static files, not a bundled JavaScript app. `gui/buildspec/wails.json` leaves its
frontend install and build hooks empty on purpose, so there is no npm install or npm build phase.
Do not add one.

## Build

```bash
make gui-buildspec
```

Produces `gui/buildspec/build/bin/buildspec.app` on macOS and `gui/buildspec/build/bin/buildspec` on Linux. To cross-compile for Windows from macOS with the WebView2 runtime embedded:

```bash
make gui-buildspec-windows
```

Output is `gui/buildspec/build/bin/buildspec.exe`. Building natively on Windows works too — run `wails build` from `gui/buildspec/` once the mingw-w64 toolchain is on `PATH`.

## Platform status

- **Native Linux**: `make gui-buildspec` was verified on 2026-09-07; it produces a stripped
  dynamically-linked x86-64 ELF executable at `gui/buildspec/build/bin/buildspec`. `make gui-doctor`
  reports the system ready.
- **Native Windows**: build, live capture, and verify-by-replay were validated on 2026-09-06. On
  2026-10-21 the SACL build (`wails build -webview2 embed`, Wails v2.16.0, Go 1.25.0) built natively
  without a C compiler, and `go test` passes in `gui/buildspec`. The SACL views were checked against the
  browser mock only; no live capture of audit ACEs has been run from the app yet.
- **Native macOS**: not validated.
- **Linux-to-Windows**: compile-only. `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet ./...` and
  `go test -c` both succeed from `gui/buildspec`, which proves compilation only, not execution. A
  Linux-to-Windows Wails build is not release evidence. macOS-to-Windows Wails cross-build is
  untested.

## Using it

The app is one screen at a time with a fixed step bar at the top — `1 Connect > 2 Build spec > 3
Scan > 4 Apply > 5 Verify`. Each screen has a headline, one plain sentence, one primary button, and
a collapsed "Details" disclosure for everything longer (full text, the report, the extra options,
and an approximation of the equivalent CLI command). "Step bar, session, Stop and closing the
window" below says how the bar, Disconnect, Cancel and the window close behave.

1. **Connect.** Enter the server, the export, and the uid and gid both required by this app, and
   name the folder to repair — it is never chosen for you and a blank field keeps the later steps
   locked. Tick "Repair the whole export" only to target the export root itself; that choice asks
   for its own extra confirmation at Apply. Auxiliary gids and timeouts live under Details.
2. **Build spec.** The step has 3 panes: the tree on the left, the selected object in the wide
   middle pane, and numbered sections on the right: 1 Test folder, 2 Examples, and 3 Spec. Select a
   directory on the left and press "Use as test folder" in the middle pane, or type a test-folder
   path in section 1 and press "Use as test folder" there. Before proof, the middle pane shows the
   selected folder's name, only that action, and "The app creates 1 temporary folder here to check
   that it can read permissions, then deletes it." Selecting a file before proof shows "Select a
   folder first. The test folder must be a folder, not a file." and no action. With nothing selected,
   the middle pane says "Choose a test folder to show permissions". Selecting a row never starts a
   proof or a server write.
   The app proves safe reads once in the test folder, then reads one object per selection: stat, ACL,
   owner/group, and an ACL re-read. A tree listing reads no ACL, and symlinks are marked "link, not
   followed".

   The proof covers only the test folder's filesystem. Before an ACL read, the app compares the
   selected object's full NFS fsid4 (major and minor) and userspace server key with the proof's; a
   different or unknown domain is refused. Capture applies the same check to both exemplars. The
   server key changes on every redial. The proof expires 15 minutes after it completes, and reads and
   listings never extend it. A reconnect, session loss, idle timeout, Disconnect, or new test folder
   requires a new proof; leaving the step does not.

   The proof is bound to the connection session's epoch, which advances on every session rebuild or
   redial. If the epoch differs, an ACL read is refused before anything is sent, including a retry
   after a transparent rebuild. A replaced session reports "no proof": the app drops the proof and
   clears the panel, and you must prove again. This fence applies to browse reads and capture.

   Browse reads and capture resolve the selected object afresh from the server root and pin that
   handle for stat, ACL, owner/group and ACL re-read. They re-resolve at the end; a stale or different
   handle fails with "the selected object changed" instead of retrying by name. The audit probe target
   is pinned too. If the session is lost during the owner read or ACL re-read, the app detaches and
   ends the proof rather than reporting the owner as "unavailable".

   The selected-object pane shows the kind, name, path, owner, group, mode, and a plain-language
   summary of who can do what. Entries appear under "Own entries", "Marked inherited", and "Audit
   entries"; the raw ACL stays closed under "Raw ACL (nfs4_getfacl form)". After a read, press "Use
   as folder example" on a directory or "Use as file example" on a regular file to mark it as an
   example. These actions sit beside "Use as test folder"; each action is disabled when the selected
   object's type does not fit, and a chosen action carries "✓". The "Folders copy from" and "Files
   copy from" slots in section 2 show the chosen paths, entry counts, and modes. Selecting another
   object never clears an example. Visible tree tags say "Test folder", "Folder example", and "File
   example"; one row can carry more than one. Rows without those tags can show "read" or "audited";
   an unread row has none.

   The fixed footer contains "Use This Spec" and Back. The primary button needs both examples; until
   then the footer says "Needs a folder example and a file example." "Use This Spec" captures the two
   examples and compares the captured values with those last shown. If they match, it accepts the
   spec and moves to Scan. If either example differs, the first press stays on the screen, says
   "These permissions changed since you viewed them.", and shows the captured values; the second
   press accepts those values without another capture. The footer also states "Permissions are only
   read here. The read check creates 1 temporary folder in the test folder and then deletes it."
   Exemplars carrying audit (SACL) entries are refused, never
   silently stripped: save the spec and use the command line, or choose different examples.
3. **Scan.** A read-only walk of the folder against the spec (plus any extra excludes under
   Details). The verdict decides what unlocks next: differences open the Apply preview; a clean,
   nothing-compared, incomplete or cancelled run does not. A running scan can be cancelled with
   Cancel. Cancel pressed during the folder check that comes before a Scan or Verify starts shows
   "Stopped before it started" and "Nothing was changed." when the check itself succeeded; if the
   check fails (a missing folder, a path that is not a folder, a refused read, a lost session), that
   error is shown even though Cancel was pressed. A Preview that was stopped
   while its screen is shown says "Preview stopped" and "Nothing was changed. Scan again to
   preview." and locks Apply until a new Scan finds differences. A stop that lands after the
   operator has left that screen, or after the inputs changed, publishes no result at all.
4. **Apply.** A dry-run preview first — it counts candidates, says they are the most that could
   change, and issues a single-use confirmation id. The confirm screen names the folder, states
   that writes cannot be undone and another client can still write, and needs both acknowledgement
   boxes (recovery point, canary) before the Apply button lights. While applying there is no Stop
   in this version, and the window cannot be closed until the write finishes.
5. **Verify.** The same scan run again after the apply. A clean result is done; drift sends you
   back through a fresh preview and a fresh confirmation.

Saving the spec to a file never overwrites an existing file. Reports from a previous run are
history: they stay readable but never unlock Apply.

## Step bar, session, Stop and closing the window

**Step bar.** A step you may enter is a button: click it, or press Enter or Space on it, and the
app goes to that step by the same path as Back. A step that is locked is plain text with one
sentence saying why, for example "Connect before scanning." The current step is marked and does
nothing. Going to a step only moves between screens. It never starts a Scan, Preview, Apply or
Verify, never ends a proof, and never revives an expired preview or an old result. Leaving the
confirm screen follows the same rules as Back. While an Apply is writing, no step can be left.

**Session.** A session that the app lost, for example after the 15-minute idle timeout, shows as
disconnected on its own. The app also asks the backend whether it still holds a session when the
window gets focus or becomes visible again, and after some failed launches. That question reads only
the app's own local state: it does not contact the server (so it cannot tell that the server is
unreachable) and does not extend the idle timeout. **Disconnect** ends the session: it detaches the
session, asks a running Scan or Preview to stop and waits for it for a bounded time, then closes the
session, so it can report a teardown error while the run is still winding down. An Apply that is
writing refuses it ("an apply is running; wait for it to finish"). The proof, the preview id and
the apply authorization do not carry over to a new connection.

**Cancel.** Cancel is offered while a Scan, Preview or Verify runs and waits, for a bounded time,
until the run has stopped. A scan that had started reports "Scan stopped." There is no Cancel
during Apply (the write cannot be interrupted in this version). Once the screen has received a
run's id, a Cancel names that id, so a late Cancel for a finished operation cannot stop a newer one.
Before that (during the folder check) a Cancel can only name the connection it was pressed on and
only marks the check as cancelled; it does not wait for the check to return. If the run turns out to
be running when its launch reply arrives, the Cancel is repeated by id, so the scan can start
briefly before it stops. While a Cancel is still being handled, or while a Preview the operator
left is still running, Scan, Preview, Apply and Verify wait ("Wait for Stop to finish." and "Wait
for the earlier preview to finish.").

**Closing the window.** While an Apply owns the operation (from its start until it releases it,
which includes saving its report after the last write), closing the window is refused and the app says
the window stays open until the apply finishes; the notice goes away when that Apply ends, and a
later close is accepted. Closing during a Scan, a Preview or a read is allowed.

## Numbers and rates

Counts and rates use one fixed format that does not depend on the system locale: a comma between
groups of thousands (27,391). A rate of 100 or more is shown without decimals, a smaller rate with
at most one decimal, and a rate above zero but below 0.1 as "<0.1"; a rate above zero is never
shown as 0. Elapsed times show at most one decimal.

While a run is going, the live line shows the objects seen so far, the elapsed time and an average
("objects/s average"), for Apply as well. The finished report shows "Objects seen per second" and, for an
Apply report with usable timing and counts, "Objects written per second" (the live line shows only
the seen average). "Seen" counts the objects the run took up for processing:
excluded paths are pruned and not counted, symbolic links are counted as entries but never followed,
and objects that no spec rule matches ("Not compared") are included. It is therefore not the number
of objects that differ and not the number that were changed; Apply's written count is the objects it
updated. A run shorter than one second shows "too short to measure" instead of a rate, and a rate in the
report of a run that did not complete is labelled "(until it stopped)".

## Scan

The Scan action checks a whole tree against a spec, read-only, through the same in-process engine the
CLI's `--validate` uses. It writes nothing to scanned objects. For NFSv4 specs it first proves the
audit bypass by creating and removing one short-lived probe directory under the scan root (a `sacl:`
spec also writes the spec's own ACL to that probe; a `sacl:` spec is not scannable yet and shows as
incomplete). POSIX specs create no probe. A scan where no spec rule compared any object reports the
verdict `nothing-compared` with a warning — never a green "all match".

If a reply to a probe create never arrives — a cancelled or interrupted scan can leave one behind —
the scan cannot prove the directory at that name is its own, so it removes nothing, not even after
a lookup. The report then carries a warning naming the possible leftover path, under every verdict
including `cancelled` and `incomplete`, and `last-scan.json` persists it: delete that directory by
hand if it is an empty directory with a probe name (`.permissionreset-probe-…`). Probe creates
whose reply was received are still cleaned up automatically, and that cleanup first confirms the
name still resolves to a directory: a probe name that has come to belong to something else is left
alone and reported the same way. The result screen shows these warnings in its warning style under
every verdict, `all match` included, so a leftover directory is never read as part of a green
result.

## Audit ACEs (SACL) — not in the app flow

The linear flow applies DACLs only. When either exemplar carries audit (`U`) ACEs, Build spec
refuses and says why, and offers "Choose different examples" or "Save spec for CLI": the spec with
its `sacl:` rules is handed back whole and is never silently stripped. Audit work stays on the
command line — `permissionreset --sacl` as an identity with the array's audit bypass, or over SMB
with `tools/set-saclonly/Set-SaclOnly.ps1`, whose `--sacl-plan` JSON is likewise produced by the
CLI, not the app. A `sacl:` spec is not scannable yet (design question Q6).

## Windows notes

The app always uses the userspace transport (the kernel NFSv4 transport is not available on
Windows, and v1 does not offer the choice). Both `uid` and `gid` are required fields on every
platform and have no defaults — this is a GUI policy; the CLI would fall back to the process
identity where the platform provides one.

## Limits

The Browse dialog lists one directory level at a time, capped at 2000 entries (hard maximum
5000); a truncated listing says so and the path fields take the rest. A session expires after
15 minutes of idle time; an operation longer than the idle interval refreshes the idle timer when it
ends. On expiry the app shows a reconnect banner and returns to the Connect screen with server,
export, uid, gid and folder intact. A preview's confirmation id lasts 15 minutes, is used once, and
dies with any new scan, reconnect or Back from the confirm screen.

Known limits of this build. If a reply or event never arrives (a Connect, the call that retires a
Preview, or the final event of an Apply or Preview), the app has no recovery for it inside the
session: close and reopen the app, reconnect and run a new Scan to see what the folder holds
(Verify stays locked until an Apply has finished in the running session). A reconnect does not
help while the Connect itself is the call that is hanging. There is no tracked test or field
evidence about how often this happens. The app has not been qualified on real arrays, and no scan or apply
rate has been measured with it. Its screens were exercised in Node tests with a fake DOM and a mock
backend. The code of this revision was built and checked in a native Windows WebView2 window, with
input injected into the window and through UI Automation, and no blocker was found; the GUI Go tests
passed on Windows. Not yet checked: real mouse and keyboard use of this revision, IME input, macOS and
Linux windows, a measured rate from a real run, and real permission errors or dropped connections
during the folder check (both were simulated). A missing folder, a path that is not a folder, or a
permission error in the folder check shows a general message, with the reason under Details.

Build spec browse uses userspace transport only; kernel transport browse reads are refused. Kernel
root `/` containment works, but kernel transport pins no handles. The ACL fence is client-wide and
valid for the serialized single-entry GUI session, not per pool entry. Qualification against real
arrays is pending: the fresh walk from the pseudo-filesystem root, one component per request, has not
been run on a real array.

## Not in this phase

The binary is unsigned and unnotarized. On macOS, Gatekeeper will refuse to open it; right-click and choose "Open", or run `xattr -d com.apple.quarantine buildspec.app` beforehand. Developer ID signing, notarization and a DMG installer are Phase 2. On Windows, MSIX or MSI packaging and Azure Trusted Signing are also Phase 2. A frameless window is deferred.
