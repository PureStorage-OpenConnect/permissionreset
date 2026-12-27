# Build spec on one screen (revision 4) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

## Merge note

The branch history contains a test string that must not reach the main history. The pull request for this branch must use a squash merge, or the branch must be rebuilt clean before the pull request. Do not rewrite or force-push the branch before then.

**Goal:** The build-spec GUI's Build spec step becomes one 3-pane screen (tree, selected object, numbered sections) that shows each selected object's ACL, mode and owner/group, read under one audit-bypass proof for the session.

**Architecture:** The engine gets two exported entry points, `speccapture.ProveReads` and `speccapture.ReadObject`, built from the code that `CaptureWithOptions` already runs. `session.Session` wraps them under its lock and root check. `App` holds one proof record, bound to the connection generation, the session and the test folder, and refuses `ReadObject` without a live record. The frontend gets a pure state module (`browse.mjs`) for proof, selection, cache, examples and the "changed since viewed" comparison; `renderBuild` draws the 3 panes from it. `BuildSpec` is unchanged.

**Tech Stack:** Go 1.x, Wails v2, plain ES modules, Go tests that drive node (`runNodeDriver` in `gui/buildspec/frontend_flow_test.go`).

**Spec:** `docs/design-gui-linear-flow.md`, section 14 (approved 2026-12-20). The approved mockups are the Claude Design canvas "Build spec revision 4 mockups".

## Global Constraints

- No ACL read before the audit-bypass proof passed (PS-02, `docs/live-read-contract.md`). A listing reads no ACL.
- No unproven option anywhere in the new code. `AcceptUnprovenRead` and `WithDACL` stay off; `BuildSpec` is not changed.
- `ProveReads` refuses the export root (`session.checkPath(p, false)`) and applies `speccapture.CheckWorkDir`.
- A proof ends on reconnect, session loss, idle timeout, Disconnect, and a test-folder change. Leaving the step does not end it.
- `ReadObject` refuses a symlink and never writes.
- Owner ids cross to JS as decimal strings (`OwnerInfo`), states ok/name/unavailable, as today.
- Arrow keys read after the selection is still for 250 ms; a click reads at once.
- UI copy, exact: "Choose a test folder to show permissions", "Use as test folder", "Use as folder example", "Use as file example", "Use This Spec", "These permissions changed since you viewed them.", "Folders copy from", "Files copy from", "link, not followed", "The app creates 1 temporary folder here to check that it can read permissions, then deletes it.", "Permissions are only read here. The read check creates 1 temporary folder in the test folder and then deletes it.", "Needs a folder example and a file example.", "Raw ACL (nfs4_getfacl form)", "Marked inherited".
- Visible tree tags: "Test folder", "Folder example", "File example"; one row can carry several. Without those tags, read chips are "read" or "audited"; an unread row has none.
- Platform checks stay in `internal/platform` / `internal/cmdflags`; add no `runtime.GOOS` check.
- Commits: no `Committed-From` trailer on anything pushed (MAINTAINERS.md). Commit only when the maintainer asks; the commit steps below mark the points.
- Safety-sensitive change: an independent review (Task 7) is required before merge.

## Review Focus

1. A read result that arrives after the selection moved on must not draw: the panel shows the selected object only (anti-goal in 14.2). Test in Task 5.
2. A `ReadObject` in flight across a reconnect returns "no proof", not data from the old connection. Test in Task 3.
3. A test folder typed with a padded segment ("/export/a /") is refused like `BuildSpec` does, not proved under a sibling. Test in Task 3.
4. A failed proof drops the proof record, for any folder: no read is allowed after a failed proof until a new proof passes. Test in Task 3.
5. "Use This Spec" with a panel cache cleared by a proof end treats both examples as changed (14.10 item 3). Test in Task 5.
6. **Changed after the safety review:** proof scope is the probe folder's filesystem, not the whole connection. Compare the full NFS fsid4 (major and minor) and userspace server key before any ACL read; refuse a different or unknown domain. Apply the same check to both capture exemplars.
7. **Changed after the safety review:** a proof expires 15 minutes after it completes, and reads and listings never extend it. A connection epoch advances on every userspace session rebuild or redial; refuse an epoch-mismatched ACL read before sending it, including the retry after a transparent rebuild. A replaced session returns "no proof", drops the GUI proof and clears the panel for both browse and capture.
8. **Changed after the safety review:** browse reads and capture resolve afresh from the server root, pin one handle for stat, ACL, owner and ACL re-read, then re-resolve. A stale or different handle fails closed with "the selected object changed", never a retry by name. Pin the audit probe target too. Terminal session loss during owner or ACL re-read detaches the app and ends the proof; do not report owner "unavailable".
9. **Changed after the safety review:** browse reads are userspace transport only; refuse kernel browse reads. Kernel root `/` containment works, but kernel transport pins no handles. An operation longer than the idle interval refreshes the idle timer when it ends. The ACL fence is client-wide for the serialized single-entry GUI session, not per pool entry.

---

### Task 1: Engine: `ProveReads` and `ReadObject`

**Files:**
- Create: `internal/speccapture/browse.go`
- Modify: `internal/speccapture/capture.go:166-185` (`recheckOwnerACLs` calls the new single-object helper)
- Test: `internal/speccapture/browse_test.go` (reuse `ownerProber` from `owner_test.go` and `proberReader` from `guard_test.go`)

**Interfaces:**
- Produces:
  - `func ProveReads(r Reader, probeDir string) (auditproof.Proof, error)`: empty `probeDir` returns `ErrUnprovenRead`; a `Reader` that is not an `auditproof.Prober` fails; then `CheckWorkDir(r, probeDir, "probe directory")`, then `auditproof.Prove`. Same error words as `proveReadSafe`.
  - `type ObjectView struct { Kind transport.Kind; Mode uint32; DACL []string; SACL []string; Owner OwnerInfo; Alarms int }`
  - `var ErrSymlinkObject = errors.New("is a symlink, which is never read")`
  - `func ReadObject(r Reader, ref transport.Ref) (ObjectView, error)`: `Stat`; refuse `KindSymlink` with `ErrSymlinkObject`; `GetACL`; `readOwnerInfo`; `recheckOwnerACL`; `nfs4acl.FormatACL`; `splitByType`. The caller must hold a proof; the doc comment says so.
  - `func recheckOwnerACL(r Reader, ref transport.Ref, raw []byte, owner OwnerInfo) OwnerInfo` (unexported). `recheckOwnerACLs` becomes two calls to it.

- [ ] **Step 1: Write the failing tests**

```go
func TestProveReadsNeedsProbeDir(t *testing.T)        // ProveReads(r, "") -> errors.Is(err, ErrUnprovenRead)
func TestProveReadsRefusesMissingDir(t *testing.T)    // errors.Is(err, ErrDirMissing); no Create call recorded
func TestProveReadsRunsProof(t *testing.T)            // proof passes; prober saw create, set, get, remove in that order
func TestReadObjectRefusesSymlink(t *testing.T)       // errors.Is(err, ErrSymlinkObject); GetACL never called
func TestReadObjectSplitsAuditLines(t *testing.T)     // ACL with A,A,U -> len(DACL)==2, len(SACL)==1
func TestReadObjectOwnerAfterACL(t *testing.T)        // call order recorded: Stat, GetACL, Owner, GetACL
func TestReadObjectOwnerDroppedOnChange(t *testing.T) // second GetACL returns other bytes -> Owner states "unavailable"; DACL from the first read
func TestReadObjectNoWrites(t *testing.T)             // the fake records zero SetACL/Create/Remove calls
```

- [ ] **Step 2: Run the tests to see them fail**

Run: `PATH="/usr/local/go/bin:$PATH" go test ./internal/speccapture/ -run 'ProveReads|ReadObject'`
Expected: FAIL, `undefined: ProveReads`.

- [ ] **Step 3: Implement `browse.go` and the `recheckOwnerACL` refactor**

- [ ] **Step 4: Run the package tests**

Run: `PATH="/usr/local/go/bin:$PATH" go test ./internal/speccapture/`
Expected: PASS, the existing owner and capture tests included.

- [ ] **Step 5: Commit** `speccapture: ProveReads and ReadObject for the one-screen Build spec`

### Task 2: Session: `ProveReads` and `ReadObject`

**Files:**
- Modify: `internal/session/session.go` (after `Capture`, line 405)
- Test: `internal/session/session_test.go` (extend `fakeBackend`)

**Interfaces:**
- Consumes: Task 1 `ProveReads`, `ReadObject`, `ObjectView`.
- Produces:
  - `func (s *Session) ProveReads(probeDir string) (auditproof.Proof, error)`: `s.enter()`, `s.checkPath(probeDir, false)`, `speccapture.ProveReads(s.backend, probeDir)`, `classifyLost`.
  - `func (s *Session) ReadObject(p string) (speccapture.ObjectView, error)`: `s.enter()`, `s.checkPath(p, true)`, `speccapture.ReadObject(s.backend, transport.Ref{Path: p})`, `classifyLost`.

- [ ] **Step 1: Write the failing tests**

```go
func TestSessionProveReadsRefusesRoot(t *testing.T)    // ProveReads(s.Root()) -> error; backend saw no Create
func TestSessionProveReadsOutsideRoot(t *testing.T)    // ProveReads("/elsewhere") -> error
func TestSessionReadObjectOutsideRoot(t *testing.T)    // ReadObject("/elsewhere") -> error; backend saw no GetACL
func TestSessionReadObjectRefreshesIdle(t *testing.T)  // advance the clock below idle, ReadObject, advance again: Expired()==false
func TestSessionReadObjectAfterClose(t *testing.T)     // Close(), ReadObject -> the closed-session error
```

- [ ] **Step 2: Run them to see them fail**

Run: `PATH="/usr/local/go/bin:$PATH" go test ./internal/session/ -run 'ProveReads|ReadObject'`
Expected: FAIL, `s.ProveReads undefined`.

- [ ] **Step 3: Implement both methods**

- [ ] **Step 4: Run the package tests**

Run: `PATH="/usr/local/go/bin:$PATH" go test ./internal/session/`
Expected: PASS.

- [ ] **Step 5: Commit** `session: ProveReads and ReadObject under the session lock`

### Task 3: App bindings and the proof record

**Files:**
- Create: `gui/buildspec/browse.go`
- Modify: `gui/buildspec/app.go:44-57` (`sess` gains 2 methods), `app.go:117` (`App` gains `proofMu sync.Mutex; proof *proofRecord`)
- Modify: `gui/buildspec/frontend/api.js:99-104` (`proveReads`, `readObject`)
- Test: `gui/buildspec/browse_test.go` (extend `fakeSess` in `app_test.go`)

**Interfaces:**
- Consumes: Task 2 methods through `sess`:
  `ProveReads(string) (auditproof.Proof, error)`, `ReadObject(string) (speccapture.ObjectView, error)`.
- Produces:
  - `type proofRecord struct { gen uint64; s sess; probeDir string }`
  - `var errNoProof = errors.New("no safe-read proof for this connection: choose a test folder")`
  - `type ProofResult struct { ProbeDir string `json:"probeDir"`; Note string `json:"note"` }`
  - `type ObjectResult struct { Path string `json:"path"`; Kind string `json:"kind"` /* "dir"|"file"|"other" */; Mode uint32 `json:"mode"`; Dacl []string `json:"dacl"`; Sacl []string `json:"sacl"`; Owner OwnerInfo `json:"owner"` }`
  - `func (a *App) ProveReads(probeDir string) (ProofResult, error)`: refuse `hasPaddedPathSegment` with `paddedPathMessage`; snapshot `gen := a.connGen.Load()` and `s := a.session()`; call `s.ProveReads`; on success store the record only if `a.connGen.Load() == gen` and `a.session() == s`; on any failure drop the record (Review Focus 4). Errors go through `handleSessionErr`.
  - `func (a *App) ReadObject(path string) (ObjectResult, error)`: `errNoProof` unless the record matches the live gen and session; read; check the record again before return and answer `errNoProof` if it moved.
  - `func (a *App) dropProof()`: called at every `a.connGen.Add(1)` site (`app.go:286`, `317`, `666`, `708`) and in `Disconnect`.
  - api.js: `proveReads: (dir) => App.ProveReads(dir)`, `readObject: (path) => App.ReadObject(path)`, and `errNoProof`'s sentence in `errors.mjs` maps to the panel's no-proof state.

- [ ] **Step 1: Write the failing tests**

```go
func TestReadObjectWithoutProof(t *testing.T)         // errors.Is(err, errNoProof); fakeSess.reads == 0
func TestProveReadsThenRead(t *testing.T)             // ProveReads("/export/p") ok; ReadObject("/export/p/f") -> Kind "file", Owner.Uid "1001"
func TestProofEndsOnReconnect(t *testing.T)           // prove, Connect again, ReadObject -> errNoProof
func TestProofEndsOnDisconnect(t *testing.T)          // prove, Disconnect, ReadObject -> errNoProof (errNoSession acceptable first; assert no read reached the fake)
func TestProofEndsOnIdleTimeout(t *testing.T)         // prove, expire through tick(), ReadObject -> no read reached the fake
func TestReadInFlightAcrossReconnect(t *testing.T)    // fakeSess.ReadObject parks on a channel; Connect; release -> errNoProof
func TestProveReadsPaddedPath(t *testing.T)           // ProveReads("/export/a /") -> paddedPathMessage; fake saw no ProveReads
func TestFailedProofForNewFolderDropsOld(t *testing.T)// prove "/export/a"; ProveReads("/export/b") fails; ReadObject -> errNoProof
func TestFailedProofSameFolderDropsRecord(t *testing.T) // prove "/export/a"; ProveReads("/export/a") fails; ReadObject -> errNoProof
func TestBuildSpecUnchanged(t *testing.T)             // BuildSpec still passes ProbeDir and forces WithDACL/AcceptUnprovenRead false with a live proof record
```

- [ ] **Step 2: Run them to see them fail**

Run: `PATH="/usr/local/go/bin:$PATH" go test . -run 'Proof|ReadObject|ProveReads|BuildSpecUnchanged'` (in `gui/buildspec`)
Expected: FAIL, `a.ReadObject undefined`.

- [ ] **Step 3: Implement `browse.go`, the `sess` methods on `fakeSess`, `dropProof` at each generation bump, and the api.js wiring**

- [ ] **Step 4: Run the package tests with the race detector**

Run: `PATH="/usr/local/go/bin:$PATH" go test -race .` (in `gui/buildspec`)
Expected: PASS, `TestFrontendAPIBindings` included (add the 2 bindings to its list).

- [ ] **Step 5: Commit** `gui/buildspec: session-bound proof record, ProveReads and ReadObject bindings`

### Task 4: Frontend state: `browse.mjs`

**Files:**
- Create: `gui/buildspec/frontend/browse.mjs`
- Test: `gui/buildspec/frontend_browse_test.go` (uses `runNodeDriver` and `nodeHarness`)

**Interfaces:**
- Produces (pure functions, no DOM, no API calls):
  - `initialBrowse()` -> `{ proof: {state:'none'|'proving'|'proven'|'failed', dir, error}, selected: null|{path, kind}, seq: 0, panel: null|ObjectResult, cache: {}, examples: {dir: null, file: null}, staged: null }`
  - `browseReduce(state, event)` with events: `proofStarted{dir}`, `proofPassed{dir}`, `proofFailed{dir,error}`, `proofEnded`, `selected{path,kind}` (bumps `seq`), `readDone{seq,result}` (ignored unless `seq` is current), `readFailed{seq,error}`, `useForFolders`, `useForFiles`, `clearExample{which}`, `staged{build}`, `stageDropped`.
  - `proofEnded` clears `cache`, `panel` and `staged`, keeps `examples` (14.10 item 3).
  - `lastDir`: set by `proofPassed`, kept by `proofEnded` and `initialBrowse(prev)`; the default of the test-folder field for the app run only (14.10 item 6). It never skips a proof.
  - `useForFolders` only when `panel.kind === 'dir'`; `useForFiles` only when `panel.kind === 'file'`; each stores `{path, view}` from `panel`.
  - `changedSinceViewed(example, built, which)` -> boolean: compares `dacl`, `sacl`, `mode`, `owner` of `example.view` with the `dir*`/`file*` fields of a `BuildResult`; `true` when `example.view` is missing.
  - `treeTags(state, path)` -> an array containing any of `'Test folder'`, `'Folder example'`, `'File example'`; without those tags it returns `['audited']` when `sacl.length`, `['read']` after a plain read, or `[]`. The test-folder tag requires a live proof of that exact path.
  - `ARROW_SETTLE_MS = 250`.

- [ ] **Step 1: Write the failing node cases**

```js
eq('stale read ignored', browseReduce(sel2, {type:'readDone', seq: 1, result: A}).panel, null);
eq('current read shown', browseReduce(sel2, {type:'readDone', seq: 2, result: B}).panel.path, B.path);
eq('file cannot be folder example', browseReduce(withFile, {type:'useForFolders'}).examples.dir, null);
eq('proof end keeps examples', browseReduce(marked, {type:'proofEnded'}).examples.file.path, '/export/p/plan.xlsx');
eq('proof end clears cache', browseReduce(marked, {type:'proofEnded'}).cache, {});
eq('no baseline counts as changed', changedSinceViewed({path:'/x', view:null}, built, 'dir'), true);
eq('same values not changed', changedSinceViewed(exDir, builtSame, 'dir'), false);
eq('new ACE is changed', changedSinceViewed(exDir, builtExtraAce, 'dir'), true);
eq('owner change is changed', changedSinceViewed(exDir, builtOtherUid, 'dir'), true);
eq('test and example tags together', treeTags(markedAudited, '/export/p'), ['Test folder', 'Folder example']);
eq('unread row has no tags', treeTags(initialBrowse(), '/export/q'), []);
eq('last dir survives proof end', browseReduce(proven, {type:'proofEnded'}).lastDir, '/export/p');
eq('last dir is not a proof', browseReduce(proven, {type:'proofEnded'}).proof.state, 'none');
```

- [ ] **Step 2: Run to see them fail**

Run: `PATH="/usr/local/go/bin:$PATH" go test . -run TestFrontendBrowse` (in `gui/buildspec`)
Expected: FAIL, module `browse.mjs` not found.

- [ ] **Step 3: Implement `browse.mjs`**

- [ ] **Step 4: Run to see them pass**

Run: same command. Expected: PASS.

- [ ] **Step 5: Commit** `gui/buildspec: browse state for the one-screen Build spec`

### Task 5: Screen and wiring: the 3 panes

**Files:**
- Modify: `gui/buildspec/frontend/screens.mjs:454-615` (`renderBuild` becomes one phase), `screens.mjs:1165` (tree rows move into a shared `treeRows(vm)` used by the screen; `renderTreeDialog` and the example `renderBrowseDialog` path are removed for Build)
- Modify: `gui/buildspec/frontend/aclview.mjs` (add `objectSummary(view)` -> the plain-language sentence, and `groupEntries(dacl)` -> `{own, inherited}` by the inherited flag)
- Modify: `gui/buildspec/frontend/app.js` (hold `browse` state; call `api.proveReads`, `api.readObject` with the `seq`; arrow-key settle with `ARROW_SETTLE_MS`; "Use This Spec" runs `api.buildSpec`, then `changedSinceViewed` per example, then either `specBuilt` or `staged`; a second press with `staged` sends `specBuilt` with the staged result and no new call)
- Modify: `gui/buildspec/frontend/app.css` (3-column grid `300px minmax(0,1fr) 360px`, stack under 1100px, one scroll region per pane, fixed footer)
- Test: `gui/buildspec/frontend_screens_test.go`, `frontend_flow_test.go` (cases below), and update the existing Build-step cases that expect phase 2 or the path fields

**Interfaces:**
- Consumes: Task 4 `browse.mjs`, Task 3 `api.proveReads`, `api.readObject`, existing `api.buildSpec`, `api.listDir`, `acePanel`, `modeText`, `ownerText`.
- Produces: `renderBuild(vm)` where `vm.browse` is the Task 4 state and `vm.tree` is the existing tree model.

- [ ] **Step 1: Write the failing screen cases**

```js
eq('no proof: middle pane copy', has(renderBuild(vmNoProof), 'Choose a test folder to show permissions'), true);
eq('no proof: primary disabled', has(renderBuild(vmNoProof), 'Use This Spec</button>') && has(renderBuild(vmNoProof), 'disabled'), true);
eq('no proof: footer line', has(renderBuild(vmNoProof), 'Needs a folder example and a file example.'), true);
eq('symlink row', has(renderBuild(vmTree), 'link, not followed'), true);
eq('file selected: folder example action disabled', /data-action="use-as-folder-example"[^>]*disabled/.test(renderBuild(vmFile)), true);
eq('inherited group', has(renderBuild(vmFileInherited), 'Marked inherited (1)'), true);
eq('audit tag', has(renderBuild(vmAudit), 'Audit entries (1)'), true);
eq('changed banner', has(renderBuild(vmStaged), 'These permissions changed since you viewed them.'), true);
eq('slots', has(renderBuild(vmMarked), 'Folders copy from') && has(renderBuild(vmMarked), 'Files copy from'), true);
eq('raw ACL closed', /<details[^>]*>\s*<summary[^>]*>Raw ACL \(nfs4_getfacl form\)/.test(renderBuild(vmFile)), true);
eq('no path fields in main view', has(renderBuild(vmMarked), 'id="browse-'), false);
```

and these flow cases in the app.js driver (mock api):

```js
// second press accepts the staged result without a second buildSpec call
eq('buildSpec calls after 2 presses', api.calls.buildSpec, 1);
// a read for an old selection does not draw
eq('panel path after fast reselect', vm.browse.panel.path, '/export/p/b');
// proofEnded mid-flow: Use This Spec stages, does not accept
eq('stage after proof end', vm.browse.staged !== null, true);
```

- [ ] **Step 2: Run to see them fail**

Run: `PATH="/usr/local/go/bin:$PATH" go test . -run 'TestFrontendScreens|TestFrontendFlow'` (in `gui/buildspec`)
Expected: FAIL on the new cases.

- [ ] **Step 3: Implement `renderBuild`, the aclview helpers, the app.js wiring and the CSS**

Keyboard (14.3): arrow keys move the tree selection; Enter on a folder expands it; Tab order is tree, middle-pane buttons, right pane, footer. Enter stays a non-page-wide key (section 10).

- [ ] **Step 4: Run the whole GUI package**

Run: `PATH="/usr/local/go/bin:$PATH" go test -race .` (in `gui/buildspec`)
Expected: PASS. Then `node --check frontend/app.js frontend/screens.mjs frontend/browse.mjs` prints nothing.

- [ ] **Step 5: Look at the screen**

Run the app against the mock backend per `docs/build-spec-gui.md`; compare with the 4 mockup boards at 1440×900 and at 900 px wide. No horizontal scroll; each pane scrolls alone; the footer stays.

- [ ] **Step 6: Commit** `gui/buildspec: Build spec on one 3-pane screen`

### Task 6: Documentation

**Files:**
- Modify: `docs/live-read-contract.md` (Template capture table: GUI row)
- Modify: `docs/build-spec-gui.md` (the Build spec step)
- Modify: `docs/design-gui-linear-flow.md` (section 14 status: "built, not qualified"; section 13.3 pointers)
- Modify: `gui/buildspec/app.go:920-928` (the "Capture/Verify note" comment names the new read path)

- [ ] **Step 1: Add the live-read row, exact text:** "Build spec browse (GUI): proves once in the test folder, then reads one object per selection (stat, ACL, owner, ACL re-read); a reconnect, a session loss, Disconnect or a new test folder needs a new proof."
- [ ] **Step 2: Rewrite the Build spec section of `build-spec-gui.md`** for the 3 panes, the test folder, the example buttons, and "changed since you viewed them".
- [ ] **Step 3: Run the public scan**

Run: `tools/public-scan/scan.sh`
Expected: exit 0.

- [ ] **Step 4: Commit** `docs: Build spec one-screen read contract and operator guide`

### Task 7: Independent safety review

**Files:** none changed unless the review finds a defect.

- [ ] **Step 1: Run the full offline suite**

Run: `PATH="/usr/local/go/bin:$PATH" go test ./... && (cd gui/buildspec && PATH="/usr/local/go/bin:$PATH" go test -race ./...)`
Expected: PASS.

- [ ] **Step 2: Request the review** with a fresh reviewer that has not seen this plan's reasoning. Scope: no ACL read before a proof on any path; the record binding (generation, session, test folder); the second check before `ReadObject` returns; the proof scope in 14.10 item 1; `BuildSpec` unchanged. **Changed after the safety review:** the accepted scope is the probe folder's full fsid4 and userspace server key, not the whole connection; both capture exemplars get the same comparison before an ACL read.
- [ ] **Step 3: Fix each confirmed finding** with a test first, then re-run Step 1.
- [ ] **Step 4: Report** implementation done, qualification pending. Ask the maintainer whether to run the 14.8 qualification (a proof, 20 or more selections, a reconnect, a capture that matches the panels). **Changed after the safety review:** qualification against real arrays must also exercise the fresh walk from the pseudo-filesystem root, one component per request; that walk has not run on a real array.
