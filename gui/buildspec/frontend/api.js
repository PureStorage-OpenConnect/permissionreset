// api.js — thin adapter over window.go.main.App.* (Wails v2 bindings).
//
// Three transports, chosen once at load (docs/design-gui-linear-flow.md
// section 11: "production must fail visibly without the Go bindings"):
//   - window.go present and ?mock=1 absent -> the real Wails bindings.
//   - ?mock=1 present                      -> the in-memory mock below, for
//     driving the page visually with no backend. The mock is DEV-ONLY and is
//     reached only behind that explicit flag.
//   - window.go absent and no ?mock=1      -> every call rejects with
//     BACKEND_MISSING. No silent mock: a packaged app whose bindings failed to
//     load must say so, not pretend.
//
// Request/response field names mirror the Go structs exactly (build.go,
// scan.go, apply.go): BuildSpec(BuildRequest{folder,file,probeDir}) ->
// BuildResult{yaml,...,daclOnly,refusal}; StartScan(ScanRequest{specYaml,root,
// excludes,wholeExport}) -> {id}; PreviewApply(PreviewRequest{wholeExport}) ->
// {id}; StartApply(ApplyRequest{previewId,ackRecovery,ackCanary,ackWholeExport})
// -> {id}; InvalidatePreview() -> null (drops the outstanding preview id);
// LastApply() -> {found,historical,report}; Connect(ConnectRequest) ->
// {root,warnings,gen,identity}. Events: scan:progress / scan:done,
// apply:preview-progress / apply:preview-done (PreviewDone: {id,previewId,
// report,differedAtLastScan,error,expiresAt,excludes}), apply:progress /
// apply:done (ApplyDone: {id,report,error,saveError}), app:close-blocked,
// session:lost (SessionLostEvent {reason,gen}), busy.

const params = new URLSearchParams(location.search);
const forceMock = params.get('mock') === '1';
const hasGo = !!(window.go && window.go.main && window.go.main.App);
// Review item 18: the bindings are only half the contract — events arrive
// through window.runtime.EventsOn, and a build whose webview got the Go stubs
// but no event runtime would render a Connect screen that can never hear
// scan:done. Both are required outside the explicit ?mock=1 mode; missing
// either is the same visible failure as a missing backend.
const hasEvents = !!(window.runtime && window.runtime.EventsOn);
const backendReady = hasGo && hasEvents;

let sessionLostHandlers = [];
let busyHandlers = [];
let scanProgressHandlers = [];
let scanDoneHandlers = [];
let applyPreviewProgressHandlers = [];
let applyPreviewDoneHandlers = [];
let applyProgressHandlers = [];
let applyDoneHandlers = [];
let closeBlockedHandlers = [];

function fireSessionLost(reason) {
  for (const cb of sessionLostHandlers) cb(reason);
}
function fireBusy(phase) {
  for (const cb of busyHandlers) cb(phase);
}
function fireScanProgress(p) {
  for (const cb of scanProgressHandlers) cb(p);
}
function fireScanDone(d) {
  for (const cb of scanDoneHandlers) cb(d);
}
function fireApplyPreviewProgress(p) {
  for (const cb of applyPreviewProgressHandlers) cb(p);
}
function fireApplyPreviewDone(d) {
  for (const cb of applyPreviewDoneHandlers) cb(d);
}
function fireApplyProgress(p) {
  for (const cb of applyProgressHandlers) cb(p);
}
function fireApplyDone(d) {
  for (const cb of applyDoneHandlers) cb(d);
}
function fireCloseBlocked(reason) {
  for (const cb of closeBlockedHandlers) cb(reason);
}

// ---------------------------------------------------------------------
// Real (Wails) transport
// ---------------------------------------------------------------------

function realApi() {
  const App = window.go.main.App;
  if (window.runtime && window.runtime.EventsOn) {
    // session:lost carries a SessionLostEvent {reason, gen} (Go app.go): the
    // generation tag lets the controller drop a stale teardown that names an
    // older session (review item 13). Passed through whole.
    window.runtime.EventsOn('session:lost', (payload) => fireSessionLost(payload));
    window.runtime.EventsOn('busy', (phase) => fireBusy(phase));
    window.runtime.EventsOn('scan:progress', (p) => fireScanProgress(p));
    window.runtime.EventsOn('scan:done', (d) => fireScanDone(d));
    window.runtime.EventsOn('apply:preview-progress', (p) => fireApplyPreviewProgress(p));
    window.runtime.EventsOn('apply:preview-done', (d) => fireApplyPreviewDone(d));
    window.runtime.EventsOn('apply:progress', (p) => fireApplyProgress(p));
    window.runtime.EventsOn('apply:done', (d) => fireApplyDone(d));
    window.runtime.EventsOn('app:close-blocked', (r) => fireCloseBlocked(r));
  }
  return {
    capabilities: () => App.Capabilities(),
    connect: (req) => App.Connect(req),
    // Older backends have no SessionStatus binding. A null answer tells the
    // controller to keep relying on session:lost rather than fail the window.
    sessionStatus: () => typeof App.SessionStatus === 'function' ? App.SessionStatus() : Promise.resolve(null),
    exports: () => App.Exports(),
    listDir: (path, limit) => App.ListDir(path, limit),
    proveReads: (dir) => App.ProveReads(dir),
    readObject: (path) => App.ReadObject(path),
    // BuildSpec is the ONLY capture path: the legacy Capture/Verify bindings
    // (which forwarded AcceptUnprovenRead/WithDACL for the old single-screen
    // UI) are removed — the linear flow always proves the safe read via the
    // probe folder and forces both unsafe options off (build.go).
    buildSpec: (req) => App.BuildSpec(req), // BuildRequest{folder,file,probeDir}
    saveSpec: (yaml, suggestedName) => App.SaveSpec(yaml, suggestedName),
    saclPlan: () => App.SaclPlan(),
    savePlan: (json, suggestedName) => App.SavePlan(json, suggestedName),
    chooseScratch: () => App.ChooseScratch(),
    chooseSpec: () => App.ChooseSpec(),
    startScan: (req) => App.StartScan(req), // ScanRequest{specYaml,root,excludes,wholeExport}
    cancelScan: (id) => App.CancelScanByID(id),
    // A null answer means an older backend lacks this binding. The controller
    // then leaves pre-id Stop pending rather than issue an unscoped Stop.
    cancelScanForGeneration: (gen) => typeof App.CancelScanForGeneration === 'function'
      ? App.CancelScanForGeneration(gen)
      : Promise.resolve(null),
    lastScan: () => App.LastScan(),
    previewApply: (req) => App.PreviewApply(req), // PreviewRequest{wholeExport} -> {id}
    // invalidatePreview drops the outstanding one-time preview id ("back from
    // confirm", input edits): a later StartApply with it is refused and the
    // operator must preview again. Safe to call at any time.
    invalidatePreview: () => App.InvalidatePreview(),
    startApply: (req) => App.StartApply(req), // ApplyRequest{previewId,ack*} -> {id}
    lastApply: () => App.LastApply(),
    // logs mirrors Go App.Logs() []string — the session log ring, oldest
    // first, already bounded to the backend's logCap (design 13.3: the Logs
    // view is refreshed on open and on Refresh, never polled).
    logs: () => App.Logs(),
    disconnect: () => App.Disconnect(),
    openRunbook: () => {
      if (window.runtime && window.runtime.BrowserOpenURL) {
        window.runtime.BrowserOpenURL(
          'https://github.com/PureStorage-OpenConnect/permissionreset/blob/main/docs/field-preview/runbook.md'
        );
      }
    },
  };
}

// ---------------------------------------------------------------------
// No backend, no ?mock=1: visible failure on every call.
// ---------------------------------------------------------------------

const BACKEND_MISSING = 'The app could not load its backend';

function unavailableApi() {
  const fail = () => Promise.reject(new Error(BACKEND_MISSING));
  return {
    capabilities: fail,
    connect: fail,
    sessionStatus: fail,
    exports: fail,
    listDir: fail,
    proveReads: fail,
    readObject: fail,
    buildSpec: fail,
    saveSpec: fail,
    saclPlan: fail,
    savePlan: fail,
    chooseScratch: fail,
    chooseSpec: fail,
    startScan: fail,
    cancelScan: fail,
    cancelScanForGeneration: fail,
    lastScan: fail,
    previewApply: fail,
    invalidatePreview: fail,
    startApply: fail,
    lastApply: fail,
    logs: fail,
    disconnect: fail,
    openRunbook: () => {},
  };
}

// ---------------------------------------------------------------------
// Mock transport (explicit ?mock=1 only)
// ---------------------------------------------------------------------

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// Static mock tree, keyed by parent path -> child entries.
const MOCK_TREE = {
  '/data': [
    { name: 'templates', isDir: true, isSymlink: false },
    { name: 'projects', isDir: true, isSymlink: false },
    { name: 'ediscovery', isDir: true, isSymlink: false },
    { name: 'scratch', isDir: true, isSymlink: false },
    { name: 'index.json', isDir: false, isSymlink: false },
    { name: 'shortcut-to-projects', isDir: false, isSymlink: true },
  ],
  '/data/templates': [
    { name: 'folder', isDir: true, isSymlink: false },
    { name: 'archive', isDir: true, isSymlink: false },
    { name: 'file.txt', isDir: false, isSymlink: false },
    { name: 'readme.md', isDir: false, isSymlink: false },
    { name: 'legacy-smb.dat', isDir: false, isSymlink: false },
    { name: '.snapshot', isDir: true, isSymlink: false },
  ],
  '/data/templates/folder': [{ name: 'nested.conf', isDir: false, isSymlink: false }],
  '/data/templates/archive': [{ name: 'old.log', isDir: false, isSymlink: false }],
  '/data/projects': [{ name: 'alpha', isDir: true, isSymlink: false }],
  '/data/projects/alpha': [{ name: 'notes.txt', isDir: false, isSymlink: false }],
  '/data/ediscovery': [{ name: 'case-001', isDir: true, isSymlink: false }],
  '/data/ediscovery/case-001': [{ name: 'exhibit.pdf', isDir: false, isSymlink: false }],
  '/data/scratch': [],
};

const MOCK_EXPORTS = ['/data', '/data-archive', '/ediscovery', '/scratch'];

const MOCK_DIR_ACES = [
  'A:fd:OWNER@:rwaDxtTcCoy',
  'A:fdg:GROUP@:rxtncy',
  'A:fdg:storage-admins@testdrive.local:rxtncy',
  'A:fd:10010:rwaDxtTcCoy',
  'D:fd:EVERYONE@:waDdo',
];
const MOCK_FILE_ACES = [
  'A::OWNER@:rwaTcCoy',
  'A:g:GROUP@:rncy',
  'A:g:storage-admins@testdrive.local:rncy',
  'A::10010:rwaTcCoy',
  'D::EVERYONE@:waDdo',
];
// Mock exemplar owner ids, shaped exactly like app.go's OwnerInfo JSON
// ({uid,gid,uidState,gidState}). The ids are DECIMAL STRINGS, not numbers:
// server ids are int64 and a JS number would silently round anything above
// 2^53-1; uid/gid are '' whenever their state is not 'ok'. The folder is
// numeric on both fields; the file's owner is a name on the server ('name'
// state, uid '') with a numeric group, so the mock UI shows both panel
// states without a backend.
const MOCK_DIR_OWNER = { uid: '1000', gid: '100', uidState: 'ok', gidState: 'ok' };
const MOCK_FILE_OWNER = { uid: '', gid: '101', uidState: 'name', gidState: 'ok' };

function mockYaml() {
  const dirLines = MOCK_DIR_ACES.map((a) => `      - "${a}"`).join('\n');
  const fileLines = MOCK_FILE_ACES.map((a) => `      - "${a}"`).join('\n');
  return (
    `# build-spec capture -- generated by permissionreset build-spec\n` +
    `# type: file also matches FIFO, socket, and device nodes; exclude by name\n` +
    `# if the file exemplar's ACL is not appropriate for them.\n` +
    `protocol: nfsv4\n` +
    `default: {}\n` +
    `rules:\n` +
    `  - match:\n` +
    `      type: directory\n` +
    `    acl:\n${dirLines}\n` +
    `  - match:\n` +
    `      type: file\n` +
    `    acl:\n${fileLines}\n`
  );
}

// The ediscovery exemplars carry audit (U) ACEs, so the SACL views are
// reachable in the mock: a DACL-keeping spec by default, acl: + sacl: with
// withDacl.
const MOCK_DIR_SACL = ['U:fdS:EVERYONE@:wadD'];
const MOCK_FILE_SACL = ['U:SF:EVERYONE@:rwadDxtTcCoy'];

function mockSaclYaml(withDacl) {
  const rule = (type, acl, sacl) =>
    `  - match:\n      type: ${type}\n` +
    (withDacl ? `    acl:\n${acl.map((a) => `      - "${a}"`).join('\n')}\n` : '') +
    `    sacl:\n${sacl.map((a) => `      - "${a}"`).join('\n')}\n`;
  return (
    `# build-spec capture -- generated by permissionreset build-spec\n` +
    (withDacl ? '' : `# sacl:-only rules: each object keeps its own DACL; apply with permissionreset --sacl\n`) +
    `protocol: nfsv4\n` +
    `default: {}\n` +
    `rules:\n` +
    rule('directory', MOCK_DIR_ACES, MOCK_DIR_SACL) +
    rule('file', MOCK_FILE_ACES, MOCK_FILE_SACL)
  );
}

const MOCK_PLAN = {
  specPath: '/Users/mock/specs/audit.yaml',
  rules: 2,
  refused: [],
  json:
    '{\n  "schema": 1,\n  "source": "/Users/mock/specs/audit.yaml",\n  "protocol": "nfsv4",\n' +
    '  "exclude": { "patterns": [], "base": [], "path": [] },\n  "default": { "label": "default", "sacl_set": false },\n' +
    '  "rules": [\n    { "label": "rule[0]", "sacl_set": true, "keep_dacl": true, "sacl": [ { "line": "U:fdS:EVERYONE@:wadD", "sddl": "(AU;OICISA;DCLCDTSD;;;WD)" } ] },\n' +
    '    { "label": "rule[1]", "sacl_set": true, "keep_dacl": true, "sacl": [ { "line": "U:SF:EVERYONE@:rwadDxtTcCoy", "sddl": "(AU;SAFA;0x1f01e7;;;WD)" } ] }\n  ]\n}\n',
};

// Distinct principals of MOCK_DIR_ACES / MOCK_FILE_ACES, plus EVERYONE@ in
// both SACLs when sacl is set, as speccapture's IdentityReport counts them.
function mockIdentity(verified, sacl) {
  const both = 'directory DACL, file DACL';
  return {
    special: 3,
    named: 1,
    numericUser: 1,
    numericGroup: 0,
    sacl: { special: sacl ? 1 : 0, named: 0, numericUser: 0, numericGroup: 0 },
    principals: [
      { who: 'OWNER@', group: false, kind: 'special', where: both },
      { who: 'GROUP@', group: false, kind: 'special', where: both },
      { who: 'storage-admins@testdrive.local', group: true, kind: 'named', where: both },
      { who: '10010', group: false, kind: 'numeric user', where: both },
      { who: 'EVERYONE@', group: false, kind: 'special', where: both + (sacl ? ', directory SACL, file SACL' : '') },
    ],
    verified: !!verified,
  };
}

function reversedError() {
  return new Error(
    'capture: file exemplar\n"/data/templates/readme.md" is a directory; both\n' +
      'arguments are directories -- expected\n(directory, file)\n\n' +
      '  Mark a regular file for the second slot.\n' +
      '  Symlinks, FIFOs and device nodes are refused.'
  );
}

function mountError() {
  return new Error(
    'mount /mnt/fb is not NFSv4.1: options\n' +
      '"rw,vers=4.0,rsize=1048576,hard,proto=tcp" do not\n' +
      'contain vers=4.1 or minorversion=1\n\n' +
      '  remount with vers=4.1, or use the userspace\n' +
      '  transport, which speaks NFSv4.1 directly.'
  );
}

function replayError() {
  return new Error(
    '--verify-write: probe SETACL rejected\n' +
      '  probe:  /data/scratch/.build-spec-a91f/dir\n' +
      '  ace:    "A:fd:1610612737:rwaDxtTcCoy"\n' +
      '  status: NFS4ERR_BADOWNER\n\n' +
      'This identity was created by SMB and has no\n' +
      'replayable NFSv4 form. No spec file was created.\n' +
      'build-spec will not guess a replacement uid.'
  );
}

// Texts copied verbatim from the Go side so the mock refuses with the SAME
// words production will (errors.mjs maps them to screen sentences).
const ERR_NO_SESSION = 'no active session; connect first';
const ERR_NO_PROOF = 'no safe-read proof for this connection: choose a test folder';
const ERR_SCAN_RUNNING = 'a scan is already running; wait for it or cancel it';
const ERR_PREVIEW_RUNNING = 'a preview is already running; wait for it or cancel it';
const ERR_APPLY_RUNNING = 'an apply is already running; wait for it to finish';
const ERR_PROBE_REQUIRED =
  'pick a probe folder: an existing folder on the export where a temporary test folder can be created and removed';
// Same words as build.go's paddedPathMessage and folder.mjs's
// PADDED_PATH_MESSAGE — the mock refuses a padded exemplar exactly as
// production does.
const ERR_PADDED_PATH = 'A folder name has a space at its start or end. Remove it so the right folder is scanned.';
const REFUSAL_SACL_UNSUPPORTED =
  'These examples carry audit entries (SACL). Applying audit entries is not supported in the app yet: choose different examples, or save the spec and use the command line.';
const ERR_NO_PREVIEW_GATE = 'scan first: only a complete scan that finds differences can be previewed';
const ERR_PREVIEW_INVALID = 'this preview is no longer valid: preview again';
const ERR_ACS_REQUIRED =
  'confirm both acknowledgements before applying: a verified recovery point for this file system, and a canary you ran and checked from a client';
const ERR_WHOLE_EXPORT_ACK =
  'this repairs the whole export; tick the whole-export confirmation to continue';

function mockHex32() {
  let s = '';
  for (let i = 0; i < 32; i++) s += '0123456789abcdef'[Math.floor(Math.random() * 16)];
  return s;
}

function mockApi() {
  let session = null; // {transport, mountPath}

  // --- session log mirror: the backend keeps a 200-line ring (app.go's
  // logCap) and Logs() hands back a copy. The mock grows the same bounded
  // ring as operations run so the Details > Logs view has real lines.
  const MOCK_LOG_CAP = 200;
  const mockLog = ['(mock) app started (mock transport; no backend was contacted)'];
  function mockAddLog(line) {
    mockLog.push(line);
    if (mockLog.length > MOCK_LOG_CAP) mockLog.splice(0, mockLog.length - MOCK_LOG_CAP);
  }

  // --- scan mock: a fake walk with timed progress ticks, cancellable, and a
  // last-report store so lastScan() has something to return after a "restart".
  // Ids mirror the backend: StartScan resolves with {id}, and every progress
  // and done payload carries the launching scan's id. Scan, preview and apply
  // share ONE mockScanSeq, exactly like the backend shares scanSeq, so ids
  // distinguish operations across the whole event stream.
  let mockScan = null; // {id, root, n, total, timer, startedAt, running}
  let lastScanReport = null;
  let mockScanSeq = 0;

  // --- apply mocks: the preview gate (a finished complete-mismatches scan),
  // the pending one-time preview id, and the last persisted apply report.
  let mockGate = null; // {mismatched, scannedAt, root, wholeExport, excludes} while a scan authorizes a preview
  let mockPendingPreview = null; // {id, root, wholeExport, expiresAt} consumed by startApply
  let mockConnectGen = 0; // mirrors the Go connGen an installed session carries
  let mockProof = null; // {gen, dir}; reconnect, disconnect or failure clears it
  // Mirrors the backend's inputRevision (apply.go's InvalidatePreview): raised
  // by invalidatePreview, a new scan, a reconnect and a disconnect. A preview
  // in flight at claim time carries its own number and mints NO id once the
  // counter has moved -- the operator invalidated the handshake it was
  // reporting into.
  let mockPreviewRev = 0;
  let mockPreviewOp = null; // preview in flight {id, root, timer}
  let mockApplyOp = null; // apply in flight {id, root, timer}
  let lastApplyReport = null;

  function mockFinish(verdict) {
    const sc = mockScan;
    sc.running = false;
    clearTimeout(sc.timer);
    const enumerated = verdict === 'cancelled' ? sc.n : sc.total;
    const excluded = Math.floor(enumerated / 42);
    const finishedAt = new Date().toISOString();
    let report;
    if (verdict === 'all match') {
      // Every compared object matched: done, nothing to apply, no gate.
      mockGate = null;
      report = {
        startedAt: sc.startedAt,
        finishedAt,
        elapsedNs: 4e9,
        root: sc.root,
        server: '192.0.2.50',
        export: '/data',
        counts: { enumerated, matched: enumerated - 2, mismatched: 0, noConstraint: 2, unreadableDirs: 0, excluded, symlinks: 1, objectErrors: 0, walkErrors: 0, errors: 0 },
        complete: true,
        verdict: 'all match',
        // One leftover-probe warning on purpose: it must render in the
        // warning style under the GREEN verdict too (design section 6).
        warnings: ['WARNING: probe directory /data/.permissionreset-probe-0f0f may have been left behind by an interrupted probe; inspect the reported path'],
        problems: [],
      };
    } else if (verdict === 'nothing-compared') {
      mockGate = null;
      report = {
        startedAt: sc.startedAt,
        finishedAt,
        elapsedNs: 1e9,
        root: sc.root,
        server: '192.0.2.50',
        export: '/data',
        counts: { enumerated, matched: 0, mismatched: 0, noConstraint: enumerated, unreadableDirs: 0, excluded: 0, symlinks: 0, objectErrors: 0, walkErrors: 0, errors: 0 },
        complete: true,
        verdict: 'nothing-compared',
        warnings: [],
        problems: [],
      };
    } else if (verdict === 'incomplete') {
      // Known mismatches stay visible, but an incomplete run never unlocks
      // Apply (design section 4).
      mockGate = null;
      report = {
        startedAt: sc.startedAt,
        finishedAt,
        elapsedNs: 2e9,
        root: sc.root,
        server: '192.0.2.50',
        export: '/data',
        counts: { enumerated, matched: 4, mismatched: 3, noConstraint: 1, unreadableDirs: 1, excluded, symlinks: 1, objectErrors: 0, walkErrors: 0, errors: 0 },
        complete: false,
        verdict: 'incomplete',
        incomplete: ['could not read /data/ediscovery: permission denied'],
        warnings: [],
        problems: ['MISMATCH: /data/projects/alpha/notes.txt mode=0600 want=0644'],
      };
    } else if (verdict === 'cancelled') {
      mockGate = null;
      report = {
        startedAt: sc.startedAt,
        finishedAt,
        elapsedNs: Math.round((enumerated / sc.total) * 4) * 1e9,
        root: sc.root,
        server: '192.0.2.50',
        export: '/data',
        counts: { enumerated, matched: Math.max(0, enumerated - excluded - 2), mismatched: 0, unreadableDirs: 0, excluded, symlinks: 1, objectErrors: 0, walkErrors: 0, errors: 0 },
        complete: false,
        incomplete: ['cancelled: the scan was interrupted before it finished'],
        verdict: 'cancelled',
        problems: [],
      };
    } else {
      report = {
        startedAt: sc.startedAt,
        finishedAt,
        elapsedNs: 4e9,
        root: sc.root,
        server: '192.0.2.50',
        export: '/data',
        counts: { enumerated, matched: enumerated - 5, mismatched: 3, noConstraint: 2, unreadableDirs: 0, excluded, symlinks: 2, objectErrors: 0, walkErrors: 0, errors: 3 },
        complete: true,
        verdict: 'mismatches',
        problems: [
          'MISMATCH: /data/projects/alpha/notes.txt mode=0600 want=0644',
          'MISMATCH: /data/templates/legacy-smb.dat mode=0777 want=0644',
          'MISMATCH: /data/templates/archive mode=0700 want=0755',
        ],
      };
      // A complete mismatches scan authorizes a preview (apply.go's gate).
      mockGate = {
        mismatched: report.counts.mismatched,
        scannedAt: finishedAt,
        root: sc.root,
        wholeExport: !!sc.whole,
        excludes: (sc.excludes || []).slice(),
      };
    }
    lastScanReport = report;
    mockAddLog('scan: finished with verdict "' + report.verdict + '"');
    fireScanDone({ id: sc.id, report, error: '', saveError: '' });
  }

  function mockScanTick() {
    const sc = mockScan;
    if (!sc || !sc.running) return;
    sc.n += 105;
    if (sc.n >= sc.total) {
      mockFinish(sc.verdict || 'mismatches');
      return;
    }
    fireScanProgress({
      id: sc.id,
      enumerated: sc.n,
      excluded: Math.floor(sc.n / 42),
      symlinks: Math.floor(sc.n / 140),
      errors: 0,
      elapsedMs: Math.round((sc.n / sc.total) * 4000),
    });
    sc.timer = setTimeout(mockScanTick, 450);
  }

  function captureLike(dir, file, verified, withDacl) {
    if (session && session.transport === 'kernel' && (session.mountPath || '').indexOf('41') < 0) {
      return Promise.reject(mountError());
    }
    if (/\/archive$/.test(dir) && /\/readme\.md$/.test(file)) {
      return Promise.reject(reversedError());
    }
    if (verified && /legacy-smb\.dat$/.test(file)) {
      return Promise.reject(replayError());
    }
    if (/\/ediscovery\//.test(dir) && /\/exhibit\.pdf$/.test(file)) {
      return delay(350).then(() => ({
        yaml: mockSaclYaml(!!withDacl),
        dirAces: MOCK_DIR_ACES.slice(),
        fileAces: MOCK_FILE_ACES.slice(),
        dirSacl: MOCK_DIR_SACL.slice(),
        fileSacl: MOCK_FILE_SACL.slice(),
        hasSacl: true,
        keepsDacl: !withDacl,
        notes: withDacl
          ? ['captured 2 audit (U) ACE(s) as sacl: alongside the DACL (--with-dacl); applying this spec replaces every object\'s DACL']
          : ['captured 2 audit (U) ACE(s); the spec keeps each object\'s own DACL and replaces only its SACL'],
        identity: mockIdentity(verified, true),
      }));
    }
    return delay(350).then(() => ({
      yaml: mockYaml(),
      dirAces: MOCK_DIR_ACES.slice(),
      fileAces: MOCK_FILE_ACES.slice(),
      identity: mockIdentity(verified),
    }));
  }

  function mockBusyError() {
    if (mockApplyOp) return ERR_APPLY_RUNNING;
    if (mockPreviewOp) return ERR_PREVIEW_RUNNING;
    if (mockScan && mockScan.running) return ERR_SCAN_RUNNING;
    return null;
  }

  function mockRepairReport(mode, root, candidates, written) {
    const now = new Date().toISOString();
    const preview = mode === 'preview';
    return {
      startedAt: now,
      finishedAt: now,
      elapsedNs: 2e9,
      mode,
      root,
      server: '192.0.2.50',
      export: '/data',
      specSHA256: mockHex32() + mockHex32(),
      counts: {
        enumerated: candidates + 40,
        candidates,
        written,
        alreadyCorrect: preview ? 0 : 40,
        noRule: 2,
        excluded: 10,
        symlinks: 1,
        failed: 0,
        walkErrors: 0,
        unreadableDirs: 0,
        errors: 0,
      },
      complete: true,
      verdict: preview ? 'preview' : 'applied',
      warnings: [],
      problems: [],
      sample: preview
        ? [
            'WOULD: /data/projects/alpha/notes.txt',
            'WOULD: /data/templates/legacy-smb.dat',
            'WOULD: /data/templates/archive',
          ]
        : undefined,
    };
  }

  function mockTreeEntry(objectPath) {
    const slash = objectPath.lastIndexOf('/');
    const parent = slash > 0 ? objectPath.slice(0, slash) : '/';
    const name = objectPath.slice(slash + 1);
    return (MOCK_TREE[parent] || []).find((entry) => entry.name === name);
  }

  function mockCancelActive() {
    if (mockApplyOp) return Promise.reject(new Error('Stop is not available while applying in this version'));
    if (mockPreviewOp) {
      const op = mockPreviewOp;
      mockPreviewOp = null; // the pending done ticks see the gone op and stop
      fireApplyPreviewDone({
        id: op.id,
        report: { mode: 'preview', verdict: '', complete: false, counts: {} },
        error: 'the preview was cancelled before its apply id was issued',
      });
      return Promise.resolve();
    }
    if (!mockScan || !mockScan.running) return Promise.reject(new Error('no scan is running'));
    mockFinish('cancelled');
    return Promise.resolve();
  }

  return {
    capabilities: () =>
      delay(80).then(() => ({
        os: 'darwin',
        kernelTransport: true,
        credentialFromProcess: true,
        version: '0.9.2-mock',
      })),
    sessionStatus: () => Promise.resolve({ connected: !!session, gen: mockConnectGen }),
    connect: (req) => {
      fireBusy('connecting');
      mockProof = null;
      return delay(300).then(() => {
        fireBusy('');
        session = { transport: req.transport, mountPath: req.mountPath };
        // Any reconnect invalidates the preview gate and any issued id: the
        // backend binds both to the connection generation.
        mockGate = null;
        mockPendingPreview = null;
        mockPreviewRev++;
        mockConnectGen++;
        mockAddLog('connect: ' + req.server + ' export ' + req.export + ' transport=' + (req.transport || 'userspace'));
        // Mirrors the Go ConnectResult (review items 13/25): the generation
        // this session installs under, and the effective identity — typed
        // uid/gid with a BLANK auxiliary list means NO extra groups, the
        // same way production words it.
        const uid = Number(req.authUid) || 0;
        const gid = Number(req.authGid) || 0;
        const gids = String(req.authGids || '');
        const aux = gids
          ? gids.split(',').map((x) => x.trim()).filter(Boolean).join(', ')
          : '';
        const identity = aux ? 'uid ' + uid + ', gid ' + gid + ', extra groups ' + aux : 'uid ' + uid + ', gid ' + gid + ', no extra groups';
        const warnings = [];
        if (!aux) {
          warnings.push('WARNING: the auxiliary group list is blank. The credential carries no extra groups; enter the gids the array should see if access depends on one.');
        }
        return { root: '/data', warnings, gen: mockConnectGen, identity };
      });
    },
    exports: () => delay(150).then(() => ({ exports: MOCK_EXPORTS.slice(), supported: true })),
    listDir: (path, limit) => {
      fireBusy('listing');
      return delay(200).then(() => {
        fireBusy('');
        const entries = MOCK_TREE[path] || [];
        const truncated = typeof limit === 'number' && entries.length > limit;
        return { entries: truncated ? entries.slice(0, limit) : entries, truncated };
      });
    },
    // Revision 4: one proof per installed connection, then one read per
    // selection. Every failed proof clears the old record, as the Go binding
    // does; a result whose connection moved while delayed is discarded.
    proveReads: (dir) => {
      mockProof = null;
      if (!session) return Promise.reject(new Error(ERR_NO_SESSION));
      const probeDir = String(dir || '');
      if (probeDir.split('/').some((seg) => /^\s|\s$/.test(seg))) {
        return Promise.reject(new Error(ERR_PADDED_PATH));
      }
      if (probeDir === '/data') {
        return Promise.reject(new Error('path "/data" is the session root "/data"; give a path inside it'));
      }
      const proofEntry = mockTreeEntry(probeDir);
      if (proofEntry && !proofEntry.isDir) {
        return Promise.reject(new Error('probe directory "' + probeDir + '" is not a directory'));
      }
      const sessionAtStart = session;
      const gen = mockConnectGen;
      return delay(200).then(() => {
        if (session !== sessionAtStart || mockConnectGen !== gen) {
          return Promise.reject(new Error(ERR_NO_PROOF));
        }
        mockProof = { gen, dir: probeDir };
        return { probeDir, note: 'Safe reads proven.' };
      });
    },
    readObject: (path) => {
      if (!session || !mockProof || mockProof.gen !== mockConnectGen) {
        return Promise.reject(new Error(ERR_NO_PROOF));
      }
      const proofAtStart = mockProof;
      const objectPath = String(path || '');
      const objectEntry = mockTreeEntry(objectPath);
      const isDir = Object.prototype.hasOwnProperty.call(MOCK_TREE, objectPath);
      const audited = objectPath.indexOf('/ediscovery/') >= 0;
      return delay(120).then(() => {
        if (mockProof !== proofAtStart || mockProof.gen !== mockConnectGen) {
          return Promise.reject(new Error(ERR_NO_PROOF));
        }
        if (objectEntry && objectEntry.isSymlink) {
          throw new Error('object "' + objectPath + '" is a symlink, which is never read');
        }
        return {
          path: objectPath,
          kind: isDir ? 'dir' : 'file',
          mode: isDir ? 0o770 : 0o660,
          dacl: (isDir ? MOCK_DIR_ACES : MOCK_FILE_ACES).slice(),
          sacl: audited ? (isDir ? MOCK_DIR_SACL : MOCK_FILE_SACL).slice() : [],
          owner: { ...(isDir ? MOCK_DIR_OWNER : MOCK_FILE_OWNER) },
        };
      });
    },
    // Build spec: the linear flow's probe-first capture. Mirrors build.go:
    // no probeDir is refused outright, and an audit-carrying exemplar comes
    // back as a Refusal (with the spec still handed back), never a stripped
    // DACL-only spec. (The legacy capture()/verify() mock entries left with
    // their App.Capture and App.Verify bindings — BuildSpec is the only
    // capture path; the captureLike helper stays for buildSpec.)
    buildSpec: (req) => {
      if (!session) return Promise.reject(new Error(ERR_NO_SESSION));
      // Mirrors build.go's exemplar+probe guard: a name padded with
      // whitespace is a different object than its clean form, so it is
      // refused, not read (review round 2, item 4 added the probe).
      const exemplars = [req && req.folder, req && req.file, req && req.probeDir];
      for (const v of exemplars) {
        if (v && String(v).split('/').some((seg) => /^\s|\s$/.test(seg))) {
          return Promise.reject(new Error(ERR_PADDED_PATH));
        }
      }
      if (!req || !String(req.probeDir || '').trim()) return Promise.reject(new Error(ERR_PROBE_REQUIRED));
      // Mirrors session.checkPath (review item 15): the probe cannot sit at
      // the session/export root itself — Capture refuses it with these words.
      if (String(req.probeDir) === '/data') {
        return Promise.reject(new Error('path "/data" is the session root "/data"; give a path inside it'));
      }
      fireBusy('capturing');
      return captureLike(req.folder, req.file, true, false)
        .then((res) => ({
          ...res,
          daclOnly: !res.hasSacl,
          refusal: res.hasSacl ? REFUSAL_SACL_UNSUPPORTED : '',
          dirSacl: res.dirSacl || [],
          fileSacl: res.fileSacl || [],
          // The exemplars' mode bits as the server reported them (app.go
          // CaptureResult DirMode/FileMode): 0770 folders, 0660 files — the
          // Build spec phase-2 panels show these in plain form.
          dirMode: res.dirMode || 0o770,
          fileMode: res.fileMode || 0o660,
          // The exemplars' owner ids as the server reported them (app.go
          // CaptureResult DirOwner/FileOwner): decimal strings, '' for any
          // field that is not 'ok'. The folder answers numerically for both
          // fields; the file's owner is a name (state 'name', uid '') while
          // its group is numeric — the panels show both display states side
          // by side.
          dirOwner: res.dirOwner || MOCK_DIR_OWNER,
          fileOwner: res.fileOwner || MOCK_FILE_OWNER,
        }))
        .finally(() => fireBusy(''));
    },
    saclPlan: () => delay(200).then(() => ({ ...MOCK_PLAN })),
    savePlan: (json, suggestedName) => delay(150).then(() => ({ path: '/Users/mock/specs/' + suggestedName })),
    saveSpec: (yaml, suggestedName) => {
      fireBusy('saving');
      return delay(250).then(() => {
        fireBusy('');
        return { path: '/Users/mock/specs/' + suggestedName };
      });
    },
    chooseScratch: () => delay(150).then(() => ({ path: '/mnt/fb/scratch' })),
    chooseSpec: () =>
      delay(200).then(() => ({ path: '/Users/mock/specs/audit-sacl.yaml', yaml: mockSaclYaml(false) })),
    startScan: (req) => {
      if (!session) return Promise.reject(new Error(ERR_NO_SESSION));
      const busy = mockBusyError();
      if (busy) return Promise.reject(new Error(busy));
      if (!req || !String(req.specYaml || '').trim()) return Promise.reject(new Error('scan needs a spec: capture one in this window or load a spec file'));
      // A new scan supersedes the old gate and any issued preview (apply.go /
      // scan.go clear both in the claim).
      mockGate = null;
      mockPendingPreview = null;
      mockPreviewRev++;
      // req.total and req.mockVerdict are mock-only knobs (the real backend
      // ignores unknown JSON fields) so a scripted drive can finish a scan
      // fast and reach every verdict screen.
      // Mirrors checkScanRoot (review item 14): the whole-export case is the
      // CANONICAL root==export comparison, and it needs its own confirmation
      // — a checkbox can neither create nor excuse it.
      const root = String(req.root || '/data');
      const whole = !!(req.wholeExport) && root === '/data';
      if (root === '/data' && !req.wholeExport) {
        return Promise.reject(new Error('repairing the whole export needs its own confirmation'));
      }
      const total = typeof req.total === 'number' && req.total > 0 ? req.total : 840;
      const knownVerdicts = ['mismatches', 'all match', 'nothing-compared', 'incomplete'];
      const verdict = knownVerdicts.indexOf(req.mockVerdict) >= 0 ? req.mockVerdict : 'mismatches';
      const excludes = (req.excludes || []).map((x) => String(x).trim()).filter(Boolean);
      mockScan = { id: ++mockScanSeq, root, whole, excludes, n: 0, total, verdict, timer: null, startedAt: new Date().toISOString(), running: true };
      mockScan.timer = setTimeout(mockScanTick, 450);
      return Promise.resolve({ id: mockScan.id });
    },
    cancelScan: (id) => {
      // Match CancelScanByID: identity is checked before the operation kind,
      // so a late cancel cannot stop a newer Scan, Preview or Apply.
      const activeID = mockApplyOp ? mockApplyOp.id
        : mockPreviewOp ? mockPreviewOp.id
        : mockScan && mockScan.running ? mockScan.id
        : null;
      if (id !== activeID) return Promise.reject(new Error('that operation already finished'));
      return mockCancelActive();
    },
    // While StartScan/PreviewApply is still outstanding, only the generation
    // current when Stop was pressed may touch the active operation.
    cancelScanForGeneration: (gen) => {
      if (gen !== mockConnectGen) return Promise.reject(new Error('that operation already finished'));
      return mockCancelActive();
    },
    // A deliberately slow restart fetch: the app loads the persisted report
    // while the startup panel is already live, and a scan started or finished
    // during those 900 ms must win (app.js drops this response by generation)
    // -- the exact race a real slow disk or cold config dir produces.
    lastScan: () =>
      delay(900).then(() => (lastScanReport ? { found: true, report: lastScanReport } : { found: false })),
    // Preview: the dry run. Like apply.go, it needs the session and a live
    // gate a complete mismatches scan set; it resolves with the launch id and
    // reports through apply:preview-progress / apply:preview-done.
    previewApply: (req) => {
      if (!session) return Promise.reject(new Error(ERR_NO_SESSION));
      const busy = mockBusyError();
      if (busy) return Promise.reject(new Error(busy));
      if (!mockGate) return Promise.reject(new Error(ERR_NO_PREVIEW_GATE));
      const id = ++mockScanSeq;
      const g = mockGate;
      // The preview walks the gate's frozen root — a subfolder previews the
      // subfolder, never /data (review item 14). whole-export is a property
      // of the frozen root vs the export, decided at the scan, not re-asked.
      const wholeExport = !!g.wholeExport && g.root === '/data';
      const root = g.root;
      const candidates = g.mismatched + 4; // dry run counts already-correct objects too
      mockPreviewOp = { id, root };
      const revAtLaunch = mockPreviewRev; // like runPreview's captured revision
      delay(200).then(() => {
        if (!mockPreviewOp || mockPreviewOp.id !== id) return;
        fireApplyPreviewProgress({ id, enumerated: Math.floor(candidates / 2), excluded: 5, symlinks: 1, errors: 0, elapsedMs: 200 });
      });
      delay(600).then(() => {
        const op = mockPreviewOp;
        if (!op || op.id !== id) return;
        mockPreviewOp = null;
        const stale = revAtLaunch !== mockPreviewRev; // invalidated mid-flight
        let previewId = '';
        let expiresIso = '';
        const frozenExcludes = (g.excludes || []).slice();
        if (!stale) {
          previewId = mockHex32();
          // The id lives until consumed, invalidated by a new scan/reconnect,
          // or expired — like pendingPreview in apply.go, TTL and all
          // (review item 9: the deadline comes from the mint, not the UI).
          const expiresAt = Date.now() + 15 * 60 * 1000;
          mockPendingPreview = { id: previewId, root, wholeExport, expiresAt, excludes: frozenExcludes };
          expiresIso = new Date(expiresAt).toISOString();
        }
        fireApplyPreviewDone({
          id,
          previewId: previewId || undefined,
          report: mockRepairReport('preview', root, candidates, 0),
          differedAtLastScan: stale ? undefined : { mismatched: g.mismatched, at: g.scannedAt },
          expiresAt: expiresIso || undefined,
          excludes: previewId ? frozenExcludes : undefined,
          error: '',
        });
      });
      return Promise.resolve({ id });
    },
    // Drop the outstanding preview id and forbid an in-flight preview from
    // issuing one (the backend's InvalidatePreview; safe any time).
    invalidatePreview: () => {
      mockPreviewRev++;
      mockPendingPreview = null;
      return Promise.resolve();
    },
    // StartApply: both recovery acks first, then the one-time id (consumed on
    // success), then the write, reported through apply:progress / apply:done.
    startApply: (req) => {
      if (!req || !req.ackRecovery || !req.ackCanary) return Promise.reject(new Error(ERR_ACS_REQUIRED));
      if (!session) return Promise.reject(new Error(ERR_NO_SESSION));
      const busy = mockBusyError();
      if (busy) return Promise.reject(new Error(busy));
      const pend = mockPendingPreview;
      if (!req.previewId || !pend || pend.id !== req.previewId) {
        return Promise.reject(new Error(ERR_PREVIEW_INVALID));
      }
      if (Date.now() > pend.expiresAt) {
        return Promise.reject(new Error(ERR_PREVIEW_INVALID)); // expired, like peekPreviewLocked
      }
      if (pend.wholeExport && !req.ackWholeExport) {
        return Promise.reject(new Error(ERR_WHOLE_EXPORT_ACK));
      }
      mockPendingPreview = null; // single use: consumed at claim, like apply.go
      const id = ++mockScanSeq;
      const candidates = mockGate ? mockGate.mismatched + 4 : 7;
      const root = pend.root; // the frozen preview root, never a guessed default
      mockApplyOp = { id, root };
      // Let a human driving ?mock=1 see the close-blocked notice once mid-
      // write, the way main.go's OnBeforeClose emits it for a real refused
      // window close while a writer holds the slot.
      delay(400).then(() => fireCloseBlocked({ id, reason: 'an apply is running; the window stays open until it finishes' }));
      delay(200).then(() => {
        if (!mockApplyOp || mockApplyOp.id !== id) return;
        fireApplyProgress({ id, enumerated: Math.floor(candidates / 2), excluded: 5, symlinks: 1, errors: 0, elapsedMs: 200 });
      });
      delay(600).then(() => {
        const op = mockApplyOp;
        if (!op || op.id !== id) return;
        mockApplyOp = null;
        mockGate = null; // the apply consumed the authorization it was built on
        const report = mockRepairReport('apply', root, candidates, candidates);
        lastApplyReport = report;
        fireApplyDone({ id, report, error: '', saveError: '' });
      });
      return Promise.resolve({ id });
    },
    // The persisted last-apply view after a "restart": always historical, and
    // a historical report never unlocks anything.
    lastApply: () =>
      delay(80).then(() =>
        lastApplyReport
          ? { found: true, historical: true, report: lastApplyReport }
          : { found: false, historical: false }
      ),
    logs: () => delay(60).then(() => mockLog.slice()),
    disconnect: () => {
      if (mockApplyOp) return Promise.reject(new Error('an apply is running; wait for it to finish'));
      if (mockScan && mockScan.running) mockFinish('cancelled');
      mockGate = null;
      mockPendingPreview = null;
      mockPreviewRev++;
      session = null;
      mockProof = null;
      mockAddLog('disconnect: the session was closed');
      return delay(80).then(() => ({}));
    },
    openRunbook: () => {
      // eslint-disable-next-line no-console
      console.log('(mock) would open runbook in browser');
    },
    // mockEmitSessionLost delivers a session:lost payload to the app's
    // listener — the smoke test uses it to prove a STALE generation's teardown
    // (an older session's event landing after a newer Connect) is ignored,
    // and the current generation's is honored (review item 13). Test-only,
    // mock-only: the real transport gets its events from the Wails runtime.
    mockEmitSessionLost: (payload) => {
      fireSessionLost(payload);
      return Promise.resolve();
    },
    mockConnectGen: () => mockConnectGen,
  };
}

export const api = backendReady && !forceMock ? realApi() : forceMock ? mockApi() : unavailableApi();
export const isMock = !(backendReady && !forceMock);
// Non-empty when the production backend was expected but is not reachable:
// app.js turns this into the blocking startup screen (review item 18).
export const backendMissing = !forceMock && !backendReady ? BACKEND_MISSING : '';

export function onSessionLost(cb) {
  sessionLostHandlers.push(cb);
}
export function onBusy(cb) {
  busyHandlers.push(cb);
}
export function onScanProgress(cb) {
  scanProgressHandlers.push(cb);
}
export function onScanDone(cb) {
  scanDoneHandlers.push(cb);
}
export function onApplyPreviewProgress(cb) {
  applyPreviewProgressHandlers.push(cb);
}
export function onApplyPreviewDone(cb) {
  applyPreviewDoneHandlers.push(cb);
}
export function onApplyProgress(cb) {
  applyProgressHandlers.push(cb);
}
export function onApplyDone(cb) {
  applyDoneHandlers.push(cb);
}
export function onCloseBlocked(cb) {
  closeBlockedHandlers.push(cb);
}
