// flow.mjs — the linear flow's state machine (docs/design-gui-linear-flow.md
// section 4). Pure data in, pure data out: no DOM, no window, no imports, so
// `node` can exercise every transition rule (see frontend_flow_test.go).
//
// The rules encoded here, stated once so the reducers stay honest:
//   - Scan is locked until a spec is built.
//   - Apply UNLOCKS only when the last live scan verdict is "mismatches" and
//     the scan was complete. All-match means done with nothing to apply;
//     nothing-compared means review the scope; incomplete or cancelled means
//     scan again and NEVER unlocks Apply. A historical (loaded) report can
//     never unlock Apply either.
//   - Verify unlocks only after a live apply finished.
//   - Connect's target is {server, export} only (design section 13.1): the
//     folder to repair and the whole-export flag are SCAN input. Changing
//     the spec or the folder invalidates scan, preview, apply and verify; a
//     folder edit clears neither the spec nor the session. Every successful
//     Connect, same or different target, clears from step 1 and lands at Build.
//   - A completed apply locks Build: the applied spec's bytes are frozen for
//     this Verify.
//   - Back never clears a result. Leaving the confirm screen drops the pending
//     preview id only. Redo of scan/preview never repeats a write.
//
// Events mirror the backend's lifecycle: scanDone/previewDone/applyDone fire
// when the respective done event lands; scanStarted/previewStarted/
// applyStarted fire when the operator launches that step, so the state
// invalidates at the same moment the backend does.

export const STEPS = [
  { key: 'connect', label: 'Connect' },
  { key: 'build', label: 'Build spec' },
  { key: 'scan', label: 'Scan' },
  { key: 'apply', label: 'Apply' },
  { key: 'verify', label: 'Verify' },
];

const STEP_KEYS = STEPS.map((s) => s.key);

const KNOWN_EVENTS = new Set([
  'connected',
  'disconnected',
  'sessionLost',
  'specBuilt',
  'specChanged',
  'scopeChanged',
  'folderChanged',
  'scanStarted',
  'scanDone',
  'previewStarted',
  'previewDone',
  'previewInvalidated',
  'applyStarted',
  'applyFailed',
  'applyDone',
  'newSpec',
  'verifyDone',
  'back',
  'redo',
  'enter',
]);

// initialFlow is the machine before anything has happened: on Connect, every
// later step locked.
export function initialFlow() {
  return {
    current: 'connect', // the step on screen
    connected: false,
    target: null, // {server, export} — the connection only; folder/wholeExport are scan input (section 13.1)
    spec: null, // {specYaml, specDigest, changed, exemplar: {dir, file} | null}
    scan: null, // {report, historical} — null until a scan report exists
    scanAuthorized: false, // true only while a LIVE complete mismatches scan (or a drift Verify) authorizes an apply
    preview: null, // {previewId, report, differedAtLastScan, excludes, expiresAt} while a backend id is live
    previewReport: null, // the last preview's report, for display after the id dies
    applyRunning: false,
    apply: null, // {report, historical}; disconnected unknown Apply also settles here as history
    applyFinished: false, // a LIVE apply finished (unlocks Verify, locks Build)
    verify: null, // {report, historical}
    buildLocked: false, // a completed apply froze the spec for this Verify
  };
}

// scanAuthorizes is the flow's one unlock test: complete mismatches only. An
// incomplete or cancelled run that lists known mismatches still fails it —
// known differences stay visible without unlocking Apply (section 4).
function scanAuthorizes(report) {
  return !!report && report.verdict === 'mismatches' && report.complete === true;
}

// clearedDownstream drops every result that an upstream change invalidated:
// scan, preview, apply and verify. It also releases the Build lock, since the
// apply result that justified it is gone.
function clearedDownstream(state) {
  return {
    ...state,
    scan: null,
    scanAuthorized: false,
    preview: null,
    previewReport: null,
    applyRunning: false,
    apply: null,
    applyFinished: false,
    verify: null,
    buildLocked: false,
  };
}

// canEnter answers "may the operator be on this step right now". Apply stays
// enterable after a finished apply so the operator can read the apply result
// screen; the WRITE action is canPreview below, which only the live scan
// authorization opens.
export function canEnter(state, step) {
  const s = state || initialFlow();
  switch (step) {
    case 'connect':
      return true;
    case 'build':
      return !!s.connected && !s.buildLocked;
    case 'scan':
      return !!s.connected && !!s.spec;
    case 'apply':
      return (s.connected === true && (s.scanAuthorized === true || s.applyFinished === true || s.applyRunning === true)) ||
        s.applyRunning === true || (!s.connected && !!(s.apply && s.apply.historical));
    case 'verify':
      return !!s.connected && s.applyFinished === true;
    default:
      return false;
  }
}

// stepLockReason supplies the step bar's one plain lock sentence. Availability
// still comes only from canEnter; this helper words the condition that failed,
// without introducing a second navigation rule set.
export function stepLockReason(state, step) {
  const s = state || initialFlow();
  if (canEnter(s, step)) return '';
  switch (step) {
    case 'build':
      if (!s.connected) return 'Connect before building a spec.';
      return 'Finish Verify before changing the applied spec.';
    case 'scan':
      if (!s.connected) return 'Connect before scanning.';
      return 'Build a spec before Scan.';
    case 'apply':
      if (!s.connected) return 'Connect before opening Apply.';
      return 'Complete a Scan with differences before Apply.';
    case 'verify':
      if (!s.connected) return 'Connect before Verify.';
      return 'Finish Apply before Verify.';
    default:
      return 'This step is not available.';
  }
}

// canPreview gates the apply step's primary action (the dry run that mints the
// one-time id). It, not canEnter, is what the design's "Apply unlocked only
// when the last scan verdict is mismatches AND complete" governs.
export function canPreview(state) {
  const s = state || initialFlow();
  return !!s.connected && s.scanAuthorized === true && s.applyRunning !== true;
}

// clamp pulls `current` back to the deepest step still enterable — the state
// machine's equivalent of "if the screen you were on got invalidated, show the
// closest one that still makes sense". Connect is always enterable, so this
// terminates.
function clamp(state) {
  let i = STEP_KEYS.indexOf(state.current);
  if (i < 0) i = 0;
  while (i > 0 && !canEnter(state, STEP_KEYS[i])) i--;
  if (STEP_KEYS[i] === state.current) return state;
  return { ...state, current: STEP_KEYS[i] };
}

// reduce applies one event and returns the new state. It never mutates the
// input. Unknown events return the state unchanged, so a stray event can never
// silently advance or invalidate anything.
export function reduce(state, event) {
  const s = state || initialFlow();
  if (!event || typeof event.type !== 'string' || !KNOWN_EVENTS.has(event.type)) return s;
  const ev = event;
  switch (ev.type) {
    case 'connected': {
      // The event carries server and export only (design section 13.1):
      // Connect asks for no folder, and the folder to repair belongs to the
      // scan, not to the connection.
      const target = {
        server: ev.server === undefined ? null : ev.server,
        export: ev.export === undefined ? null : ev.export,
      };
      // Every successful connection is a new generation. No report, accepted
      // spec, example proof or write authorization crosses that fence, even
      // when server/export strings are unchanged.
      const fresh = { ...initialFlow(), connected: true, target };
      fresh.current = 'build';
      return fresh;
    }
    case 'disconnected':
    case 'sessionLost':
      // No finished result is lost; the session, the pending preview and the
      // scan's apply authorization are.
      return clamp({ ...s, connected: false, preview: null, scanAuthorized: false });
    case 'specBuilt': {
      // The event may carry the exemplar pair (folder/file) the bytes were
      // READ FROM. Downstream authorization asks whether the fields still
      // name that pair (review round 2, item 1): a spec whose examples have
      // moved is contradicted, and a fresh read + "Use this spec" is what
      // restamps it.
      const exemplar =
        ev.exemplar && typeof ev.exemplar === 'object'
          ? { dir: String(ev.exemplar.dir || ''), file: String(ev.exemplar.file || '') }
          : null;
      const spec = {
        specYaml: ev.specYaml === undefined ? '' : String(ev.specYaml),
        specDigest: ev.specDigest === undefined ? null : ev.specDigest,
        changed: false,
        exemplar,
      };
      return clamp({ ...clearedDownstream(s), spec });
    }
    case 'specChanged': {
      // Edited (or about to rebuild) the spec: every downstream result —
      // scan, preview, apply, verify — described bytes this spec no longer is.
      const spec = s.spec ? { ...s.spec, changed: true } : s.spec;
      return clamp({ ...clearedDownstream(s), spec });
    }
    case 'scopeChanged': {
      // The scan SCOPE moved under a finished result: excludes edited, or an
      // export edit on Connect. The scan that authorized an apply walked a
      // different tree than the form now names, so its authorization and any
      // preview minted from it are void (design section 4's invalidation
      // rules; review item 1). The spec survives — this event is about the
      // tree, not the rules.
      return clamp({ ...clearedDownstream(s) });
    }
    case 'folderChanged': {
      // The folder to repair (or its whole-export flag) moved on the SCAN
      // screen (design section 13.1). The scan input is not part of the
      // connection target, so nothing is stored here: the edit invalidates
      // scan, preview, apply and verify, and clears NEITHER the spec NOR the
      // session — the operator keeps the spec and the live session and just
      // scans the new folder.
      return clamp({ ...clearedDownstream(s) });
    }
    case 'scanStarted':
      // A new scan supersedes the gate and any issued preview the moment it
      // claims the slot (scan.go clears both in launchScan).
      return { ...s, scanAuthorized: false, preview: null };
    case 'scanDone': {
      if (ev.historical) {
        // A persisted report is history, never authorization (section 4).
        return clamp({ ...s, scan: { report: ev.report === undefined ? null : ev.report, historical: true } });
      }
      return clamp({
        ...s,
        scan: { report: ev.report === undefined ? null : ev.report, historical: false },
        scanAuthorized: scanAuthorizes(ev.report),
        preview: null,
        previewReport: null,
        // A live scan's result screen IS the scan step.
        current: 'scan',
      });
    }
    case 'previewStarted':
      return { ...s, preview: null };
    case 'previewDone': {
      // An unusable preview (previewId '' — the backend issues no id for an
      // errored or incomplete dry run) leaves nothing to confirm with. The
      // usable branch keeps the backend's frozen scope (root/export/server
      // ride in the report; excludes arrive as their own frozen list) and the
      // backend's own expiry instant: the Confirm screen renders the scope
      // from THIS record, never from the editable form, and its countdown is
      // the deadline the mint said, not a client re-derivation.
      return clamp({
        ...s,
        previewReport: ev.report === undefined ? null : ev.report,
        preview: ev.previewId
          ? {
              previewId: ev.previewId,
              report: ev.report === undefined ? null : ev.report,
              differedAtLastScan: ev.differedAtLastScan === undefined ? null : ev.differedAtLastScan,
              excludes: Array.isArray(ev.excludes) ? ev.excludes.slice() : [],
              expiresAt: ev.expiresAt || '',
            }
          : null,
      });
    }
    case 'previewInvalidated':
      // Expiry or backend invalidation: the id dies, the report stays viewable.
      return { ...s, preview: null };
    case 'applyStarted':
      return { ...s, applyRunning: true, preview: null, verify: null };
    case 'applyFailed': {
      // A StartApply the BACKEND refused (lock contention, expiry, stale id):
      // no write ever launched, so the running flag and the machine-wide
      // "an apply is running" story must die with the refusal — the operator
      // is routed back to Preview to redo the handshake (review item 10).
      return { ...s, applyRunning: false };
    }
    case 'applyDone': {
      // The apply consumed the authorization it was built on: the scan gate
      // is gone (a second Apply needs a fresh scan and preview), the applied
      // spec's bytes are frozen for this Verify (a live apply locks Build; a
      // loaded historical apply locks nothing).
      const historical = !!ev.historical;
      return clamp({
        ...s,
        applyRunning: false,
        scan: historical ? s.scan : s.scan ? { ...s.scan, outdated: true } : s.scan,
        apply: { report: ev.report === undefined ? null : ev.report, historical },
        applyFinished: !historical,
        buildLocked: !historical,
        scanAuthorized: false,
        preview: null,
        current: STEP_KEYS.indexOf(s.current) >= 0 ? s.current : 'apply',
      });
    }
    case 'newSpec':
      return { ...clearedDownstream(s), spec: null, current: 'build' };
    case 'verifyDone': {
      const next = { ...s, verify: { report: ev.report === undefined ? null : ev.report, historical: !!ev.historical } };
      if (!ev.historical) {
        // Verify IS a scan after the write: drift (complete mismatches) opens
        // a NEW preview-and-confirm cycle; a clean verify closes it. A loaded
        // historical verify stays out of the way: viewable, not navigable by
        // force, and never an unlock.
        next.scanAuthorized = scanAuthorizes(ev.report);
        next.current = 'verify';
      }
      return clamp(next);
    }
    case 'back': {
      if (!STEP_KEYS.includes(ev.to) || !canEnter(s, ev.to)) return s;
      // Back never clears a result. Leaving Apply drops only the pending
      // preview id ("Back from confirm" invalidates it; re-entering previews
      // again, which is a read, never a write).
      const dropPreview = s.current === 'apply' && ev.to !== 'apply';
      return { ...s, current: ev.to, preview: dropPreview ? null : s.preview };
    }
    case 'redo': {
      switch (s.current) {
        case 'build':
          if (!canEnter(s, 'build')) return s;
          return clamp({ ...clearedDownstream(s), spec: null });
        case 'scan':
          if (!canEnter(s, 'scan')) return s;
          return { ...s, scanAuthorized: false, preview: null };
        case 'apply':
          // Redo on Apply re-runs the PREVIEW (a read). It never repeats a
          // write: an apply already in flight redoes nothing.
          if (s.applyRunning || !canEnter(s, 'apply') || !canPreview(s)) return s;
          return { ...s, preview: null };
        case 'verify':
          if (!canEnter(s, 'verify')) return s;
          return { ...s, verify: null };
        default:
          return s;
      }
    }
    case 'enter': {
      if (!STEP_KEYS.includes(ev.step) || !canEnter(s, ev.step)) return s;
      return { ...s, current: ev.step };
    }
    default:
      return s;
  }
}

// isDone is the completed-check per step, for stepStatus.
function isDone(s, key) {
  switch (key) {
    case 'connect':
      return !!s.connected;
    case 'build':
      return !!s.spec;
    case 'scan':
      return !!s.scan;
    case 'apply':
      return !!s.apply;
    case 'verify':
      return !!s.verify;
    default:
      return false;
  }
}

// stepStatus derives the step indicator. Precedence: locked > current > done >
// available. A done step that got locked (Build after a completed apply) reads
// locked — the lock is the fact the operator needs.
export function stepStatus(state) {
  const s = state || initialFlow();
  const out = {};
  for (const { key, label } of STEPS) {
    let status;
    if (!canEnter(s, key)) status = 'locked';
    else if (s.current === key) status = 'current';
    else if (isDone(s, key)) status = 'done';
    else status = 'available';
    out[key] = { key, label, status };
  }
  return out;
}
