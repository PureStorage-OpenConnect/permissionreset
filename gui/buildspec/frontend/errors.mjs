// errors.mjs — one plain sentence + one suggested action for the engine's real
// error texts, with the raw text always kept for Details
// (docs/design-gui-linear-flow.md section 8: "one plain sentence + one
// suggested action + full text under Details"). Pure: string in, plain object
// out, so `node` can pin every mapping (see frontend_flow_test.go).
//
// The patterns below are matched against the EXACT strings the Go side
// produces (gui/buildspec/{build.go,scan.go,apply.go,app.go},
// internal/repair/guards.go, internal/cmdflags/target.go,
// internal/speccapture/{verify.go,capture.go}, internal/session/session.go,
// internal/nfs41). Match order is specific-before-general. A text nothing
// matches still gets a sentence, an action, and — never dropped — the raw
// string in `details`.

// AUDIT_BYPASS_REMEDY is TO CONFIRM with the engineering owner before this
// ships (design section 8, example 1: "the exact grant wording is TO CONFIRM
// with the engineering owner"). The identity here is the uid/gid the operator
// entered plus the export's server-side settings, so the remedy is a
// server-side grant, not a client permission.
export const START_CANCEL_HEADLINE = 'Stopped before it started.';
export const START_CANCEL_LINE = 'Nothing was changed.';
export const PREVIEW_STOP_HEADLINE = 'Preview stopped.';
export const PREVIEW_STOP_LINE = 'Nothing was changed. Scan again to preview.';

const SCAN_START_CANCEL = 'scan start was cancelled before the scan started';
const PREVIEW_START_CANCEL = 'the preview was cancelled before its apply id was issued';

const START_CANCEL_RESULTS = new Set([
  // scan.go errScanStartCancelled (Scan and Verify preflight).
  SCAN_START_CANCEL,
  // apply.go runPreview's cancelled-before-id result.
  PREVIEW_START_CANCEL,
]);

export function isStartCancellation(rawText) {
  if (rawText === undefined || rawText === null) return false;
  return START_CANCEL_RESULTS.has(String(rawText));
}

const AUDIT_BYPASS_REMEDY =
  'Ask the storage administrator to grant the audit bypass to this identity on the export, then reconnect and run this step again.';

// entries are evaluated top to bottom; first match wins.
const RULES = [
  // browse.go errNoProof — the selected-object panel returns to its initial
  // no-proof state instead of displaying bytes from an ended connection proof.
  {
    name: 'no-safe-read-proof',
    test: /no safe-read proof for this connection/,
    sentence: 'Choose a test folder to show permissions',
    action: 'Select a folder, then choose Use as test folder.',
  },
  // build.go errProbeRequired — probe folder is mandatory in the linear flow.
  {
    name: 'probe-required',
    test: /pick a probe folder/,
    sentence: 'The app needs a probe folder before it can build the spec.',
    action: 'Enter an existing folder on the export where a temporary test folder can be created and removed, then Build spec again.',
  },
  // speccapture verify.go "create probe directory under %q" AND the userspace
  // transport's own refusal (internal/nfs41/client.go: "nfs41: create
  // disposable probe in %s: ...") — design §8.1 stage 1.
  {
    name: 'probe-create-failed',
    test: /create probe (directory|file) under|create disposable probe in/,
    sentence: 'The app could not create its test folder in the probe folder.',
    action: 'Check write permission there, or point the probe at another folder you own.',
  },
  // speccapture ErrVerifyAuditPrivilege — design §8.1 stage 2.
  {
    name: 'audit-bypass-refused',
    test: /lacks the array's audit bypass/,
    sentence: 'The identity you connected as is not allowed to write audit entries on this export.',
    action: AUDIT_BYPASS_REMEDY,
  },
  // speccapture verify.go "the server kept N of ... audit (U) ACEs" and
  // internal/auditproof's ErrAuditNotRetained ("... the array did not retain
  // them") — design §8.1 stage 3: accepted then dropped. Not a "Back to Scan"
  // case.
  {
    name: 'audit-entry-dropped',
    test: /kept \d+ of the .*audit \(U\) ACEs|did not retain them|needs the array's audit bypass/,
    sentence: 'The array accepted the test audit entry and then did not keep it.',
    action: "Check the export's audit settings with your administrator, then reconnect.",
  },
  // speccapture ErrUnprovenRead — no unproven-read fallback in v1.
  {
    name: 'unproven-read',
    test: /needs a proven audit bypass first/,
    sentence: 'The app will not read the examples before it proves it can write audit entries safely.',
    action: 'Enter a probe folder on the Build spec screen, then Build spec again.',
  },
  // session.ErrExpired and app.go's idle-timeout session:lost reason.
  {
    name: 'session-expired',
    test: /expired after idle timeout|^idle timeout$/,
    sentence: 'The connection closed after sitting idle.',
    action: 'Reconnect on the Connect screen; your fields are still filled in.',
  },
  // SessionStatus discovered a detached session whose event never arrived.
  {
    name: 'session-status-disconnected',
    test: /^The session is no longer connected\.$/,
    sentence: 'The session is no longer connected.',
    action: 'Reconnect on the Connect screen; your fields are still filled in.',
  },
  // session.ErrSessionLost ("session: connection to the server was lost") and
  // nfs41 ErrConnClosed — network loss mid-run (design §8.2).
  {
    name: 'connection-lost',
    test: /connection to the server was lost|connection closed|stopped answering/,
    sentence: 'The server stopped answering mid-run.',
    action: 'Reconnect, then run this step again. A finished result is not lost.',
  },
  // nfs41.ErrFlashArrayNotSupported — the product gate the userspace
  // transport hits on a FlashArray File export (design §7 table).
  {
    name: 'flasharray-file-unsupported',
    test: /does not support FlashArray File/,
    sentence: 'This export is a FlashArray File share, which this app cannot work with.',
    action: 'Connect to a regular (FlashBlade) file export instead; this app speaks only to FlashBlade.',
  },
  // Transport dial failures — design §8.3. The raw text carries the OS words
  // (connection refused, no such host, i/o timeout, context deadline
  // exceeded, network is unreachable).
  {
    name: 'server-unreachable',
    test: /connection refused|no such host|network is unreachable|i\/o timeout|context deadline exceeded|dial tcp|timed out/,
    sentence: null, // built from context.server — see plainError
    action: 'Check the address and your network, then try again. If the address is right, the export may be offline.',
  },
  // nfs41 ErrNotPureServer — product gate, refuse at connect (design §7 table).
  {
    name: 'not-flashblade',
    test: /requires a FlashBlade/,
    sentence: 'This server is not a FlashBlade, and this app only works with FlashBlade.',
    action: 'Check the address and connect to a FlashBlade.',
  },
  // scan.go Incomplete reasons — design §8.4. The run is not clean until
  // every directory can be read.
  {
    name: 'unreadable-directory',
    test: /directories could not be read|directory could not be read/,
    sentence: 'One or more directories could not be read, so their contents were not checked.',
    action: 'Confirm you have read access, or exclude them, then Scan again. The run is not clean until every directory can be read.',
  },
  // scan.go nothing-compared warning — design §8.5.
  {
    name: 'nothing-compared',
    test: /No objects were compared|no rule in the spec applied/,
    sentence: 'No object matched a rule, so nothing was checked.',
    action: 'Check that the spec applies to this folder and file type, or that the folder has objects to check, then Scan again.',
  },
  // build.go refusalSaclUnsupported — design §8.7 (a Refusal string, not an
  // error, but the UI renders it through the same block).
  {
    name: 'sacl-refused',
    test: /carry audit entries \(SACL\)|audit \(SACL\) entries/,
    sentence: 'These examples carry audit (SACL) entries, which this flow cannot scan or apply.',
    action: 'Save the spec and use the command line, or choose different exemplars.',
  },
  // apply.go errWholeExportAck, scan.go whole-export refusal,
  // repair guards ErrWholeExportUnconfirmed.
  {
    name: 'whole-export-confirm',
    test: /whole.export confirmation|whole-export repair not confirmed|whole export needs its own confirmation/,
    sentence: 'Repairing the whole export needs its own confirmation.',
    action: 'Tick the whole-export confirmation to continue, or choose a folder inside the export.',
  },
  // app.js launch guard (review round 2, item 1): the exemplar fields moved
  // off the pair the accepted spec was read from; a scan launched on those
  // bytes could re-arm the apply gate from an old spec read.
  {
    name: 'spec-exemplars-stale',
    test: /examples changed since this spec was accepted/,
    sentence: 'The examples changed since this spec was accepted.',
    action: 'Read the examples again on the Build spec screen and use that result.',
  },
  // scan.go/build.go paddedPathMessage == folder.mjs PADDED_PATH_MESSAGE:
  // a name with a space at its start or end is refused, never trimmed.
  {
    name: 'padded-path',
    test: /space at its start or end/,
    sentence: 'A folder name has a space at its start or end. Remove it so the right folder is scanned.',
    action: 'Delete the extra space (or re-choose the folder with Browse) and try again; the app reads paths exactly as typed.',
  },
  // scan.go "choose the folder to repair", repair guards ErrEmptyRoot.
  {
    name: 'no-folder',
    test: /choose the folder to repair|no folder chosen/,
    sentence: 'No folder is chosen to repair.',
    action: 'Enter the folder to repair on the Connect screen, then try again. It is never picked for you.',
  },
  // repair guards ErrSpecNotACL — ACL-only v1 (design section 7).
  {
    name: 'spec-not-acl-only',
    test: /spec is not ACL-only/,
    sentence: 'This app applies ACL rules only, and this spec sets more than that.',
    action: 'Rebuild the spec from DACL exemplars, or save the spec and use the command line.',
  },
  // cmdflags ErrServerRootExport and scan.go's GUI sentence — the shared root
  // guard (the GUI refuses what the CLI refuses).
  {
    name: 'server-root',
    test: /entire server root export|repair the server itself/,
    sentence: 'That folder is the server itself, not a folder inside an export.',
    action: 'Choose a folder under an export.',
  },
  // cmdflags ErrTargetNotAbsolute and scan.go's GUI sentence.
  {
    name: 'folder-not-absolute',
    test: /absolute server-side path/,
    sentence: 'The folder must be an absolute server-side path.',
    action: 'Enter a full path that starts with /, like /export/projects.',
  },
  // apply.go errPreviewInvalid — the single answer for any unusable id.
  {
    name: 'preview-invalid',
    test: /this preview is no longer valid/,
    sentence: 'This preview is no longer valid.',
    action: 'Run the preview again, then confirm from the new preview.',
  },
  // apply.go errApplyLockBusy — the cross-process writer lock. Before the
  // general apply-running rule: this one names the other process.
  {
    name: 'apply-other-process',
    test: /another permissionreset apply is running/,
    sentence: 'Another apply is already running on this machine.',
    action: 'Wait for it to finish, then try again.',
  },
  // apply.go errNoPreviewGate.
  {
    name: 'scan-first',
    test: /scan first: only a complete scan/,
    sentence: 'No finished scan has authorized an apply yet.',
    action: 'Go back to Scan and run a scan that checks the whole folder.',
  },
  // apply.go errGateStale.
  {
    name: 'gate-stale',
    test: /connection changed after the scan/,
    sentence: 'The connection changed after the scan.',
    action: 'Scan again before previewing.',
  },
  // apply.go errAcksRequired — the recovery gate.
  {
    name: 'acks-required',
    test: /confirm both acknowledgements/,
    sentence: 'Both confirmations are needed before applying.',
    action: 'Tick the recovery-point box and the canary box on the confirm screen.',
  },
  // scan.go errStopNotDuringApply — no bounded stop yet (design section 7).
  {
    name: 'stop-not-available',
    test: /Stop is not available while applying/,
    sentence: 'Stop is not available while applying in this version.',
    action: 'Wait for the apply to finish. Already-written changes are not rolled back.',
  },
  // errApplyRunning + apply.go's busy text + main.go's close-blocked text —
  // one truth: the write cannot be interrupted, so session traffic waits.
  {
    name: 'apply-running',
    test: /an apply is (already )?running|apply is running; the window/,
    sentence: 'An apply is running and cannot be stopped in this version.',
    action: 'Wait for the apply to finish. Connect, disconnect and window close stay blocked until it does.',
  },
  // apply.go busyErrLocked preview text.
  {
    name: 'preview-running',
    test: /preview is already running/,
    sentence: 'A preview is already running.',
    action: 'Wait for it, or cancel it.',
  },
  // scan.go errScanRunning / errNoScanRunning / errScanFinishing.
  {
    name: 'scan-running',
    test: /scan is already running/,
    sentence: 'A scan is already running.',
    action: 'Wait for it, or cancel it.',
  },
  {
    name: 'scan-not-running',
    test: /no scan is running|scan is already finishing/,
    sentence: 'There is no scan to stop.',
    action: 'If a scan just finished, read its result.',
  },
  // scan.go StartScan kernel-transport refusal.
  {
    name: 'userspace-only',
    test: /needs the userspace transport/,
    sentence: 'This step needs the direct (userspace) connection.',
    action: 'Reconnect with the userspace transport, then try again.',
  },
  // scan.go launchScan spec check.
  {
    name: 'scan-needs-spec',
    test: /scan needs a spec/,
    sentence: 'The scan has no spec to check against.',
    action: 'Build the spec on the Build spec screen, then Scan.',
  },
  // scan.go launchScan generation race.
  {
    name: 'connection-changed-starting',
    test: /connection changed while the scan was starting/,
    sentence: 'The connection changed while the scan was starting.',
    action: 'Connect again, then scan again.',
  },
  // app.go errNoSession.
  {
    name: 'no-session',
    test: /no active session/,
    sentence: 'You are not connected.',
    action: 'Reconnect on the Connect screen, then try again.',
  },
  // app.go SaveSpec overwrite refusal.
  {
    name: 'no-overwrite',
    test: /refusing to overwrite existing file|never overwrites/,
    sentence: 'That file already exists, and this app never overwrites files.',
    action: 'Choose a different name or location for the file.',
  },
];

// StartScan's StatDir preflight has three operator-correctable failures that
// would otherwise fall through to the generic sentence. These rules run only
// for that launch reply: the same raw text from another operation stays generic.
const VERIFY_FOLDER_ACTION = 'Make the folder available and readable again, then run Verify again.';

const FOLDER_CHECK_RULES = [
  {
    test: /^The folder [\s\S]+ does not exist on the server\.$/,
    sentence: 'That folder does not exist on the server.',
    action: 'Check the path or choose an existing folder with Browse, then Scan again.',
  },
  {
    test: /^[\s\S]+ is not a folder\.$/,
    sentence: 'That path is a file or a link, not a folder.',
    action: 'Choose a folder with Browse, or enter a folder path, then Scan again.',
  },
  {
    test: /^(?:resolve )?directory [\s\S]*: NFS4ERR_NOTDIR \(20\)(?:: nfs41: an earlier attempt of this request may have executed on the server)?$/,
    sentence: 'That path is a file or a link, not a folder.',
    action: 'Choose a folder with Browse, or enter a folder path, then Scan again.',
  },
  {
    test: /^(?:resolve )?directory [\s\S]*: NFS4ERR_ACCESS \(13\)(?:: nfs41: an earlier attempt of this request may have executed on the server)?$/,
    sentence: 'You do not have permission to read that folder.',
    action: 'Choose a folder you can read, or ask the storage administrator for read access, then Scan again.',
  },
];

const GENERIC_SENTENCE = 'Something went wrong.';
const GENERIC_ACTION = 'Try again; open Details for the full message.';

// isAuditProofFailure identifies capture failures that invalidate a successful
// browse proof, including the backend reporting that it already revoked that
// proof. Other capture errors leave the existing proof state alone.
export function isAuditProofFailure(err) {
  const raw = err && err.message !== undefined ? err.message : err;
  const text = raw === undefined || raw === null ? '' : String(raw);
  return /lacks the array's audit bypass|did not retain them|no safe-read proof for this connection/.test(text);
}

// plainError turns a raw Go error text into what the screen shows:
//   {sentence, action, details}
// context is optional and may carry {server}; the unreachable-server sentence
// names the server the operator typed. details is ALWAYS the raw text (empty
// string when there was none) — the full message must survive to Details.
export function plainError(rawText, context) {
  const raw = rawText === undefined || rawText === null ? '' : String(rawText);
  const base = { sentence: GENERIC_SENTENCE, action: GENERIC_ACTION, details: raw };
  if (!raw) return base;
  // Only the two full start-cancellation results get this wording. Any suffix
  // (for example a later permission failure) remains an ordinary error.
  if (raw === PREVIEW_START_CANCEL) return { sentence: PREVIEW_STOP_HEADLINE, action: PREVIEW_STOP_LINE, details: raw };
  if (isStartCancellation(raw)) return { sentence: START_CANCEL_HEADLINE, action: START_CANCEL_LINE, details: raw };
  if (context && context.folderCheck) {
    for (const rule of FOLDER_CHECK_RULES) {
      if (rule.test.test(raw)) return { sentence: rule.sentence, action: context.verify ? VERIFY_FOLDER_ACTION : rule.action, details: raw };
    }
  }
  for (const rule of RULES) {
    if (!rule.test.test(raw)) continue;
    let sentence = rule.sentence;
    if (sentence === null) {
      // server-unreachable: "server.example did not answer." with the typed
      // address when the caller has one (design §8.3).
      const server = context && context.server ? String(context.server) : '';
      sentence = (server ? server : 'The server') + ' did not answer.';
    }
    return { sentence, action: rule.action, details: raw };
  }
  return base;
}
