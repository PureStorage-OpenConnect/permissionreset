// scanid.mjs — the scan-identity guards the frontend shares between the Scan
// and Cancel buttons and the scan events. Pure functions only: no DOM, no
// imports, so `node` can exercise them directly (see frontend_test.go).
//
// The rule they encode: every scan the backend launches carries an id
// (StartScan's return value, echoed in every scan:progress / scan:done
// payload). The frontend tracks the id of the scan it currently shows, and
// anything tagged with a different id belongs to a scan the operator no
// longer has on screen — it must not move the new scan's state.

// scanEventIsCurrent is the legacy pure helper kept for external unit users.
// Live events now require two concrete matching ids. app.js uses ops.mjs for
// launch buffering and generation ownership; restored history never uses this
// live-event path.
export function scanEventIsCurrent(currentId, eventId) {
  if (eventId === undefined || eventId === null) return false;
  if (currentId === undefined || currentId === null) return false;
  return currentId === eventId;
}

// cancelReplyIsCurrent reports whether a settled CancelScan call may still
// touch the cancelling state: only while the UI tracks exactly the scan id
// the cancel was clicked for. The click flips "cancelling" on immediately;
// the reply, which can arrive up to the backend's full 30s drain timeout
// later, must never disable Cancel on a scan the operator started meanwhile.
export function cancelReplyIsCurrent(idAtClick, currentId) {
  return idAtClick === currentId;
}

// launchReplyIsCurrent reports whether a settled StartScan reply may still fill
// in the tracked scan id. A scan id alone cannot answer that: a launch whose
// own scan:done was already delivered carries an id the panel would still
// match, and applying it after a newer launch overwrites the newer scan's id,
// so the panel drops that scan's completion and stays on "Scanning...". Each
// launch therefore captures a monotonic sequence number, and only the reply of
// the most recent launch applies.
export function launchReplyIsCurrent(seqAtLaunch, latestSeq) {
  return seqAtLaunch === latestSeq;
}

// opEventIsCurrent is the legacy Preview/Apply form of the strict scan helper.
// It has the same concrete-id rule; app.js uses ops.mjs for these operations.
export function opEventIsCurrent(currentId, eventId) {
  return scanEventIsCurrent(currentId, eventId);
}

// opReplyIsCurrent is launchReplyIsCurrent for those same preview/apply
// launches: only the reply of the most recent launch may fill in the tracked
// operation id.
export function opReplyIsCurrent(seqAtLaunch, latestSeq) {
  return launchReplyIsCurrent(seqAtLaunch, latestSeq);
}
