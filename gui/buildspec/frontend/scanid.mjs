// scanid.mjs — the scan-identity guards the frontend shares between the Scan
// and Cancel buttons and the scan events. Pure functions only: no DOM, no
// imports, so `node` can exercise them directly (see frontend_test.go).
//
// The rule they encode: every scan the backend launches carries an id
// (StartScan's return value, echoed in every scan:progress / scan:done
// payload). The frontend tracks the id of the scan it currently shows, and
// anything tagged with a different id belongs to a scan the operator no
// longer has on screen — it must not move the new scan's state.

// scanEventIsCurrent reports whether a scan:progress / scan:done payload may
// update the panel. An untagged payload (a report restored from disk, or an
// older backend build) always may; while no scan is tracked yet (a launch
// still awaiting its reply, or a Disconnect that lets the cancelled scan's
// report land) any event may; otherwise the ids must match.
export function scanEventIsCurrent(currentId, eventId) {
  if (eventId === undefined || eventId === null) return true;
  if (currentId === undefined || currentId === null) return true;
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

// opEventIsCurrent is scanEventIsCurrent for the linear flow's other
// slot-owning operations: preview (apply:preview-progress / apply:preview-
// done) and apply (apply:progress / apply:done) are tagged with their launch
// id exactly like scan events are, and the same drop rule applies — an event
// from an operation the UI no longer tracks must not move the state.
export function opEventIsCurrent(currentId, eventId) {
  return scanEventIsCurrent(currentId, eventId);
}

// opReplyIsCurrent is launchReplyIsCurrent for those same preview/apply
// launches: only the reply of the most recent launch may fill in the tracked
// operation id.
export function opReplyIsCurrent(seqAtLaunch, latestSeq) {
  return launchReplyIsCurrent(seqAtLaunch, latestSeq);
}
