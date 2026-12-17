// scanid.mjs — the scan-identity guards the frontend shares between the
// Cancel button and the scan events. Pure functions only: no DOM, no imports,
// so `node` can exercise them directly (see frontend_test.go).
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
