// apply-gate-ui.mjs — the confirm screen's enable logic. Pure: booleans and
// the preview id in, {canApply, reasons[]} out (see frontend_flow_test.go).
//
// The Apply button lights only when EVERY one of these holds:
//   - the backend issued a preview id (previewId non-empty) — a checkbox
//     enables the button, but only the backend-issued id authorizes the write
//     (design section 7);
//   - that preview has not expired (previewExpired false — the UI tracks the
//     TTL and flips this; the backend refuses anyway);
//   - both recovery acknowledgements are ticked: a verified recovery point,
//     and a canary run and checked from a client (design section 7's recovery
//     gate — this app cannot undo writes);
//   - when the preview's root is the export root, its OWN extra
//     acknowledgement (whole-export consent, design section 12 Q1).
//
// The backend re-checks all of this (apply.go StartApply); this module only
// decides what the button may look like. Acknowledgements are FRESH per
// preview: they reset whenever the preview id changes — see ackKey and
// acksFor.

// ackKey names the acknowledgement bucket for one preview id. The confirm
// screen stores its ticks under this key; a new preview id is a new key, so
// the old ticks do not carry over.
export function ackKey(previewId) {
  return String(previewId === undefined || previewId === null ? '' : previewId);
}

// emptyAcks is the unticked state the confirm screen starts from.
export function emptyAcks() {
  return { ackRecovery: false, ackCanary: false, ackWholeExport: false };
}

// acksFor returns the stored ticks only while they belong to the current
// preview id; a different (or empty) id yields fresh unticked boxes. This is
// the pure half of "acknowledgement resets when previewId changes".
export function acksFor(stored, previewId) {
  const key = ackKey(previewId);
  if (key === '' || !stored || stored.key !== key) return emptyAcks();
  return {
    ackRecovery: !!stored.ackRecovery,
    ackCanary: !!stored.ackCanary,
    ackWholeExport: !!stored.ackWholeExport,
  };
}

// confirmState derives the button state and the reasons it is disabled, in
// screen order: no id, expired, recovery, canary, whole-export.
export function confirmState(input) {
  const o = input || {};
  const previewId = o.previewId === undefined || o.previewId === null ? '' : String(o.previewId);
  const reasons = [];
  if (previewId === '') {
    reasons.push('Run the preview first: applying needs a preview id this app issued.');
  } else if (o.previewExpired) {
    reasons.push('This preview expired. Run the preview again.');
  }
  if (!o.ackRecovery) {
    reasons.push('Tick the recovery-point box: this app cannot undo writes.');
  }
  if (!o.ackCanary) {
    reasons.push('Tick the canary box: run a canary subtree and check it from a client.');
  }
  if (o.wholeExportRoot && !o.ackWholeExport) {
    reasons.push('This repairs the whole export. Tick the whole-export box too.');
  }
  return { canApply: reasons.length === 0, reasons };
}
