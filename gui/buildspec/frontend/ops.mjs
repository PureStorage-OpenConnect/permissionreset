// ops.mjs — one owner for every frontend asynchronous operation.
//
// No DOM and no imports. The controller owns API calls and rendering; this
// module owns identity, generation, buffering and settlement. A live event is
// never accepted by a null/undefined id wildcard. Early tagged events wait for
// their launch reply, then replay once in arrival order.

export const OP_SLOTS = ['scan', 'preview', 'apply', 'capture', 'exports', 'history', 'save'];

function idleSlot() {
  return {
    phase: 'idle',
    token: 0,
    gen: 0,
    inputRev: 0,
    backendId: null,
    buffer: [],
    cancelling: false,
    error: '',
    result: null,
    mode: null,
  };
}

export function createOps() {
  const slots = {};
  for (const name of OP_SLOTS) slots[name] = idleSlot();
  return { gen: 0, latestToken: 0, slots };
}

export function opSlot(ops, name) {
  return ops.slots[name];
}

// begin replaces any older launch in this slot. Its late replies and buffered
// events cannot settle the replacement because the new token owns the slot.
export function beginOp(ops, name, ctx = {}) {
  const previous = ops.slots[name];
  if (previous && (previous.phase === 'running' || previous.phase === 'unknown')) {
    previous.phase = 'canceled';
    previous.buffer = [];
    previous.cancelling = false;
  }
  const token = ++ops.latestToken;
  ops.slots[name] = {
    ...idleSlot(),
    phase: 'running',
    token,
    gen: ctx.gen === undefined ? ops.gen : ctx.gen,
    inputRev: ctx.inputRev || 0,
    mode: ctx.mode || null,
  };
  return token;
}

// launchReply binds the backend id. Replies for replaced tokens are ignored.
// An unknown Apply may still bind its own launch; a definite rejection settles
// failed instead of preserving an impossible writer.
export function launchReply(ops, name, token, reply) {
  const slot = ops.slots[name];
  const unknownApply = name === 'apply' && slot && slot.phase === 'unknown';
  if (!slot || slot.token !== token || (slot.phase !== 'running' && !unknownApply)) {
    return { accepted: false, events: [] };
  }
  const failed = reply instanceof Error || (reply && reply.error);
  if (failed) {
    slot.phase = 'failed';
    slot.error = reply instanceof Error ? reply.message : String(reply.error);
    slot.buffer = [];
    slot.cancelling = false;
    return { accepted: true, events: [] };
  }
  const id = reply && typeof reply === 'object' ? reply.id : reply;
  if (id === undefined || id === null) {
    slot.phase = 'failed';
    slot.error = 'operation launch returned no id';
    slot.buffer = [];
    return { accepted: true, events: [] };
  }
  slot.backendId = id;
  const events = slot.buffer.filter((event) => event && event.id === id);
  slot.buffer = [];
  return { accepted: true, events };
}

// event returns accept, buffer or drop. Apply's unknown state is the sole
// exception to running-only delivery: its already-issued id may report the
// outcome of a write after transport loss. The controller sends only Done to
// this path, never progress.
export function opEvent(ops, name, event) {
  const slot = ops.slots[name];
  if (!slot || !event || event.id === undefined || event.id === null) return 'drop';
  const live = slot.phase === 'running' || (name === 'apply' && slot.phase === 'unknown');
  if (!live) return 'drop';
  if (slot.backendId !== null) return event.id === slot.backendId ? 'accept' : 'drop';
  if (!slot.buffer.some((buffered) => buffered === event)) slot.buffer.push(event);
  return 'buffer';
}

// settle stores an API result or terminal event under its owner token. Terminal
// phase changes make every later event for this operation drop.
export function settleOp(ops, name, token, phase, payload = null) {
  const slot = ops.slots[name];
  if (!slot || slot.token !== token) return false;
  if (slot.phase !== 'running' && !(name === 'apply' && slot.phase === 'unknown')) return false;
  slot.phase = phase;
  slot.result = payload;
  slot.error = payload && payload.error ? String(payload.error) : '';
  slot.buffer = [];
  slot.cancelling = false;
  return true;
}

export function beginCancel(ops, name, token) {
  const slot = ops.slots[name];
  if (!slot || slot.token !== token || slot.phase !== 'running' || slot.cancelling) return false;
  slot.cancelling = true;
  return true;
}

export function finishCancel(ops, name, token) {
  const slot = ops.slots[name];
  if (!slot || slot.token !== token || slot.phase !== 'running') return false;
  slot.cancelling = false;
  return true;
}

// retireOp cancels one slot without advancing the connection generation.
export function retireOp(ops, name, reason = '') {
  const slot = ops.slots[name];
  if (!slot) return;
  if (slot.phase === 'running') {
    slot.phase = 'canceled';
    slot.error = reason;
  }
  slot.buffer = [];
  slot.cancelling = false;
}

// retireAll detaches every ordinary operation. A running Apply becomes unknown
// and keeps its id: transport loss does not prove the writer stopped.
export function retireAll(ops, reason = '') {
  ops.gen++;
  for (const name of OP_SLOTS) {
    const slot = ops.slots[name];
    if (name === 'apply' && slot.phase === 'running') {
      slot.phase = 'unknown';
      slot.error = reason;
      // A launch still awaiting its id keeps early tagged events. Its own
      // successful reply may bind that id later and replay them once.
      slot.cancelling = false;
      continue;
    }
    if (slot.phase === 'running') {
      slot.phase = 'canceled';
      slot.error = reason;
    }
    slot.buffer = [];
    slot.cancelling = false;
  }
}

// connectionEstablished is the fence after which an unknown Apply and every
// other old-generation record become discarded history, never live authority.
export function connectionEstablished(ops) {
  ops.gen++;
  for (const name of OP_SLOTS) ops.slots[name] = idleSlot();
}

// restoreHistory is deliberately separate from opEvent: persisted reports have
// no live backend id and never pass through the live-event wildcard.
export function restoreHistory(ops, name, token, report) {
  return settleOp(ops, name, token, 'done', { historical: true, report });
}
