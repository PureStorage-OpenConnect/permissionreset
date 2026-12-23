package main

import (
	"fmt"
	"testing"
)

func TestFrontendOpsModule(t *testing.T) {
	url := frontendModuleURL(t, "ops.mjs")
	driver := fmt.Sprintf(`
import {
  createOps, beginOp, launchReply, opEvent, settleOp,
  beginCancel, finishCancel, retireAll, connectionEstablished, opSlot,
} from %q;
let failed = 0;
function ok(name, condition) {
  if (condition) console.log('ok   ' + name);
  else { failed++; console.error('FAIL ' + name); }
}
function propertyOk(name, condition) {
  if (!condition) ok(name, false);
}
function terminal(ops, token, event) {
  const decision = opEvent(ops, 'scan', event);
  if (decision === 'accept') settleOp(ops, 'scan', token, 'done', event);
  return decision;
}

// Early tagged completion is buffered before the id exists, replayed once,
// then sealed by its terminal settlement.
{
  const ops = createOps();
  const token = beginOp(ops, 'scan', { inputRev: 4, mode: 'scan' });
  const early = { id: 91, report: { verdict: 'mismatches' } };
  ok('early Done is buffered', terminal(ops, token, early) === 'buffer');
  ok('launch accepts its owner', launchReply(ops, 'scan', token, { id: 91 }).accepted);
  const replay = launchReply;
  // Use a fresh operation to inspect the buffered list returned by the launch.
  const second = beginOp(ops, 'scan');
  const done = { id: 92 };
  opEvent(ops, 'scan', done);
  const launched = launchReply(ops, 'scan', second, { id: 92 });
  ok('buffered Done returned exactly once', launched.events.length === 1 && launched.events[0] === done);
  for (const event of launched.events) {
    ok('replayed Done accepted', opEvent(ops, 'scan', event) === 'accept');
    settleOp(ops, 'scan', second, 'done', event);
  }
  ok('duplicate terminal dropped after settlement', opEvent(ops, 'scan', done) === 'drop');
  ok('buffer is empty after reconciliation', opSlot(ops, 'scan').buffer.length === 0);
  ok('replay helper reference remains live', replay === launchReply && token === 1);
}
{
  const ops = createOps();
  const token = beginOp(ops, 'scan');
  ok('untagged live completion dropped', opEvent(ops, 'scan', { report: {} }) === 'drop');
  launchReply(ops, 'scan', token, { id: 8 });
  ok('wrong tagged completion dropped', opEvent(ops, 'scan', { id: 7 }) === 'drop');
  const replacement = beginOp(ops, 'scan');
  ok('old launch reply dropped after replacement', !launchReply(ops, 'scan', token, { id: 8 }).accepted);
  ok('old terminal never accepted after replacement', opEvent(ops, 'scan', { id: 8 }) !== 'accept');
  launchReply(ops, 'scan', replacement, { id: 9 });
  retireAll(ops, 'test detach');
  ok('terminal dropped after retire', opEvent(ops, 'scan', { id: 9 }) === 'drop');
}
{
  const ops = createOps();
  const scan = beginOp(ops, 'scan');
  const preview = beginOp(ops, 'preview');
  ok('scan cancel starts independently', beginCancel(ops, 'scan', scan));
  ok('preview cancel starts independently', beginCancel(ops, 'preview', preview));
  const newer = beginOp(ops, 'preview');
  ok('stale preview cancel reply dropped', !finishCancel(ops, 'preview', preview));
  ok('new preview cancelling flag untouched', !opSlot(ops, 'preview').cancelling);
  ok('current scan cancel reply accepted', finishCancel(ops, 'scan', scan));
  ok('new preview token current', opSlot(ops, 'preview').token === newer);
}
{
  const ops = createOps();
  const apply = beginOp(ops, 'apply');
  launchReply(ops, 'apply', apply, { id: 33 });
  retireAll(ops, 'connection lost');
  ok('running Apply becomes unknown', opSlot(ops, 'apply').phase === 'unknown');
  ok('unknown Apply keeps backend id', opSlot(ops, 'apply').backendId === 33);
  ok('its Done remains acceptable', opEvent(ops, 'apply', { id: 33 }) === 'accept');
  ok('unknown Apply settles as history', settleOp(ops, 'apply', apply, 'done', { historical: true }));
  connectionEstablished(ops);
  ok('new connection discards old Apply', opSlot(ops, 'apply').phase === 'idle' && opSlot(ops, 'apply').backendId === null);
  ok('old Apply Done dropped in new connection', opEvent(ops, 'apply', { id: 33 }) === 'drop');
}

// Deterministic property-style event orders. No accepted terminal may occur
// after replace/retire, and no operation may accept two terminal events.
let propertyTerminalsGenerated = 0;
let propertyTerminalsAccepted = 0;
let propertyReplayAccepted = 0;
for (let seed = 1; seed <= 500; seed++) {
  let random = seed;
  const rnd = (n) => { random = (random * 1664525 + 1013904223) >>> 0; return Math.floor((random / 4294967296) * n); };
  const ops = createOps();
  const terminalCounts = new Map();
  const retired = new Set();
  let token = 0, id = 0, launched = false;
  const accept = (event) => {
    if (!event.terminal) return;
    propertyTerminalsAccepted++;
    terminalCounts.set(token, (terminalCounts.get(token) || 0) + 1);
    propertyOk('property: at most one terminal per op seed ' + seed, terminalCounts.get(token) === 1);
    propertyOk('property: no terminal after retire seed ' + seed, !retired.has(token));
    settleOp(ops, 'scan', token, 'done', event);
  };
  for (let step = 0; step < 80; step++) {
    const action = rnd(6);
    if (action === 0 || !token) {
      if (token) retired.add(token);
      token = beginOp(ops, 'scan', { inputRev: step });
      id = token + 1000;
      launched = false;
    } else if (action === 1) {
      const event = { id: rnd(4) === 0 ? id - 1 : id, terminal: rnd(2) === 0 };
      if (event.terminal) propertyTerminalsGenerated++;
      const decision = opEvent(ops, 'scan', event);
      if (decision === 'accept') accept(event);
    } else if (action === 2 && !launched) {
      const result = launchReply(ops, 'scan', token, { id });
      launched = result.accepted;
      let replaySealed = false;
      for (const event of result.events) {
        const decision = opEvent(ops, 'scan', event);
        if (replaySealed) {
          propertyOk('property: replay after terminal is dropped seed ' + seed, decision === 'drop');
          continue;
        }
        propertyOk('property: buffered event accepted once seed ' + seed, decision === 'accept');
        if (decision === 'accept') {
          propertyReplayAccepted++;
          accept(event);
          if (event.terminal) replaySealed = true;
        }
      }
      propertyOk('property: launch buffer drained seed ' + seed, opSlot(ops, 'scan').buffer.length === 0);
    } else if (action === 3) {
      retired.add(token);
      retireAll(ops, 'property detach');
    } else if (action === 4) {
      const decision = opEvent(ops, 'scan', { id: id - 1, terminal: true });
      propertyOk('property: replaced id never accepted seed ' + seed, decision !== 'accept');
    } else {
      const decision = opEvent(ops, 'scan', { terminal: true });
      propertyOk('property: untagged live event never accepted seed ' + seed, decision === 'drop');
    }
  }
}
ok('property generated terminals: ' + propertyTerminalsGenerated, propertyTerminalsGenerated >= 100);
ok('property accepted terminals: ' + propertyTerminalsAccepted, propertyTerminalsAccepted >= 20);
ok('property replayed buffered events: ' + propertyReplayAccepted, propertyReplayAccepted >= 1);
if (failed) process.exit(1);
console.log('OPS OK');
`, url)
	runNodeDriver(t, "ops_module.mjs", driver)
}
