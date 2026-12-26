package main

import "testing"

func TestRound5FourthH1OldGenerationStopCannotCancelNewScan(t *testing.T) {
	round5ScheduledDriver(t, "round5_fourth_h1_generation_stop.mjs", `
await bootReady();
await buildToScan();
holdApi('startScan');
holdApi('cancelScanForGeneration');
click('start-scan');
const oldGen = m.api.mockConnectGen();
click('cancel-scan');
eq('pre-id Stop binds the old connection generation', apiCalls('cancelScanForGeneration').length, 1);
eq('generation argument came from the old Connect', apiCalls('cancelScanForGeneration')[0].args, [oldGen]);
click('disconnect');
await advance(80);
await flushWails();
await buildToScan();
click('start-scan');
eq('new generation launched Scan 2', apiCalls('startScan').length, 2);
await replyApi(apiCalls('startScan')[1], { id: 92 });
const oldStop = apiCalls('cancelScanForGeneration')[0];
let staleError = '';
try { await oldStop.original(...oldStop.args); } catch (e) { staleError = e.message; }
eq('mock backend refuses the stale generation', staleError, 'that operation already finished');
oldStop.resolve({});
await drain();
assertScreen('queued old-generation Stop cannot cancel Scan 2', 'Scanning /data/projects');
`)
}

func TestRound5FourthM2ConnectFlightGuardsAndCommitReset(t *testing.T) {
	round5ScheduledDriver(t, "round5_fourth_m2_connect_commit.mjs", `
await bootReady();
await buildToScan();
holdApi('startScan');
holdApi('cancelScan');
holdApi('cancelLegacyScan');
holdApi('cancelScanForGeneration');
click('start-scan');
await replyApi(apiCalls('startScan')[0], { id: 91 });
click('enter-connect');
holdApi('connect');
click('connect');
click('enter-build');
await proveAndMark();
await acceptSpec();
input('f-folder', '/data/projects');
directAction('start-scan');
await drain();
directAction('cancel-scan');
eq('Stop is refused while replacement Connect is in flight', apiCalls('cancelScan').length + apiCalls('cancelLegacyScan').length + apiCalls('cancelScanForGeneration').length, 0);
has('Stop refusal names Connect', 'Wait for Connect to finish.');
await replyApi(apiCalls('connect')[0], { root: '/data', warnings: [], gen: m.api.mockConnectGen() + 1, identity: 'uid 1000, gid 1000, no extra groups' });
await advance(200);
await flushWails();
await proveAndMark();
await acceptSpec();
input('f-folder', '/data/projects');
click('start-scan');
eq('committed new generation is not blocked by an old Stop', apiCalls('startScan').length, 2);
`)
}

func TestRound5FourthM3DisconnectKeepsGenerationFloor(t *testing.T) {
	round5ScheduledDriver(t, "round5_fourth_m3_generation_floor.mjs", `
await bootReady();
await connectFlow();
click('disconnect');
await advance(80);
await flushWails();
holdApi('connect');
click('connect');
await drain();
queueWails('session:lost', { reason: 'connection to the server was lost', gen: 1 });
await flushWails();
await replyApi(apiCalls('connect')[0], { root: '/data', warnings: [], gen: m.api.mockConnectGen() + 1, identity: 'uid 1000, gid 1000, no extra groups' });
assertScreen('late loss for detached generation cannot cancel reconnect', 'Build the spec');
has('replacement connection is installed', 'data-action="disconnect"');
`)
}

func TestRound5FourthM4StatusProbeOwnedByGeneration(t *testing.T) {
	round5ScheduledDriver(t, "round5_fourth_m4_probe_owner.mjs", `
await bootReady();
await connectFlow();
holdApi('sessionStatus');
window.handlers = {};
window.cap = {};
window.__parent = docRoot;
fire(window, { type: 'focus' });
eq('old generation has one held status probe', apiCalls('sessionStatus').length, 1);
click('disconnect');
await advance(80);
await flushWails();
await connectFlow();
fire(window, { type: 'focus' });
eq('new generation starts its own probe despite old held probe', apiCalls('sessionStatus').length, 2);
await replyApi(apiCalls('sessionStatus')[0], { connected: false, gen: 1 });
assertScreen('stale old reply cannot disconnect new session', 'Build the spec');
await replyApi(apiCalls('sessionStatus')[1], { connected: true, gen: m.api.mockConnectGen() });
assertScreen('owning live reply leaves new session connected', 'Build the spec');
`)
}
