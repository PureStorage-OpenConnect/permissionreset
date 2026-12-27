package main

import "testing"

func TestRound5FifthH1RefusedConnectKeepsStopAndFloorOwnership(t *testing.T) {
	round5ScheduledDriver(t, "round5_fifth_h1_refused_connect.mjs", `
await bootReady();
await buildToScan();
holdApi('startScan');
holdApi('cancelScanForGeneration');
click('start-scan');
const oldGen = m.api.mockConnectGen();
click('cancel-scan');
click('enter-connect');
holdApi('connect');
input('f-gids', '1,2');
click('connect');
await drain();
await rejectApi(apiCalls('connect')[0], '--auth-gids: each entry must be a non-negative number');
click('dismiss-error');
click('enter-build');
await proveAndMark();
click('use-spec');
await advance(350);
await flushWails();
input('f-folder', '/data/projects');
directAction('start-scan');
eq('refused Connect leaves old Stop gating Scan 2', apiCalls('startScan').length, 1);
has('preserved Stop gate still explains the refusal', 'Wait for Stop to finish.');
eq('refused Connect does not advance generation floor', globalThis.__sessionGenFloor(), 0);
const oldStop = apiCalls('cancelScanForGeneration')[0];
try { await oldStop.original(...oldStop.args); } catch (e) { ok('old pre-id Stop can only name an old finished operation', e.message === 'no scan is running' || e.message === 'that operation already finished'); }
oldStop.resolve({});
await drain();
await flushWails();
queueWails('scan:done', scanReport(1, '/data/projects', 'mismatches'));
await flushWails();
await replyApi(apiCalls('startScan')[0], { id: 1 });
await flushWails();
click('start-scan');
eq('settled old Stop releases Scan 2 on the same generation', apiCalls('startScan').length, 2);
await replyApi(apiCalls('startScan')[1], { id: 2 });
queueWails('session:lost', { reason: 'connection to the server was lost', gen: oldGen });
await flushWails();
assertScreen('live generation loss is not suppressed by refused Connect', 'Connect to your FlashBlade');
`)
}

func TestRound5FifthH1NormalizesInvisibleCredentialCharacters(t *testing.T) {
	round5ScheduledDriver(t, "round5_fifth_h1_normalized_identity.mjs", `
await bootReady();
input('f-server', 'fb.example');
input('f-export', '/data');
input('f-uid', '\ufeff1000');
input('f-gid', '\u200b1000');
input('f-gids', '1,\ufeff2');
holdApi('connect');
directAction('connect');
await drain();
eq('invisible characters do not prevent the normalized request', apiCalls('connect').length, 1);
const req = apiCalls('connect')[0].args[0];
eq('uid normalized', req.authUid, 1000);
eq('gid normalized', req.authGid, 1000);
eq('auxiliary gids normalized before Go parses them', req.authGids, '1,2');
`)
}

func TestRound5FifthM1ConnectBuffersMatchingGenerationLoss(t *testing.T) {
	round5ScheduledDriver(t, "round5_fifth_m1_loss_during_connect.mjs", `
await bootReady();
await connectFlow();
click('enter-connect');
holdApi('connect');
click('connect');
await drain();
const nextGen = m.api.mockConnectGen() + 1;
queueWails('session:lost', { reason: 'other generation must be discarded', gen: nextGen + 10 });
queueWails('session:lost', { reason: 'connection to the server was lost', gen: nextGen });
await flushWails();
eq('two losses wait while Connect reply is outstanding', globalThis.__pendingSessionLossCount(), 2);
await replyApi(apiCalls('connect')[0], { root: '/data', warnings: [], gen: nextGen, identity: 'uid 1000, gid 1000, no extra groups' });
assertScreen('loss matching committed generation detaches immediately', 'Connect to your FlashBlade');
eq('every buffered nonmatching loss was discarded', globalThis.__pendingSessionLossCount(), 0);
`)
}

func TestRound5FifthM3ProbeRecordsRetireAtTransitions(t *testing.T) {
	t.Run("connect commit", func(t *testing.T) {
		round5ScheduledDriver(t, "round5_fifth_m3_probe_commit.mjs", `
await bootReady();
await connectFlow();
holdApi('sessionStatus');
window.handlers = {};
window.cap = {};
window.__parent = docRoot;
fire(window, { type: 'focus' });
fire(window, { type: 'focus' });
click('enter-connect');
holdApi('connect');
click('connect');
await drain();
await replyApi(apiCalls('sessionStatus')[0], { connected: true, gen: 1 });
eq('queued old record exists before commit', globalThis.__sessionProbeCount(), 1);
await replyApi(apiCalls('connect')[0], { root: '/data', warnings: [], gen: 2, identity: 'uid 1000, gid 1000, no extra groups' });
eq('Connect commit retires every old probe record', globalThis.__sessionProbeCount(), 0);
`)
	})
	t.Run("disconnect then late reply", func(t *testing.T) {
		round5ScheduledDriver(t, "round5_fifth_m3_probe_disconnect.mjs", `
await bootReady();
await connectFlow();
holdApi('sessionStatus');
window.handlers = {};
window.cap = {};
window.__parent = docRoot;
fire(window, { type: 'focus' });
click('disconnect');
await advance(80);
await flushWails();
eq('Disconnect retires records without waiting for their replies', globalThis.__sessionProbeCount(), 0);
await replyApi(apiCalls('sessionStatus')[0], { connected: false, gen: 1 });
await connectFlow();
fire(window, { type: 'focus' });
eq('late reply left no record that blocks the next probe', apiCalls('sessionStatus').length, 2);
eq('new live session owns one current probe', globalThis.__sessionProbeCount(), 1);
await replyApi(apiCalls('sessionStatus')[1], { connected: true, gen: m.api.mockConnectGen() });
eq('owning reply leaves current session connected', globalThis.__sessionProbeCount(), 0);
`)
	})
}
