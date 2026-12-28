package main

import (
	"fmt"
	"testing"
)

func TestReconnectRejectsOldProofSettlement(t *testing.T) {
	for _, mode := range []string{"success", "rejection"} {
		t.Run(mode, func(t *testing.T) {
			body := fmt.Sprintf(`
await bootReady();
await connectFlow();
holdApi('proveReads');
input('test-folder', '/data/scratch');
click('set-test-folder');
click('back', { step: 'connect' });
await connectFlow();
input('test-folder', '/data/projects');
click('set-test-folder');
// Rule: proof attempt and read sequence survive reconnect; both settlement
// paths also check connection generation. Old proof 1 cannot settle proof 1
// of the new connection merely because the numeric attempt matches.
if (%q === 'success') {
  await replyApi(apiCalls('proveReads')[0], { probeDir: '/data/scratch', note: 'Safe reads proven.' });
} else {
  await rejectApi(apiCalls('proveReads')[0], 'old proof failed');
}
lacks('old settlement does not pass the pending new proof', 'Safe reads proven');
lacks('old proof failure is not shown', 'old proof failed');
lacks('old proof directory does not return', '<code>/data/scratch</code>');
await replyApi(apiCalls('proveReads')[1], { probeDir: '/data/projects', note: 'Safe reads proven.' });
has('new proof success is accepted', 'Safe reads proven');
has('new proof owns its directory', '<code>/data/projects</code>');
`, mode)
			runScheduledDriver(t, "reconnect_old_proof_"+mode+".mjs", "", body)
		})
	}
}

func TestReconnectRejectsOldReadSettlement(t *testing.T) {
	for _, mode := range []string{"success", "rejection"} {
		t.Run(mode, func(t *testing.T) {
			body := fmt.Sprintf(`
await bootReady();
await connectFlow();
input('test-folder', '/data/scratch');
click('set-test-folder');
await advance(200);
await flushWails();
holdApi('readObject');
click('tree-toggle', { path: '/data/templates' });
await advance(200);
await flushWails();
click('tree-select', { path: '/data/templates/file.txt', isdir: '0' });
click('back', { step: 'connect' });
await connectFlow();
input('test-folder', '/data/scratch');
click('set-test-folder');
await advance(200);
await flushWails();
click('tree-toggle', { path: '/data/templates' });
await advance(200);
await flushWails();
click('tree-select', { path: '/data/templates/file.txt', isdir: '0' });
const view = (gid) => ({
  path: '/data/templates/file.txt', kind: 'file', mode: 0o660,
  dacl: ['A:g:GROUP@:rncy'], sacl: [],
  owner: { uid: '', gid, uidState: 'name', gidState: 'ok' },
});
await replyApi(apiCalls('readObject')[1], view('101'));
has('new read populated the panel', 'Group id: 101');
has('new proof is live', 'Safe reads proven');
// Rule: old ReadObject success cannot overwrite the new panel; old failure
// cannot end the new proof. Generation checks precede both reducer calls.
if (%q === 'success') {
  await replyApi(apiCalls('readObject')[0], view('999'));
} else {
  await rejectApi(apiCalls('readObject')[0], 'no safe-read proof for this connection: choose a test folder');
}
has('new read survives old settlement', 'Group id: 101');
lacks('old read never replaces the panel', 'Group id: 999');
has('old read failure never ends the new proof', 'Safe reads proven');
`, mode)
			runScheduledDriver(t, "reconnect_old_read_"+mode+".mjs", "", body)
		})
	}
}

func TestStartNewSpecClearsExamplesKeepsProof(t *testing.T) {
	runScheduledDriver(t, "start_new_spec_clears_examples_keeps_proof.mjs", "", `
await bootReady();
await fullApplyJourney();
let invalidations = 0;
m.api.invalidatePreview = () => { invalidations++; return Promise.resolve(); };
// Rule: Start a new spec keeps the connection-level safe-read proof, but drops
// every example mark/view, staged/accepted capture and proof-dependent cache.
click('new-spec');
assertScreen('new spec returns to Build', 'Build the spec');
has('proof remains for this connection', 'Safe reads proven');
lacks('folder example mark cleared', 'Folder example');
lacks('file example mark cleared', 'File example');
lacks('old object view cleared', 'Owner id: 1000');
has('new examples are required', 'data-action="use-spec" disabled');
eq('new spec invalidates the old preview at Go', invalidations, 1);
`)
}
