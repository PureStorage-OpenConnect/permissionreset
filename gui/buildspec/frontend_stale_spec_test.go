package main

import (
	"fmt"
	"testing"
)

// TestFrontendChangedExampleReadRetiresAcceptedSpec follows the complete
// operator path: accept a capture, enter Scan, go Back to Build, read a marked
// file again, then try to scan. Every permission field must retire the old
// acceptance instead of shipping the YAML captured before the fresh read.
func TestFrontendChangedExampleReadRetiresAcceptedSpec(t *testing.T) {
	cases := []struct {
		name   string
		mutate string
	}{
		{name: "dacl", mutate: `fresh.dacl = ['A::99999:w'];`},
		{name: "sacl", mutate: `fresh.sacl = ['U::EVERYONE@:w'];`},
		{name: "mode", mutate: `fresh.mode = 0o600;`},
		{name: "owner", mutate: `fresh.owner = { ...fresh.owner, gid: '202' };`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`
await connectJourney();
await markExamplesJourney();
const realBuild = m.api.buildSpec;
let acceptedYaml = '';
m.api.buildSpec = (req) => realBuild(req).then((b) => { acceptedYaml = b.yaml; return b; });
click('use-spec');
await waitForHtml('Folder to repair', 'original capture accepted');
click('back', { step: 'build' });
await waitForHtml('Continue to Scan', 'accepted spec offers Continue');
const fresh = {
  path: '/data/templates/file.txt', kind: 'file', mode: 0o660,
  dacl: [
    'A::OWNER@:rwaTcCoy', 'A:g:GROUP@:rncy',
    'A:g:storage-admins@testdrive.local:rncy', 'A::10010:rwaTcCoy', 'D::EVERYONE@:waDdo',
  ],
  sacl: [],
  owner: { uid: '', gid: '101', uidState: 'name', gidState: 'ok' },
};
%s
m.api.readObject = (path) => path === fresh.path ? Promise.resolve(fresh) : Promise.reject(new Error('unexpected path ' + path));
click('tree-select', { path: fresh.path, isdir: '0' });
await sleep(40);
has('changed read explains that capture is required again', 'The examples changed since this spec was accepted');
ok('changed read removes Continue to Scan', !findControl(main, 'continue-scan'));
const scans = [];
m.api.startScan = (req) => { scans.push(req); return Promise.resolve({ id: 4321 }); };
const continueButton = findControl(main, 'continue-scan');
if (continueButton && !continueButton.disabled) {
  click('continue-scan');
  await waitForHtml('Folder to repair', 'old Continue enters Scan');
  input('f-folder', '/data/projects');
  click('start-scan');
} else {
  input('f-folder', '/data/projects');
  const step = {
    dataset: { action: 'to-step', step: 'scan' }, disabled: false, __parent: main,
    closest(sel) { return sel === '[data-action]' ? this : null; },
  };
  fire(step, { type: 'click' });
}
await sleep(40);
if (scans.length) eq('observed launch ships the old accepted YAML', scans[0].specYaml, acceptedYaml);
eq('changed example read blocks Scan', scans.length, 0);
`, tc.mutate)
			runReviewDriver(t, "changed_example_read_"+tc.name+".mjs", body)
		})
	}
}

// TestFrontendIdenticalExampleReadKeepsAcceptedSpec is the negative control:
// an unchanged re-read is not an edit and the accepted bytes remain usable.
func TestFrontendIdenticalExampleReadKeepsAcceptedSpec(t *testing.T) {
	runReviewDriver(t, "identical_example_read_keeps_spec.mjs", `
await connectJourney();
await markExamplesJourney();
const realBuild = m.api.buildSpec;
let acceptedYaml = '';
m.api.buildSpec = (req) => realBuild(req).then((b) => { acceptedYaml = b.yaml; return b; });
click('use-spec');
await waitForHtml('Folder to repair', 'original capture accepted');
click('back', { step: 'build' });
await waitForHtml('Continue to Scan', 'accepted spec offers Continue');
const fresh = {
  path: '/data/templates/file.txt', kind: 'file', mode: 0o660,
  dacl: [
    'A::OWNER@:rwaTcCoy', 'A:g:GROUP@:rncy',
    'A:g:storage-admins@testdrive.local:rncy', 'A::10010:rwaTcCoy', 'D::EVERYONE@:waDdo',
  ],
  sacl: [],
  owner: { uid: '', gid: '101', uidState: 'name', gidState: 'ok' },
};
m.api.readObject = (path) => path === fresh.path ? Promise.resolve(fresh) : Promise.reject(new Error('unexpected path ' + path));
click('tree-select', { path: fresh.path, isdir: '0' });
await sleep(40);
lacks('identical read does not claim the examples changed', 'The examples changed since this spec was accepted');
const scans = [];
m.api.startScan = (req) => { scans.push(req); return Promise.resolve({ id: 4321 }); };
click('continue-scan');
await waitForHtml('Folder to repair', 'identical read preserves Continue');
input('f-folder', '/data/projects');
click('start-scan');
await sleep(40);
eq('identical read permits one Scan', scans.length, 1);
eq('identical read keeps the accepted YAML', scans[0].specYaml, acceptedYaml);
`)
}

// TestFrontendChangedReadDropsStagedCapture covers the other half of the
// stale-spec path. A changed capture is awaiting its deliberate second click;
// a subsequent differing read must drop it and require a fresh BuildSpec call.
func TestFrontendChangedReadDropsStagedCapture(t *testing.T) {
	runReviewDriver(t, "changed_read_drops_staged_capture.mjs", `
await connectJourney();
await markExamplesJourney();
const realBuild = m.api.buildSpec;
let builds = 0;
let stagedYaml = '';
let freshYaml = '';
const fresh = {
  path: '/data/templates/file.txt', kind: 'file', mode: 0o640,
  dacl: ['A::99999:w'], sacl: [],
  owner: { uid: '', gid: '101', uidState: 'name', gidState: 'ok' },
};
m.api.buildSpec = (req) => realBuild(req).then((b) => {
  builds++;
  if (builds === 1) {
    stagedYaml = b.yaml;
    return { ...b, fileMode: 0o600 };
  }
  freshYaml = b.yaml + '# fresh capture\\n';
  return {
    ...b, yaml: freshYaml, fileAces: fresh.dacl, fileMode: fresh.mode,
    fileSacl: fresh.sacl, fileOwner: fresh.owner,
  };
});
click('use-spec');
await waitForHtml('These permissions changed since you viewed them.', 'changed capture staged');
m.api.readObject = (path) => path === fresh.path ? Promise.resolve(fresh) : Promise.reject(new Error('unexpected path ' + path));
click('tree-select', { path: fresh.path, isdir: '0' });
await sleep(40);
click('use-spec');
await waitForHtml('Folder to repair', 'second click settles');
eq('differing read forces a fresh capture instead of consuming staged YAML', builds, 2);
const scans = [];
m.api.startScan = (req) => { scans.push(req); return Promise.resolve({ id: 4321 }); };
input('f-folder', '/data/projects');
click('start-scan');
await sleep(40);
eq('fresh read permits the newly captured spec', scans.length, 1);
if (builds === 1) eq('observed second click ships the old staged YAML', scans[0].specYaml, stagedYaml);
eq('second click accepts only the fresh YAML', scans[0].specYaml, freshYaml);
`)
}

// TestFrontendStaleSpecRefusesEveryDownstreamLaunch exercises the delegated
// actions directly so rendered button state cannot hide a missing launch guard.
func TestFrontendStaleSpecRefusesEveryDownstreamLaunch(t *testing.T) {
	runReviewDriver(t, "stale_spec_refuses_every_launch.mjs", `
await connectJourney();
await markExamplesJourney();
click('use-spec');
await waitForHtml('Folder to repair', 'original capture accepted');
click('back', { step: 'build' });
await waitForHtml('Continue to Scan', 'accepted spec offers Continue');
const fresh = {
  path: '/data/templates/file.txt', kind: 'file', mode: 0o600,
  dacl: [
    'A::OWNER@:rwaTcCoy', 'A:g:GROUP@:rncy',
    'A:g:storage-admins@testdrive.local:rncy', 'A::10010:rwaTcCoy', 'D::EVERYONE@:waDdo',
  ],
  sacl: [],
  owner: { uid: '', gid: '101', uidState: 'name', gidState: 'ok' },
};
m.api.readObject = () => Promise.resolve(fresh);
click('tree-select', { path: fresh.path, isdir: '0' });
await sleep(40);
const calls = [];
m.api.startScan = (req) => { calls.push(['scan', req]); return Promise.resolve({ id: 1 }); };
m.api.previewApply = (req) => { calls.push(['preview', req]); return Promise.resolve({ id: 2 }); };
m.api.startApply = (req) => { calls.push(['apply', req]); return Promise.resolve({ id: 3 }); };
function action(action, extra) {
  const control = {
    dataset: Object.assign({ action }, extra || {}), disabled: false, __parent: main,
    closest(sel) { return sel === '[data-action]' ? this : null; },
  };
  fire(control, { type: 'click' });
}
action('preview');
has('Preview refuses with the stale-spec sentence', 'The examples changed since this spec was accepted');
action('apply-now');
has('Apply refuses with the stale-spec sentence', 'The examples changed since this spec was accepted');
action('start-verify');
has('Verify refuses with the stale-spec sentence', 'The examples changed since this spec was accepted');
action('to-step', { step: 'scan' });
has('Scan refuses with the stale-spec sentence', 'The examples changed since this spec was accepted');
eq('no stale downstream launch reaches the API', calls.map((c) => c[0]), []);
`)
}

// TestFrontendChangedReadDiscardsPendingCapture covers a fresh read landing
// after Use This Spec launched but before BuildSpec replied. The read changes
// the input revision and build sequence, so that reply cannot stage later.
func TestFrontendChangedReadDiscardsPendingCapture(t *testing.T) {
	runReviewDriver(t, "changed_read_discards_pending_capture.mjs", `
await connectJourney();
await markExamplesJourney();
const realBuild = m.api.buildSpec;
click('use-spec');
await waitForHtml('Folder to repair', 'original capture accepted');
click('back', { step: 'build' });
await waitForHtml('Continue to Scan', 'accepted spec offers Continue');
const fresh = {
  path: '/data/templates/file.txt', kind: 'file', mode: 0o600,
  dacl: [
    'A::OWNER@:rwaTcCoy', 'A:g:GROUP@:rncy',
    'A:g:storage-admins@testdrive.local:rncy', 'A::10010:rwaTcCoy', 'D::EVERYONE@:waDdo',
  ],
  sacl: [],
  owner: { uid: '', gid: '101', uidState: 'name', gidState: 'ok' },
};
m.api.readObject = () => Promise.resolve(fresh);
let releaseBuild;
m.api.buildSpec = (req) => new Promise((resolve, reject) => {
  releaseBuild = () => realBuild(req).then(resolve, reject);
});
click('tree-select', { path: fresh.path, isdir: '0' });
click('use-spec');
await waitForHtml('The examples changed since this spec was accepted', 'changed read retires the in-flight capture');
releaseBuild();
await sleep(60);
lacks('retired capture does not advance to Scan', 'Folder to repair');
lacks('retired capture does not become a staged decision', 'These permissions changed since you viewed them.');
click('dismiss-error');
const button = findControl(main, 'use-spec');
ok('discarded capture releases Use This Spec', button && !button.disabled);
`)
}

// TestFrontendOtherSpecInputsRetireAcceptedSpec inventories the pre-existing
// retirement paths beside the fresh-read fix. All three end at the same launch
// guard, rather than relying only on a disabled Continue button.
func TestFrontendOtherSpecInputsRetireAcceptedSpec(t *testing.T) {
	cases := []struct {
		name    string
		arrange string
	}{
		{name: "marks", arrange: `click('clear-example', { which: 'file' });`},
		{name: "proof_replaced", arrange: `
input('test-folder', '/data/projects');
click('set-test-folder');
await waitForHtml('Safe reads proven', 'replacement proof passed');
`},
		{name: "reconnect", arrange: `
click('back', { step: 'connect' });
click('connect');
await waitForHtml('Build the spec', 'same-target reconnect clears acceptance and lands on Build');
`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`
await connectJourney();
await markExamplesJourney();
click('use-spec');
await waitForHtml('Folder to repair', 'original capture accepted');
click('back', { step: 'build' });
await waitForHtml('Continue to Scan', 'accepted spec offers Continue');
%s
const scans = [];
m.api.startScan = (req) => { scans.push(req); return Promise.resolve({ id: 4321 }); };
input('f-folder', '/data/projects');
const step = {
  dataset: { action: 'to-step', step: 'scan' }, disabled: false, __parent: main,
  closest(sel) { return sel === '[data-action]' ? this : null; },
};
fire(step, { type: 'click' });
await sleep(40);
eq('changed spec input blocks Scan', scans.length, 0);
if (%q === 'reconnect') {
  has('reconnect requires a fresh capture on Build', 'Build the spec');
  lacks('cleared spec has no stale-acceptance error', 'The examples changed since this spec was accepted');
} else {
  has('stale acceptance explains the refusal', 'The examples changed since this spec was accepted');
}
`, tc.arrange, tc.name)
			runReviewDriver(t, "other_spec_input_"+tc.name+".mjs", body)
		})
	}
}

// TestFrontendScopeInputsKeepUnchangedSpec distinguishes scan scope from the
// captured rules. Folder and excludes edits invalidate downstream results and
// bump inputRev, but do not require recapturing unchanged examples; otherwise
// entering the first Scan folder would lock the operator out of Scan.
func TestFrontendScopeInputsKeepUnchangedSpec(t *testing.T) {
	runReviewDriver(t, "scope_inputs_keep_unchanged_spec.mjs", `
await connectJourney();
await markExamplesJourney();
click('use-spec');
await waitForHtml('Folder to repair', 'original capture accepted');
const scans = [];
m.api.startScan = (req) => { scans.push(req); return Promise.resolve({ id: 4321 }); };
input('f-folder', '/data/projects');
input('excludes-text', '.snapshot');
click('start-scan');
await sleep(40);
eq('scope inputs leave the unchanged capture usable', scans.length, 1);
eq('scope input reaches the scan request', scans[0].excludes, ['.snapshot']);
`)
}
