package main

import (
	"fmt"
	"testing"
)

// TestFrontendBrowseState drives the one-screen Build spec's pure browse
// reducer (docs/design-gui-linear-flow.md section 14). In particular, only the
// read carrying the current selection sequence may fill the panel, ending a
// proof retires every read from that proof without discarding the examples,
// and changedSinceViewed uses BuildResult's real JSON field names.
func TestFrontendBrowseState(t *testing.T) {
	url := frontendModuleURL(t, "browse.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import {
  ARROW_SETTLE_MS,
  initialBrowse,
  browseReduce,
  changedSinceViewed,
  treeTags,
} from %q;

const owner = { uid: '1001', gid: '2001', uidState: 'ok', gidState: 'ok' };
const fileOwner = { uid: '1002', gid: '2002', uidState: 'ok', gidState: 'name' };
const dirView = {
  path: '/export/p', kind: 'dir', mode: 0o770,
  dacl: ['A::OWNER@:rwa'], sacl: ['U::EVERYONE@:r'], owner,
};
const fileView = {
  path: '/export/p/plan.xlsx', kind: 'file', mode: 0o660,
  dacl: ['A::OWNER@:rw'], sacl: [], owner: fileOwner,
};
const otherFileView = {
  path: '/export/p/notes.txt', kind: 'file', mode: 0o600,
  dacl: ['A::EVERYONE@:r'], sacl: [], owner,
};
const built = {
  dirAces: dirView.dacl,
  fileAces: fileView.dacl,
  dirSacl: dirView.sacl,
  fileSacl: fileView.sacl,
  dirMode: dirView.mode,
  fileMode: fileView.mode,
  dirOwner: owner,
  fileOwner: fileOwner,
};
const exDir = { path: dirView.path, view: dirView };
const exFile = { path: fileView.path, view: fileView };

// Initial state carries only the remembered default, never a prior proof.
eq('arrow settle delay', ARROW_SETTLE_MS, 250);
eq('initial state', initialBrowse(), {
  proof: { state: 'none', dir: '', error: '', attempt: 0 },
  selected: null,
  seq: 0,
  proofAttempt: 0,
  panel: null,
  cache: {},
  examples: { dir: null, file: null },
  staged: null,
  lastDir: '',
});
eq('initial browse remembers only last dir', initialBrowse({
  lastDir: '/export/previous', seq: 7, proofAttempt: 4, proof: { state: 'proven' }, examples: { dir: exDir },
}), {
  proof: { state: 'none', dir: '', error: '', attempt: 5 },
  selected: null,
  seq: 8,
  proofAttempt: 5,
  panel: null,
  cache: {},
  examples: { dir: null, file: null },
  staged: null,
  lastDir: '/export/previous',
});

// Selection owns a monotonically increasing sequence. Selecting a new object
// clears the old object's panel immediately; only the matching reply returns.
const sel1 = browseReduce(initialBrowse(), { type: 'selected', path: dirView.path, kind: 'dir' });
const sel2 = browseReduce(sel1, { type: 'selected', path: fileView.path, kind: 'file' });
eq('selected bumps seq each time', [sel1.seq, sel2.seq], [1, 2]);
eq('selected object recorded', sel2.selected, { path: fileView.path, kind: 'file' });
eq('stale read ignored', browseReduce(sel2, { type: 'readDone', seq: 1, result: dirView }).panel, null);
const withFile = browseReduce(sel2, { type: 'readDone', seq: 2, result: fileView });
eq('current read shown', withFile.panel.path, fileView.path);
eq('current read cached', withFile.cache[fileView.path], fileView);
eq('wrong path with current seq ignored', browseReduce(withFile, {
  type: 'readDone', seq: withFile.seq, result: dirView,
}).panel, fileView);
const reselected = browseReduce(withFile, { type: 'selected', path: otherFileView.path, kind: 'file' });
eq('selection clears old panel', reselected.panel, null);
eq('selection keeps same-proof cache', reselected.cache[fileView.path], fileView);

// Selecting the same path on a later visit still retires the prior visit's reads.
let oldVisitSelection = browseReduce(initialBrowse(), {
  type: 'selected', path: fileView.path, kind: 'file',
});
oldVisitSelection = browseReduce(oldVisitSelection, {
  type: 'selected', path: otherFileView.path, kind: 'file',
});
oldVisitSelection = browseReduce(oldVisitSelection, {
  type: 'selected', path: dirView.path, kind: 'dir',
});
const newVisit = initialBrowse(oldVisitSelection);
let finalVisitSelection = browseReduce(newVisit, {
  type: 'selected', path: fileView.path, kind: 'file',
});
finalVisitSelection = browseReduce(finalVisitSelection, {
  type: 'selected', path: otherFileView.path, kind: 'file',
});
finalVisitSelection = browseReduce(finalVisitSelection, {
  type: 'selected', path: dirView.path, kind: 'dir',
});
eq('old visit read cannot return to same path', browseReduce(finalVisitSelection, {
  type: 'readDone', seq: oldVisitSelection.seq, result: dirView,
}).panel, null);

// Failures obey the same sequence gate and never leave the prior object drawn.
eq('stale readFailed ignored', browseReduce(withFile, { type: 'readFailed', seq: 1, error: 'old failure' }).panel, fileView);
const failedRead = browseReduce(sel2, { type: 'readFailed', seq: 2, error: 'read refused' });
eq('current readFailed describes selected object', failedRead.panel, {
  path: fileView.path, kind: 'file', error: 'read refused',
});
eq('failed read is not cached', failedRead.cache, {});

// A button stores the exact panel view for its kind and changes only its slot.
eq('file cannot be folder example', browseReduce(withFile, { type: 'useForFolders' }).examples.dir, null);
const noPanel = initialBrowse();
eq('useForFolders without panel is a no-op', browseReduce(noPanel, { type: 'useForFolders' }), noPanel);
eq('useForFiles without panel is a no-op', browseReduce(noPanel, { type: 'useForFiles' }), noPanel);
const withDir = browseReduce(sel1, { type: 'readDone', seq: 1, result: dirView });
eq('dir cannot be file example', browseReduce(withDir, { type: 'useForFiles' }).examples.file, null);
const markedDir = browseReduce(withDir, { type: 'useForFolders' });
eq('folder example stores path and view', markedDir.examples.dir, exDir);
eq('identical build before proof end is unchanged', changedSinceViewed(markedDir.examples.dir, built, 'dir'), false);
const tighterDirView = { ...dirView, mode: 0o700 };
const rereadMarkedDir = browseReduce(markedDir, {
  type: 'readDone', seq: markedDir.seq, result: tighterDirView,
});
eq('reread updates folder example baseline', rereadMarkedDir.examples.dir.view, tighterDirView);
eq('old permissions differ after marked reread', changedSinceViewed(
  rereadMarkedDir.examples.dir, built, 'dir',
), true);
eq('reread permissions match after marked reread', changedSinceViewed(
  rereadMarkedDir.examples.dir, { ...built, dirMode: 0o700 }, 'dir',
), false);
const markedFile = browseReduce(withFile, { type: 'useForFiles' });
eq('file example stores path and view', markedFile.examples.file, exFile);
const cleared = browseReduce({
  ...markedFile,
  examples: { dir: exDir, file: exFile },
}, { type: 'clearExample', which: 'dir' });
eq('clearExample clears one slot', cleared.examples, { dir: null, file: exFile });

// Build a state with both marks, two cached reads, and a staged BuildResult.
let marked = browseReduce(initialBrowse(), { type: 'proofStarted', dir: '/export/p' });
eq('proofStarted state', marked.proof, { state: 'proving', dir: '/export/p', error: '', attempt: 1 });
eq('proofStarted records attempt counter', marked.proofAttempt, 1);
marked = browseReduce(marked, { type: 'proofPassed', dir: '/export/p', attempt: marked.proofAttempt });
eq('proofPassed state and lastDir', [marked.proof.state, marked.lastDir], ['proven', '/export/p']);
marked = browseReduce(marked, { type: 'selected', path: dirView.path, kind: 'dir' });
marked = browseReduce(marked, { type: 'readDone', seq: marked.seq, result: dirView });
marked = browseReduce(marked, { type: 'useForFolders' });
marked = browseReduce(marked, { type: 'selected', path: fileView.path, kind: 'file' });
marked = browseReduce(marked, { type: 'readDone', seq: marked.seq, result: fileView });
marked = browseReduce(marked, { type: 'useForFiles' });
marked = browseReduce(marked, { type: 'staged', build: built });
eq('staged stores BuildResult', marked.staged, built);
eq('stageDropped clears staged result', browseReduce(marked, { type: 'stageDropped' }).staged, null);
eq('new mark drops staged result', browseReduce(marked, { type: 'useForFiles' }).staged, null);
eq('clearing mark drops staged result', browseReduce(marked, { type: 'clearExample', which: 'file' }).staged, null);

// Proof end keeps the operator's marks and field default, but retires every
// byte read under the old proof, including an in-flight reply with its seq.
const ended = browseReduce(marked, { type: 'proofEnded' });
eq('proof end keeps example paths', [ended.examples.dir.path, ended.examples.file.path], [dirView.path, fileView.path]);
eq('proof end drops example views', [ended.examples.dir.view, ended.examples.file.view], [null, null]);
eq('identical build after proof end counts as changed', changedSinceViewed(ended.examples.dir, built, 'dir'), true);
const emptyEnded = browseReduce(initialBrowse(), { type: 'proofEnded' });
eq('proof end without examples leaves examples empty', emptyEnded.examples, { dir: null, file: null });
eq('proof end clears cache', ended.cache, {});
eq('proof end clears panel', ended.panel, null);
eq('proof end clears staged', ended.staged, null);
eq('last dir survives proof end', ended.lastDir, '/export/p');
eq('last dir is not a proof', ended.proof.state, 'none');
eq('proof end retires selection sequence', ended.seq > marked.seq, true);
eq('old read cannot return after proof end', browseReduce(ended, {
  type: 'readDone', seq: marked.seq, result: fileView,
}).panel, null);

// Starting or failing a replacement proof also invalidates old read data.
const replacement = browseReduce(marked, { type: 'proofStarted', dir: '/export/other' });
eq('new proof clears old panel cache and stage', [replacement.panel, replacement.cache, replacement.staged], [null, {}, null]);
eq('new proof drops example views', [replacement.examples.dir.view, replacement.examples.file.view], [null, null]);
eq('new proof retires old seq', replacement.seq > marked.seq, true);
const failedProof = browseReduce(replacement, {
  type: 'proofFailed', dir: '/export/p', error: 'proof refused', attempt: replacement.proofAttempt,
});
eq('proofFailed state', failedProof.proof, {
  state: 'failed', dir: '/export/p', error: 'proof refused', attempt: replacement.proofAttempt,
});
eq('failed proof clears read state', [failedProof.panel, failedProof.cache, failedProof.staged], [null, {}, null]);
eq('failed proof keeps mark paths and default', [[failedProof.examples.dir.path, failedProof.examples.file.path], failedProof.lastDir], [[dirView.path, fileView.path], '/export/p']);
eq('failed proof drops example views', [failedProof.examples.dir.view, failedProof.examples.file.view], [null, null]);

// Only the current in-flight proof may complete. Older attempts and completions
// delivered after proof end return the exact input state unchanged.
const proofA = browseReduce(initialBrowse(), { type: 'proofStarted', dir: '/export/a' });
const attemptA = proofA.proofAttempt;
let proofB = browseReduce(proofA, { type: 'proofStarted', dir: '/export/b' });
const attemptB = proofB.proofAttempt;
proofB = browseReduce(proofB, { type: 'selected', path: dirView.path, kind: 'dir' });
proofB = browseReduce(proofB, { type: 'readDone', seq: proofB.seq, result: dirView });
const proofBPassed = browseReduce(proofB, {
  type: 'proofPassed', dir: '/export/b', attempt: attemptB,
});
const lateProofAFailure = browseReduce(proofBPassed, {
  type: 'proofFailed', dir: '/export/a', error: 'late failure', attempt: attemptA,
});
eq('late proof failure returns same state', lateProofAFailure, proofBPassed);
eq('late proof failure is ignored by identity', lateProofAFailure === proofBPassed, true);
eq('late proof failure preserves proven state', lateProofAFailure.proof.state, 'proven');
eq('late proof failure preserves panel', lateProofAFailure.panel, dirView);
eq('late proof failure preserves cache', lateProofAFailure.cache, { [dirView.path]: dirView });

const endedProof = browseReduce(proofB, { type: 'proofEnded' });
const lateProofPass = browseReduce(endedProof, {
  type: 'proofPassed', dir: '/export/b', attempt: attemptB,
});
eq('late proof pass returns same state', lateProofPass, endedProof);
eq('late proof pass is ignored by identity', lateProofPass === endedProof, true);
eq('late proof pass after proof end stays none', lateProofPass.proof.state, 'none');

// changedSinceViewed compares all four captured fields for either example
// kind. Missing baselines are changed by definition (14.10 item 3).
eq('missing example counts as changed', changedSinceViewed(null, built, 'dir'), true);
eq('no baseline counts as changed', changedSinceViewed({ path: '/x', view: null }, built, 'dir'), true);
eq('same values not changed', changedSinceViewed(exDir, built, 'dir'), false);
eq('same file values not changed', changedSinceViewed(exFile, built, 'file'), false);
eq('new ACE is changed', changedSinceViewed(exDir, {
  ...built, dirAces: [...built.dirAces, 'D::EVERYONE@:w'],
}, 'dir'), true);
eq('audit ACE is changed', changedSinceViewed(exDir, { ...built, dirSacl: [] }, 'dir'), true);
eq('mode change is changed', changedSinceViewed(exDir, { ...built, dirMode: 0o700 }, 'dir'), true);
eq('owner change is changed', changedSinceViewed(exDir, {
  ...built, dirOwner: { ...owner, uid: '9999' },
}, 'dir'), true);
eq('owner state change is changed', changedSinceViewed(exDir, {
  ...built, dirOwner: { ...owner, gidState: 'unavailable', gid: '' },
}, 'dir'), true);
const unavailableGidView = {
  ...dirView, owner: { ...owner, gid: '', gidState: 'unavailable' },
};
eq('owner availability state alone is changed', changedSinceViewed(
  { path: dirView.path, view: unavailableGidView },
  { ...built, dirOwner: { ...owner, gid: '', gidState: 'name' } },
  'dir',
), true);
eq('file mode uses fileMode', changedSinceViewed(exFile, { ...built, fileMode: 0o600 }, 'file'), true);
eq('file ACL uses fileAces', changedSinceViewed(exFile, { ...built, fileAces: [] }, 'file'), true);
eq('file owner uses fileOwner', changedSinceViewed(exFile, {
  ...built, fileOwner: { ...fileOwner, uid: '1003' },
}, 'file'), true);
eq('missing build counts as changed', changedSinceViewed(exDir, null, 'dir'), true);

// Tree tags expose every test/example choice. Ordinary read chips remain only
// when the row carries no test/example tag, with audit ahead of a plain read.
eq('tag list: proven test folder plus folder example', treeTags(marked, dirView.path), ['Test folder', 'Folder example']);
const aliasedProof = { ...marked, proof: { ...marked.proof, dir: '/export/p/' } };
eq('test tag compares canonical path aliases', treeTags(aliasedProof, dirView.path), ['Test folder', 'Folder example']);
eq('alias comparison preserves typed proof path', aliasedProof.proof.dir, '/export/p/');
eq('tag list: file example', treeTags(marked, fileView.path), ['File example']);
eq('test tag requires a live proof', treeTags(ended, dirView.path), ['Folder example']);
eq('audited cached read', treeTags(withDir, dirView.path), ['audited']);
eq('plain cached read', treeTags(withFile, fileView.path), ['read']);
eq('unread row has no tags', treeTags(initialBrowse(), '/export/q'), []);
eq('example tags suppress audited read chip', treeTags(marked, dirView.path).includes('audited'), false);

// Every transition leaves the complete input state untouched.
const before = JSON.stringify(marked);
const events = [
  { type: 'proofStarted', dir: '/export/new' },
  { type: 'proofPassed', dir: '/export/new', attempt: marked.proofAttempt },
  { type: 'proofFailed', dir: '/export/new', error: 'no', attempt: marked.proofAttempt },
  { type: 'proofEnded' },
  { type: 'selected', path: otherFileView.path, kind: 'file' },
  { type: 'readDone', seq: marked.seq, result: otherFileView },
  { type: 'readFailed', seq: marked.seq, error: 'no' },
  { type: 'useForFolders' },
  { type: 'useForFiles' },
  { type: 'clearExample', which: 'dir' },
  { type: 'staged', build: { yaml: 'other' } },
  { type: 'stageDropped' },
];
for (const event of events) browseReduce(marked, event);
eq('reducer does not mutate input', JSON.stringify(marked), before);
eq('unknown event is a no-op', browseReduce(marked, { type: 'unknown' }), marked);

report();
`, url)
	runNodeDriver(t, "browse_state.mjs", driver)
}
