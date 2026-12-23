package main

import (
	"fmt"
	"testing"
)

// TestFrontendRestoredDetails exercises the design-13.3 optional items that
// live BEHIND Details, off the main path (docs/design-gui-linear-flow.md
// sections 9 and 13.3), in the pure screens module with node:
//
//   - the Logs disclosure: present in every screen's Details block, its lines
//     escaped, newest last, bounded to the last 200, with a Refresh button
//     (no polling exists in the controller, and no Copy button because no
//     copy helper exists in this app);
//   - Connect > Details: the FIXED transport line "Transport: Userspace (the
//     only transport in this app)" plus the kernel-mount reason, and NO
//     selector anywhere on the screen;
//   - Build spec > Details: the "Also write the DACL" switch, disabled, with
//     the reason, never rendered checked (build.go forces WithDACL off);
//   - the full tree browser dialog: breadcrumb, filter box, expandable rows,
//     Choose gating per field kind, the truncated hint, and escaping of a
//     hostile entry name in rows, data-path attributes and crumbs alike;
//   - the "Browse the full tree" modal remains on Scan only, while Build's
//     permanent tree coexists with the disabled DACL switch;
//   - the CLI-equivalent line stays behind Details on every screen that had
//     it (nothing here moved it onto the main path).
//
// Skips (like the other frontend tests) when node is absent.
func TestFrontendRestoredDetails(t *testing.T) {
	screensURL := frontendModuleURL(t, "screens.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { esc, logsBlock, renderTreeDialog, renderConnect, renderBuild, renderScan, renderApply, renderVerify, renderError, LOG_LINES } from %q;

const H = '<img src=x onerror=alert(1)>';
let failed = 0;
function bad(name) { failed++; console.error('FAILED: ' + name); }
function contains(name, hay, needle) { if (String(hay).indexOf(needle) < 0) bad(name + ': missing ' + JSON.stringify(needle)); }
function notContains(name, hay, needle) { if (String(hay).indexOf(needle) >= 0) bad(name + ': must not contain ' + JSON.stringify(needle)); }
function primaries(html) { return (String(html).match(/btn--primary/g) || []).length; }

// ---------- Logs disclosure: markup, escaping, bounding, order ----------
{
	eq('LOG_LINES bounds the view to 200', LOG_LINES, 200);
	const lines = [];
	for (let i = 0; i < 205; i++) lines.push('LOG ' + String(i).padStart(3, '0') + (i === 100 ? ' ' + H : ''));
	const out = logsBlock({ open: true, lines });
	contains('logs renders in a monospace pre', out, '<pre class="logs__pre">');
	contains('logs summary says Logs', out, '>Logs</summary>');
	contains('logs carries Refresh', out, 'data-action="logs-refresh"');
	notContains('logs has no Copy affordance (no copy helper exists)', out, 'logs-copy');
	notContains('hostile log line never raw', out, H);
	contains('hostile log line escaped', out, '&lt;img src=x onerror=alert(1)&gt;');
	notContains('bound: the 6 dropped oldest lines are gone (first kept is LOG 005)', out, 'LOG 004');
	contains('bound: LOG 005 survives', out, 'LOG 005');
	contains('bound: the newest line survives', out, 'LOG 204');
	ok('newest last (LOG 204 after LOG 005)', out.indexOf('LOG 204') > out.indexOf('LOG 005'));
	const openAttr = logsBlock({ open: true, lines: ['x'] });
	const closedAttr = logsBlock({ open: false, lines: ['x'] });
	contains('open state renders the open attribute', openAttr, '<details class="logs" data-logs open>');
	notContains('closed state omits it', closedAttr, 'data-logs open');
	contains('empty logs say so', logsBlock({ lines: [] }), 'No log lines yet.');
	contains('loading state renders', logsBlock({ loading: true, lines: [] }), 'Loading');
	contains('loading disables Refresh', logsBlock({ loading: true, lines: [] }), 'data-action="logs-refresh" disabled');
	const errOut = logsBlock({ error: 'could not read ' + H, lines: [] });
	notContains('logs error escaped', errOut, H);
	contains('logs error shown', errOut, 'could not read &lt;img');

	// Every screen that carries a Details block carries the Logs disclosure,
	// and the disclosure lives INSIDE the Details (never on the main path).
	const target = { server: 'fb.example', export: '/data', folder: '/data/p', wholeExport: false, excludes: [] };
	const rep = { verdict: 'mismatches', complete: true, counts: { mismatched: 3, matched: 4 }, warnings: [], problems: [] };
	const withDetails = {
		connect: renderConnect({ server: 's', export: '/d', uid: '1', gid: '1', canConnect: true }),
		buildPhase1: renderBuild({ dir: '', file: '', canBuild: false }),
		buildPhase2: renderBuild({ dir: '/x', file: '/x/y', read: { dir: '/x', file: '/x/y', dirAces: ['A::OWNER@:r'], fileAces: [], dirMode: 0o700, fileMode: 0o600, yaml: 'x' } }),
		buildRefusal: renderBuild({ dir: '/x', file: '/x/y', read: { dir: '/x', file: '/x/y', dirAces: ['A::OWNER@:r'], fileAces: [], dirMode: 0, fileMode: 0, yaml: 'x' }, refusal: { sentence: 'no', action: 'other', details: 'd' } }),
		scanReady: renderScan({ phase: 'ready', target, folder: '', folderCheck: { ok: false, message: 'choose the folder to repair' }, canRun: false }),
		scanResult: renderScan({ phase: 'result', target, report: rep }),
		applyPreview: renderApply({ phase: 'preview', target, report: { verdict: 'preview', counts: { candidates: 1 } }, canConfirm: true }),
		applyResult: renderApply({ phase: 'result', target, report: { verdict: 'applied', counts: { written: 1 } } }),
		verifyReady: renderVerify({ phase: 'ready', target }),
		verifyResult: renderVerify({ phase: 'result', target, report: { verdict: 'all match', complete: true, counts: { matched: 1 } } }),
		error: renderError({ error: { sentence: 'x', action: 'y', details: 'z' } }),
	};
	for (const [name, html] of Object.entries(withDetails)) {
		contains(name + ': carries the Logs disclosure', html, 'data-logs');
		const detAt = html.indexOf('<details class="details"');
		const logAt = html.indexOf('<details class="logs"');
		ok(name + ': Logs lives inside Details', detAt >= 0 && logAt > detAt);
		ok(name + ': the disclosure adds no primary button', primaries(html) <= 1);
	}
}

// ---------- Connect > Details: the FIXED transport line, no selector ----------
{
	const out = renderConnect({ server: 'fb.example', export: '/data', uid: '1', gid: '1', canConnect: true });
	contains('fixed transport line', out, 'Transport: Userspace (the only transport in this app)');
	contains('kernel-mount reason', out, 'The kernel transport needs a mount, which Windows and macOS do not have.');
	notContains('no select element', out, '<select');
	notContains('no transport radio or checkbox field', out, 'name="transport"');
	notContains('no transport field id', out, 'id="f-transport"');
	notContains('no kernel option offered', out.toLowerCase(), 'kernel</option>');
	const detAt = out.indexOf('<details class="details"');
	const trAt = out.indexOf('Transport: Userspace');
	ok('the transport line lives inside Details', detAt >= 0 && trAt > detAt);
}

// ---------- Build spec > Details: the disabled DACL switch ----------
{
	const out = renderBuild({ dir: '/x', file: '/x/y', canBuild: true });
	contains('DACL label restored', out, '>Also write the DACL</label>');
	contains('DACL reason stated', out, 'Audit entries are not supported in this version, so this switch is off.');
	contains('DACL switch disabled', out, 'id="f-dacl" disabled');
	ok('DACL switch never rendered checked', !/id="f-dacl"[^>]*checked/.test(out));
	const detAt = out.indexOf('<details class="details"');
	const daclAt = out.indexOf('Also write the DACL');
	ok('the DACL switch lives inside Details', detAt >= 0 && daclAt > detAt);
}

// ---------- Full tree browser dialog ----------
{
	const nasty = '<img onerror=1>';
	const nastyPath = '/data/templates/' + nasty;
	const nodes = {
		'/data': {
			entries: [
				{ name: 'templates', isDir: true, path: '/data/templates' },
				{ name: 'notes.txt', isDir: false, path: '/data/notes.txt' },
			],
			expanded: true, loading: false, error: '', truncated: false,
		},
		'/data/templates': {
			entries: [
				{ name: nasty, isDir: true, path: nastyPath },
				{ name: 'readme.md', isDir: false, path: '/data/templates/readme.md' },
			],
			expanded: true, loading: false, error: '', truncated: true,
		},
	};
	const folderVm = { kind: 'folder', root: '/data', path: '/data/templates', pathIsDir: true, filter: '', filterAt: '/data/templates', nodes };
	const out = renderTreeDialog(folderVm);
	notContains('tree: hostile name never raw', out, '<img onerror=1>');
	contains('tree: hostile name escaped in the row', out, '&lt;img onerror=1&gt;');
	contains('tree: hostile name escaped in data-path', out, 'data-path="/data/templates/&lt;img onerror=1&gt;"');
	contains('tree: expandable rows carry the toggle', out, 'data-action="tree-toggle" data-path="/data/templates"');
	contains('tree: selectable rows carry tree-select', out, 'data-action="tree-select" data-kind="dir" data-isdir="1" data-path="/data/templates"');
	contains('tree: breadcrumb has the root crumb', out, 'data-action="tree-crumb" data-path="/data"');
	contains('tree: breadcrumb has the deep crumb', out, 'data-action="tree-crumb" data-path="/data/templates"');
	contains('tree: filter box present', out, 'id="tree-filter"');
	contains('tree: filter box wired as a dialog field', out, 'data-field="tree-filter"');
	contains('tree: Choose names the folder', out, '>Choose this folder');
	contains('tree: Cancel exits', out, 'data-action="browse-close" id="browse-cancel">Cancel');
	contains('tree: modal + labelled like the one-level dialog', out, 'aria-modal="true"');
	contains('tree: truncated listing says so', out, 'Listing truncated here');
	ok('tree: one primary only', primaries(out) === 1);
	// Files are NOT selectable in a folder dialog.
	ok('tree: file row disabled for a folder field', /data-path="\/data\/notes.txt"[^>]*disabled/.test(out));

	// Filter: only the selected folder's entries are filtered (case-insensitive).
	const filt = renderTreeDialog(Object.assign({}, folderVm, { filter: 'READ' }));
	contains('filter keeps the case-insensitive match', filt, 'readme.md');
	ok('filter hides the non-matching entry row without removing it', /data-action="tree-select" data-kind="dir" data-isdir="1" data-path="\/data\/templates\/&lt;img onerror=1&gt;"[^>]*hidden/.test(filt));
	ok('filter hides the non-matching entry name', /&lt;img onerror=1&gt;<\/button>/.test(filt) && /data-path="\/data\/templates\/&lt;img onerror=1&gt;"[^>]*hidden/.test(filt));
	contains('filter leaves the root listing alone', filt, 'notes.txt');
	const filtNone = renderTreeDialog(Object.assign({}, folderVm, { filter: 'zzz-none' }));
	contains('filter with no matches says so', filtNone, 'No name here matches the filter.');

	// File field: folders navigate but do not satisfy Choose; a file does.
	const fileVm = { kind: 'file', root: '/data', path: '/data/templates/readme.md', pathIsDir: false, filter: '', filterAt: '/data/templates', nodes };
	const fo = renderTreeDialog(fileVm);
	ok('tree: file Choose enabled with a file selected', /data-action="browse-choose"[^>]*>/.test(fo) && !/data-action="browse-choose" disabled/.test(fo));
	const fileNone = Object.assign({}, fileVm, { path: '/data', pathIsDir: true });
	contains('tree: file Choose disabled while the pick is a folder', renderTreeDialog(fileNone), 'data-action="browse-choose" disabled');
	ok('tree: folder rows selectable (navigable) in a file dialog', !/data-action="tree-select" data-kind="dir" data-isdir="1" data-path="\/data\/templates"[^>]*disabled/.test(fo));
	contains('tree: file dialog Choose names the file', fo, '>Choose this file');

	// Item 19 carries over: a selected folder still loading cannot be chosen.
	const loadingNodes = JSON.parse(JSON.stringify(nodes));
	loadingNodes['/data/templates'].loading = true;
	const loadingOut = renderTreeDialog(Object.assign({}, folderVm, { nodes: loadingNodes }));
	contains('tree: Choose disabled while the selected folder loads', loadingOut, 'data-action="browse-choose" disabled');
	const errNodes = JSON.parse(JSON.stringify(nodes));
	errNodes['/data/templates'].error = 'no active session; connect first';
	const errOut = renderTreeDialog(Object.assign({}, folderVm, { nodes: errNodes }));
	contains('tree: failed folder shows its error escaped-or-plain', errOut, 'no active session; connect first');
	contains('tree: Choose disabled on a failed selected folder', errOut, 'data-action="browse-choose" disabled');
	// Review item: a REJECTED child listing keeps entries:null and
	// loading:false — checking the loading state before the error rendered a
	// permanent "Loading…" line and hid the refusal (treeStatus checks error
	// FIRST).
	const failNodes = JSON.parse(JSON.stringify(nodes));
	failNodes['/data/templates'] = { entries: null, expanded: true, loading: false, error: 'listing failed: NFS4ERR_ACCESS denied', truncated: false };
	const failOut = renderTreeDialog(Object.assign({}, folderVm, { nodes: failNodes }));
	contains('tree: failed child (entries null) shows its error', failOut, 'listing failed: NFS4ERR_ACCESS denied');
	notContains('tree: failed child does not fake a Loading line', failOut, 'Loading…');
	const failEsc = renderTreeDialog(Object.assign({}, folderVm, { nodes: { '/data/templates': { entries: null, expanded: true, loading: false, error: 'boom ' + nasty, truncated: false }, '/data': nodes['/data'] }, path: '/data/templates' }));
	notContains('tree: failed child error is escaped', failEsc, '<img onerror=1>');
	contains('tree: failed child error escaped shown', failEsc, 'boom &lt;img onerror=1&gt;');
}

// ---------- "Browse the full tree" scope: Build spec + Scan pre-scan ------
{
	const target = { server: 'fb.example', export: '/data', folder: '/data/p', wholeExport: false, excludes: [] };
	const rep = { verdict: 'mismatches', complete: true, counts: { mismatched: 3, matched: 4 }, warnings: [], problems: [] };
	notContains('Build has its own tree, not the modal button', renderBuild({ browse: { proof: { state: 'none' }, examples: {} }, tree: null }), 'data-action="browse-tree"');
	notContains('Build with an example still has no modal tree button', renderBuild({ browse: { proof: { state: 'proven' }, examples: { dir: { path: '/x', view: { dacl: [] } } } }, tree: null }), 'data-action="browse-tree"');
	contains('scan pre-scan offers the tree', renderScan({ phase: 'ready', target, folder: '', folderCheck: { ok: false, message: 'choose the folder to repair' }, canRun: false }), 'data-action="browse-tree"');
	for (const [name, html] of Object.entries({
		scanResult: renderScan({ phase: 'result', target, report: rep }),
		applyPreview: renderApply({ phase: 'preview', target, report: { verdict: 'preview', counts: { candidates: 1 } }, canConfirm: true }),
		verifyReady: renderVerify({ phase: 'ready', target }),
	})) {
		notContains(name + ': no tree button off the two screens', html, 'data-action="browse-tree"');
	}
	// The CLI-equivalent line stays behind Details (13.3 item 5): still inside
	// the disclosure, never above it.
	const cliVm = { command: 'permissionreset --spec spec.yaml --validate /data/p', note: 'Approximate.' };
	const scanReady = renderScan({ phase: 'ready', target, folder: '/data/p', folderCheck: { ok: true }, canRun: true, cli: cliVm });
	const detAt = scanReady.indexOf('<details class="details"');
	const cliAt = scanReady.indexOf('CLI equivalent');
	ok('CLI line still inside Details', detAt >= 0 && cliAt > detAt);
}

ok('every string check passed', failed === 0);
report();
`, screensURL)
	runNodeDriver(t, "restored_details.mjs", driver)
}
