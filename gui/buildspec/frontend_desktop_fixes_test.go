package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/speccapture"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// TestFrontendTestFolderFieldUsesRowWidth pins the layout contract for the
// Build screen's path field. The browser measurement covers actual geometry;
// this test keeps the field and its sizing rule from being disconnected.
func TestFrontendTestFolderFieldUsesRowWidth(t *testing.T) {
	cssBytes, err := os.ReadFile(filepath.Join("frontend", "app.css"))
	if err != nil {
		t.Fatal(err)
	}
	css := string(cssBytes)
	for _, want := range []string{
		".field__with-btn--test-folder",
		"flex-wrap: wrap",
		"flex: 1 1 100%",
		"min-width: 6rem",
		"width: auto",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css missing %q for the Test folder field", want)
		}
	}

	driver := fmt.Sprintf(nodeHarness+`
import { renderBuild } from %q;
const html = renderBuild({ browse: {}, tree: { root: '/data', nodes: {} } });
const inputAt = html.indexOf('id="test-folder"');
const rowAt = html.lastIndexOf('<div class="field__with-btn field__with-btn--test-folder">', inputAt);
ok('Test folder input has its own wide-row layout', inputAt >= 0 && rowAt >= 0 && rowAt < inputAt);
report();
`, frontendModuleURL(t, "screens.mjs"))
	runNodeDriver(t, "test_folder_width.mjs", driver)
}

// TestFrontendDialogKeepsControlsVisible pins a fixed title/path/action frame
// around the one scrolling body in both dialog variants. Keeping data-scroll
// on that body lets renderkeep.mjs preserve the list position across redraws.
func TestFrontendDialogKeepsControlsVisible(t *testing.T) {
	cssBytes, err := os.ReadFile(filepath.Join("frontend", "app.css"))
	if err != nil {
		t.Fatal(err)
	}
	css := string(cssBytes)
	for _, want := range []string{
		".dialog__body",
		"overflow-y: auto",
		"min-height: 4rem",
		"max-height: 80vh; overflow-y: auto",
		"@media (max-height: 500px)",
		"max-height: calc(100vh - 40px)",
		".dialog__body > .browlist { padding: 6px; margin: 0 0 2px; }",
		".dialog__body .browerow__name { scroll-margin: 5px; }",
		".dialog__body .browerow__twist { scroll-margin: 5px; }",
		".browerow__kids { margin-left: 18px; display: flex; flex-direction: column; gap: 2px; }",
		".dialog__body .browerow__kids .browerow__kids .browerow__kids .browerow__kids .browerow__kids .browerow__kids .browerow__kids { margin-left: 0; }",
		".dialog__body--empty { min-height: 0; }",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css missing %q for the fixed dialog frame", want)
		}
	}

	driver := fmt.Sprintf(nodeHarness+`
import { renderBrowseDialog, renderTreeDialog } from %q;
const entries = Array.from({ length: 30 }, (_, i) => ({ name: 'folder-' + i, path: '/data/folder-' + i, isDir: true }));
const nodes = { '/data': { entries, expanded: true, loading: false, error: '' } };
const dialogs = {
  browse: renderBrowseDialog({ root: '/data', path: '/data', kind: 'folder', entries }),
  tree: renderTreeDialog({ root: '/data', path: '/data', pathIsDir: true, kind: 'folder', nodes }),
};
for (const [name, html] of Object.entries(dialogs)) {
  const dialogTag = html.slice(html.indexOf('<div class="dialog"'), html.indexOf('>', html.indexOf('<div class="dialog"')) + 1);
  const bodyAt = html.indexOf('<div class="dialog__body" tabindex="-1" data-scroll="dialog-list" data-focus-pane="dialog-list">');
  const titleAt = html.indexOf('class="dialog__title"');
  const pathAt = html.indexOf('class="dialog__path"');
  const actionsAt = html.indexOf('<div class="actions">', bodyAt);
  ok(name + ': outer fallback scroll has its own renderkeep name', dialogTag.includes('data-scroll="dialog-frame"') && !dialogTag.includes('data-scroll="dialog-list"'));
  ok(name + ': one named scrolling body', bodyAt >= 0 && html.indexOf('data-scroll="dialog-list"', html.indexOf('>', bodyAt) + 1) < 0);
  ok(name + ': title stays before the scrolling body', titleAt >= 0 && titleAt < bodyAt);
  ok(name + ': path stays before the scrolling body', pathAt >= 0 && pathAt < bodyAt);
  ok(name + ': actions stay after the scrolling body', actionsAt > bodyAt);
}
const tree = dialogs.tree;
const bodyAt = tree.indexOf('<div class="dialog__body"');
const actionsAt = tree.indexOf('<div class="actions">', bodyAt);
const filterAt = tree.indexOf('id="tree-filter"');
const crumbsAt = tree.indexOf('<nav class="crumbs"');
ok('tree filter is fixed before the scrolling body', filterAt >= 0 && filterAt < bodyAt);
ok('tree breadcrumb is fixed before the scrolling body', crumbsAt >= 0 && crumbsAt < bodyAt);
ok('only tree rows are inside the scrolling body', !tree.slice(bodyAt, actionsAt).includes('id="tree-filter"') && !tree.slice(bodyAt, actionsAt).includes('<nav class="crumbs"'));
const emptyTree = renderTreeDialog({ root: '/data', path: '/data', pathIsDir: true, kind: 'folder', nodes: { '/data': { entries: [], loading: false, error: '' } } });
ok('empty tree does not reserve list height', emptyTree.includes('<div class="dialog__body dialog__body--empty" tabindex="-1"'));
report();
`, frontendModuleURL(t, "screens.mjs"))
	runNodeDriver(t, "dialog_fixed_frame.mjs", driver)
}

// TestFrontendFolderCheckErrors uses the exact StartScan/StatDir texts. The
// new wording is scoped to a folder-check failure; another operation and an
// unknown folder-check failure retain the generic error presentation.
func TestFrontendFolderCheckErrors(t *testing.T) {
	appBytes, err := os.ReadFile(filepath.Join("frontend", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(appBytes), "showError(stage, raw, { folderCheck: true, verify: asVerify })") {
		t.Error("StartScan failures are not scoped to the folder-check error mapping")
	}

	driver := fmt.Sprintf(nodeHarness+`
import { plainError, START_CANCEL_HEADLINE } from %q;
const folderCases = [
  {
    name: 'missing folder',
    raw: 'The folder /data/missing does not exist on the server.',
    sentence: 'That folder does not exist on the server.',
    action: 'Check the path or choose an existing folder with Browse, then Scan again.',
  },
  {
    name: 'path is a file',
    raw: '/data/readme.txt is not a folder.',
    sentence: 'That path is a file or a link, not a folder.',
    action: 'Choose a folder with Browse, or enter a folder path, then Scan again.',
  },
  {
    name: 'path is a symbolic link',
    raw: '/data/link is not a folder.',
    sentence: 'That path is a file or a link, not a folder.',
    action: 'Choose a folder with Browse, or enter a folder path, then Scan again.',
  },
  {
    name: 'child below a file',
    raw: 'resolve directory "/data/readme.txt/child": nfs41: resolve /data/readme.txt/child : NFS4ERR_NOTDIR (20)',
    sentence: 'That path is a file or a link, not a folder.',
    action: 'Choose a folder with Browse, or enter a folder path, then Scan again.',
  },
  {
    name: 'permission denied by stat',
    raw: 'directory "/data/private": nfs41: stat /data/private: NFS4ERR_ACCESS (13)',
    sentence: 'You do not have permission to read that folder.',
    action: 'Choose a folder you can read, or ask the storage administrator for read access, then Scan again.',
  },
  {
    name: 'permission denied by fresh lookup',
    raw: 'resolve directory "/data/private": nfs41: lookup /data/private: NFS4ERR_ACCESS (13)',
    sentence: 'You do not have permission to read that folder.',
    action: 'Choose a folder you can read, or ask the storage administrator for read access, then Scan again.',
  },
  {
    name: 'permission denied after a lost RPC reply',
    raw: 'resolve directory "/data/line\nbreak/private": nfs41: resolve /data/line\nbreak/private : NFS4ERR_ACCESS (13): nfs41: an earlier attempt of this request may have executed on the server',
    sentence: 'You do not have permission to read that folder.',
    action: 'Choose a folder you can read, or ask the storage administrator for read access, then Scan again.',
  },
  {
    name: 'missing folder with a newline in its path',
    raw: 'The folder /data/line\nbreak does not exist on the server.',
    sentence: 'That folder does not exist on the server.',
    action: 'Check the path or choose an existing folder with Browse, then Scan again.',
  },
];
for (const tc of folderCases) {
  const got = plainError(tc.raw, { folderCheck: true });
  eq(tc.name + ': sentence', got.sentence, tc.sentence);
  eq(tc.name + ': next action', got.action, tc.action);
  eq(tc.name + ': raw Details', got.details, tc.raw);
  eq(tc.name + ': other operations stay generic', plainError(tc.raw).sentence, 'Something went wrong.');
  const verify = plainError(tc.raw, { folderCheck: true, verify: true });
  eq(tc.name + ': Verify keeps the sentence', verify.sentence, tc.sentence);
  eq(tc.name + ': Verify has its own next action', verify.action, 'Make the folder available and readable again, then run Verify again.');
  eq(tc.name + ': Verify keeps raw Details', verify.details, tc.raw);
}
eq('unknown folder-check failure stays generic', plainError('unexpected folder check failure', { folderCheck: true }).sentence, 'Something went wrong.');
const cancelled = 'scan start was cancelled before the scan started';
eq('cancellation wording is unchanged', plainError(cancelled, { folderCheck: true }).sentence, START_CANCEL_HEADLINE);
eq('cancellation action is unchanged', plainError(cancelled, { folderCheck: true }).action, 'Nothing was changed.');
report();
`, frontendModuleURL(t, "errors.mjs"))
	runNodeDriver(t, "folder_check_errors.mjs", driver)
}

// statDirTextReader exposes the same fresh pathname resolution and Stat calls
// used by session.StatDir's userspace backend.
type statDirTextReader struct {
	attr     transport.Attr
	statErr  error
	freshErr error
}

func (r *statDirTextReader) Stat(transport.Ref) (transport.Attr, error) {
	return r.attr, r.statErr
}

func (r *statDirTextReader) GetACL(transport.Ref) ([]byte, error) { return nil, nil }

func (r *statDirTextReader) ResolveFresh(p string) (transport.Ref, error) {
	if r.freshErr != nil {
		return transport.Ref{}, r.freshErr
	}
	return transport.Ref{Path: p, Pinned: true}, nil
}

// TestFolderCheckBackendErrorTexts proves the exact StatDir error strings used
// by TestFrontendFolderCheckErrors. StartScan's own tests pin its friendlier
// missing-folder and not-a-folder translations.
func TestFolderCheckBackendErrorTexts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		path   string
		reader *statDirTextReader
		want   string
	}{
		{
			name: "missing", path: "/data/missing",
			reader: &statDirTextReader{statErr: &nfs41.StatusError{Op: "stat", Path: "/data/missing", Status: nfs41.NFS4ERR_NOENT}},
			want:   `directory "/data/missing" does not exist`,
		},
		{
			name: "file", path: "/data/readme.txt",
			reader: &statDirTextReader{attr: transport.Attr{Kind: transport.KindRegular}},
			want:   `directory "/data/readme.txt" is not a directory`,
		},
		{
			name: "child below a file", path: "/data/readme.txt/child",
			reader: &statDirTextReader{freshErr: &nfs41.StatusError{Op: "resolve /data/readme.txt/child", Status: nfs41.NFS4ERR_NOTDIR}},
			want:   `resolve directory "/data/readme.txt/child": nfs41: resolve /data/readme.txt/child : NFS4ERR_NOTDIR (20)`,
		},
		{
			name: "stat permission", path: "/data/private",
			reader: &statDirTextReader{statErr: &nfs41.StatusError{Op: "stat", Path: "/data/private", Status: nfs41.NFS4ERR_ACCESS}},
			want:   `directory "/data/private": nfs41: stat /data/private: NFS4ERR_ACCESS (13)`,
		},
		{
			name: "lookup permission", path: "/data/private",
			reader: &statDirTextReader{freshErr: &nfs41.StatusError{Op: "lookup", Path: "/data/private", Status: nfs41.NFS4ERR_ACCESS}},
			want:   `resolve directory "/data/private": nfs41: lookup /data/private: NFS4ERR_ACCESS (13)`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := speccapture.CheckWorkDir(tc.reader, tc.path, "directory")
			if err == nil || err.Error() != tc.want {
				t.Fatalf("CheckWorkDir error = %v, want %q", err, tc.want)
			}
		})
	}
}
