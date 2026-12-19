package main

import (
	"fmt"
	"testing"
)

// TestFrontendAclView exercises frontend/aclview.mjs — the pure module behind
// the Build spec phase-2 ACL view (docs/design-gui-linear-flow.md section
// 13.2) — with node, the way frontend_flow_test.go drives the other pure
// modules. The rules asserted here:
//
//   - parseAce reads the stored "type:flags:who:perms" grammar (internal/
//     nfs4acl): A/D/U/L types, the g flag marks a group principal, the I flag
//     marks an inherited entry;
//   - the special principals become Owner/Group/Everyone labels; everything
//     else shows the text as stored;
//   - permission chars become the plain words of the task's table; "full
//     control" replaces them ONLY for the exact full set;
//   - inheritance phrases name f/d/n/i and "this object only";
//   - a line that cannot be parsed never throws: it comes back
//     {type:'unknown', raw} so the screen can show the raw text;
//   - modeText renders "0770 (rwxrwx---)" and no mode for the 0 sentinel;
//   - rulesSummary is the two "The spec will apply" sentences with entry
//     counts, plus the two "what this view cannot show" notes.
//
// Skips (like the other frontend tests) when node is absent.
func TestFrontendAclView(t *testing.T) {
	url := frontendModuleURL(t, "aclview.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { parseAce, modeText, rulesSummary } from %q;

// ---------- types and principals ----------
{
  const a = parseAce('A:fd:OWNER@:rwaDxtTcCoy');
  eq('allow type', a.type, 'allow');
  eq('owner label', a.whoLabel, 'Owner (owner@)');
  eq('owner who as stored', a.who, 'OWNER@');
  eq('raw carried', a.raw, 'A:fd:OWNER@:rwaDxtTcCoy');
  eq('fd inherit words', a.inherit, ['files', 'subfolders']);
  eq('fd is not inherited-flagged', a.inherited, false);
  // The 11-char mask is NOT the full 14-char set: words, never "full control".
  // Words follow the task's grammar order (r w a n N x D t T d c C o y).
  eq('rwaDxtTcCoy words', a.perms, ['read', 'write', 'append', 'execute', 'delete child', 'read attributes', 'write attributes', 'read permissions', 'change permissions', 'take ownership', 'synchronize']);

  const d = parseAce('D::EVERYONE@:waDdo');
  eq('deny type', d.type, 'deny');
  eq('everyone label', d.whoLabel, 'Everyone (everyone@)');
  eq('no f/d is this object only', d.inherit, ['this object only']);
  eq('deny words', d.perms, ['write', 'append', 'delete child', 'delete', 'take ownership']);

  eq('audit type', parseAce('U:fdS:EVERYONE@:wadD').type, 'audit');
  eq('alarm type', parseAce('L::OWNER@:r').type, 'alarm');
}

// ---------- the g flag: group principals ----------
{
  const named = parseAce('A:fdg:GROUP@:rxtncy');
  eq('group special keeps its label', named.whoLabel, 'Group (group@)');
  const g = parseAce('A:fdg:storage-admins@testdrive.local:rxtncy');
  eq('g flag names a group', g.whoLabel, 'Group storage-admins@testdrive.local');
  const u = parseAce('A:fd:alice@example.com:r');
  eq('no g flag stays as stored', u.whoLabel, 'alice@example.com');
  const n = parseAce('A:fd:10010:rwaDxtTcCoy');
  eq('numeric who as stored', n.whoLabel, '10010');
  // Specials arrive upper-case on the wire; the label match is by name.
  eq('lower-case OWNER@ matches', parseAce('A::owner@:r').whoLabel, 'Owner (owner@)');
}

// ---------- the I flag: inherited entries ----------
{
  const a = parseAce('A:fdInI:EVERYONE@:rxtncy');
  eq('I flag marks inherited', a.inherited, true);
  ok('I flag phrase in inherit list', a.inherit.indexOf('inherited from a parent') >= 0);
  ok('n flag phrase', a.inherit.indexOf('do not pass further') >= 0);
  const plain = parseAce('A:fd:OWNER@:r');
  eq('no I flag is not inherited', plain.inherited, false);
}

// ---------- i flag ----------
{
  const a = parseAce('A:i:OWNER@:r');
  ok('i phrase present', a.inherit.indexOf('only inherited by children (not this object)') >= 0);
}

// ---------- permissions: full control is exact-set only ----------
{
  const full = parseAce('A:fd:OWNER@:rwanNxDtTdcCoy'); // all 14 chars: r w a n N x D t T d c C o y
  eq('the full 14-char set is full control', full.perms, ['full control']);
  eq('full set really is 14 chars', 'rwanNxDtTdcCoy'.length, 14);
  const near = parseAce('A::OWNER@:rwaDxtTcCoy'); // the common 11-char mask
  ok('the common mask is NOT collapsed', near.perms.indexOf('full control') < 0);
  eq('empty perms is an empty word list', parseAce('A::OWNER@:').perms, []);
  eq('dup chars dedupe', parseAce('A::OWNER@:rrr').perms, ['read']);
}

// ---------- unknown lines never throw ----------
{
  const cases = ['garbage', '', 'A:z:OWNER@:r', 'X::OWNER@:r', '::::', null, undefined, 7, {}];
  for (const c of cases) {
    const a = parseAce(c);
    eq('unknown type for ' + JSON.stringify(c), a.type, 'unknown');
    if (typeof c === 'string') eq('raw carried for ' + JSON.stringify(c), a.raw, c);
  }
  // A colon in the tail keeps the line parseable (SplitN semantics): the
  // colon itself is not a perm char, but valid chars around it are kept.
  const t = parseAce('A::10010:r:x');
  eq('tail colon keeps type', t.type, 'allow');
  eq('tail colon keeps valid perms', t.perms, ['read', 'execute']);
}

// ---------- modeText ----------
{
  eq('0770 folder', modeText(0o770), '0770 (rwxrwx---)');
  eq('0660 file', modeText(0o660), '0660 (rw-rw----)');
  eq('0755', modeText(0o755), '0755 (rwxr-xr-x)');
  eq('0007', modeText(0o007), '0007 (------rwx)');
  eq('setuid digit kept', modeText(0o4770), '4770 (rwxrwx---)');
  eq('the 0 sentinel renders nothing', modeText(0), '');
  eq('null renders nothing', modeText(null), '');
  eq('undefined renders nothing', modeText(undefined), '');
  // JSON carries uint32 as a number; a large value keeps its low 12 bits.
  eq('high bits masked', modeText(0o1000000 + 0o770), '0770 (rwxrwx---)');
}

// ---------- rulesSummary ----------
{
  const rs = rulesSummary(['A::OWNER@:r', 'D::EVERYONE@:w', 'A::10010:r'], ['A::OWNER@:r']);
  eq('summary line 1', rs.lines, [
    'Every folder under the folder to repair gets the folder permissions (3 entries).',
    'Every file gets the file permissions (1 entries).',
  ]);
  eq('notes are the two stated facts', rs.notes, [
    'Owner and group ids are not read by this tool; the Owner and Group entries are shown.',
    'SMB-only state (protected, auto-inherit) is not visible over NFS; inherited flags are shown per entry.',
  ]);
  eq('missing arrays count zero', rulesSummary(undefined, null).lines, [
    'Every folder under the folder to repair gets the folder permissions (0 entries).',
    'Every file gets the file permissions (0 entries).',
  ]);
}

ok('every string check passed', true);
report();
`, url)
	runNodeDriver(t, "aclview.mjs", driver)
}
