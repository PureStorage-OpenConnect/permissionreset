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
//   - inheritance is described in two parts — "applies to: this folder/file"
//     (unless i) plus, on a FOLDER, "also inherited by: files/subfolders"
//     (per f/d) and n = "not passed further down"; on a FILE the same f/d/n
//     flags are stated as STORED ("inheritance flags stored: …") because a
//     file has no children to act on — propagation is directory wording;
//     i alone says the entry has no effect;
//   - a line that cannot be parsed never throws: it comes back
//     {type:'unknown', raw} so the screen can show the raw text;
//   - modeText renders "0770 (rwxrwx---)" — 0000 is a REAL mode and renders
//     in full; only undefined/null (missing data) renders nothing;
//   - rulesSummary is the two "The spec will apply" sentences with entry
//     counts, plus the single remaining "what this view cannot show" note
//     (the owner-id disclaimer left when the panels started reading ids);
//   - ownerText words one exemplar's owner/group id read in its three
//     per-field states — numeric id, "a name, not a numeric id", and "not
//     available". Ids cross as DECIMAL STRINGS (int64 loses precision as a
//     JS number), are validated with /^\d+$/ and never coerced through
//     Number(), so null cannot become 0, a number is refused rather than
//     rounded, and no negative ever renders.
//
// Skips (like the other frontend tests) when node is absent.
func TestFrontendAclView(t *testing.T) {
	url := frontendModuleURL(t, "aclview.mjs")
	driver := fmt.Sprintf(nodeHarness+`
import { parseAce, modeText, rulesSummary, inheritText, ownerText, objectSummary, groupEntries } from %q;

// ---------- types and principals ----------
{
  const a = parseAce('A:fd:OWNER@:rwaDxtTcCoy');
  eq('allow type', a.type, 'allow');
  eq('owner label', a.whoLabel, 'Owner (owner@)');
  eq('owner who as stored', a.who, 'OWNER@');
  eq('raw carried', a.raw, 'A:fd:OWNER@:rwaDxtTcCoy');
  // An f/d entry applies HERE too AND passes down — two parts, never just
  // "files, subfolders" alone (the inheritable-ACE review).
  eq('fd words: this folder + inherited by', inheritText(a, 'folder'), ['applies to: this folder', 'also inherited by: files, subfolders']);
  // A FILE has no children for f/d to act on: on the file panel the flags
  // are stated as STORED, and no propagation is claimed (review round 2,
  // item 9 — "also inherited by" is directory wording only).
  eq('fd on the file panel states stored flags, not propagation', inheritText(a, 'file'), ['applies to: this file', 'inheritance flags stored: files, subfolders']);
  eq('fd is not inherited-flagged', a.inherited, false);
  // The 11-char mask is NOT the full 14-char set: words, never "full control".
  // Words follow the task's grammar order (r w a n N x D t T d c C o y).
  eq('rwaDxtTcCoy words', a.perms, ['read', 'write', 'append', 'execute', 'delete child', 'read attributes', 'write attributes', 'read permissions', 'change permissions', 'take ownership', 'synchronize']);

  const d = parseAce('D::EVERYONE@:waDdo');
  eq('deny type', d.type, 'deny');
  eq('everyone label', d.whoLabel, 'Everyone (everyone@)');
  eq('no f/d applies only here', inheritText(d, 'file'), ['applies to: this file']);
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

// ---------- the I flag: inherited entries (row mark, not a phrase) ----------
{
  const a = parseAce('A:fdInI:EVERYONE@:rxtncy');
  eq('I flag marks inherited', a.inherited, true);
  // The I flag rides the row's "(inherited)" mark; the inheritance text keeps
  // to the entry's OWN reach: applies here, passes down, stops after that.
  eq('fdInI text', inheritText(a, 'folder'), ['applies to: this folder', 'also inherited by: files, subfolders', 'not passed further down']);
  eq('n flag fact', a.flagN, true);
  const plain = parseAce('A:fd:OWNER@:r');
  eq('no I flag is not inherited', plain.inherited, false);
}

// ---------- i flag: inherit-only ----------
{
  // i with neither f nor d: inherit-only with nothing to inherit into it —
  // the entry has NO effect, and "applies to: ..." would be a lie.
  const a = parseAce('A:i:OWNER@:r');
  eq('i-only has no effect', a.noEffect, true);
  eq('i-only text says no effect', inheritText(a, 'folder'), ['this entry has no effect (inherit-only with no inheritance)']);
  // i WITH f/d: children get it, the object itself does NOT.
  const iff = parseAce('A:if:GROUP@:rxtncy');
  eq('if is not no-effect', iff.noEffect, false);
  eq('if skips the applies-here part', inheritText(iff, 'folder'), ['also inherited by: files']);
  const ifd = parseAce('A:id:GROUP@:r');
  eq('id names subfolders only', inheritText(ifd, 'folder'), ['also inherited by: subfolders']);
  eq('i fact carried', iff.flagI, true);
}

// ---------- FILE entries: f/d/n are stored facts, never propagation ----------
{
  // Review round 2, item 9: a file has no children for these flags to act
  // on. The file panel states what is STORED on the entry and claims no
  // inheritance; the propagation wording belongs to directory entries only.
  const fdn = parseAce('A:fdn:EVERYONE@:r');
  eq('fdn on a file lists all three stored', inheritText(fdn, 'file'), ['applies to: this file', 'inheritance flags stored: files, subfolders, no propagation']);
  const nOnly = parseAce('A:n:OWNER@:r');
  eq('n alone on a file is still just stored', inheritText(nOnly, 'file'), ['applies to: this file', 'inheritance flags stored: no propagation']);
  const dOnly = parseAce('A:d:GROUP@:r');
  eq('d alone on a file says stored subfolders', inheritText(dOnly, 'file'), ['applies to: this file', 'inheritance flags stored: subfolders']);
  // The same line on a FOLDER keeps the propagation wording: the file
  // phrasing follows the object the entry sits on, not the entry itself.
  eq('the folder wording is untouched', inheritText(fdn, 'folder'), ['applies to: this folder', 'also inherited by: files, subfolders', 'not passed further down']);
  // No inheritance flags at all: still nothing to say (unchanged).
  eq('a flag-free file entry adds nothing', inheritText(parseAce('A::OWNER@:r'), 'file'), ['applies to: this file']);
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
  // MODE 0 IS A REAL MODE: nothing may do anything. It renders in full and is
  // never worded as missing (the old code showed it as "not reported", which
  // stated a permission fact backwards).
  eq('mode 0 is valid', modeText(0), '0000 (---------)');
  // Special bits ride BOTH forms: a fourth octal digit and the symbolic
  // s/S/t/T in the execute slot (S/T when the execute bit is absent).
  eq('setuid digit and s', modeText(0o4770), '4770 (rwsrwx---)');
  eq('setgid digit and s', modeText(0o2770), '2770 (rwxrws---)');
  eq('sticky digit and t', modeText(0o1770), '1770 (rwxrwx--T)');
  eq('setuid without owner exec is S', modeText(0o4660), '4660 (rwSrw----)');
  eq('setgid without group exec is S', modeText(0o2660), '2660 (rw-rwS---)');
  eq('sticky without other exec is T', modeText(0o1660), '1660 (rw-rw---T)');
  eq('all three specials with exec', modeText(0o7777), '7777 (rwsrwsrwt)');
  // MISSING data is its own state — never a rendered mode.
  eq('null is missing, not zero', modeText(null), '');
  eq('undefined is missing, not zero', modeText(undefined), '');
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
  // The ids disclaimer is GONE now that the panels read owner ids per
  // exemplar; only the SMB-only-state note remains. Pinning the exact array
  // so a reintroduced disclaimer fails.
  eq('notes: only the SMB-only-state fact remains', rs.notes, [
    'SMB-only state (protected, auto-inherit) is not visible over NFS; inherited flags are shown per entry.',
  ]);
  ok('no ids-not-read disclaimer anywhere', !rs.notes.some((n) => /ids are not read/i.test(n)));
  eq('missing arrays count zero', rulesSummary(undefined, null).lines, [
    'Every folder under the folder to repair gets the folder permissions (0 entries).',
    'Every file gets the file permissions (0 entries).',
  ]);
}

// ---------- ownerText ----------
{
  // The wire shape (app.go OwnerInfo): ids are DECIMAL STRINGS; '' for any
  // field whose state is not 'ok'. A number would already be float64-rounded
  // by the JSON parser, so numbers are refused outright, never coerced.
  eq('numeric both', ownerText({ uid: '1000', gid: '100', uidState: 'ok', gidState: 'ok' }), {
    owner: 'Owner id: 1000',
    group: 'Group id: 100',
  });
  // Root's id 0 is REAL, never missing.
  eq('id 0 is a real numeric id', ownerText({ uid: '0', gid: '0', uidState: 'ok', gidState: 'ok' }), {
    owner: 'Owner id: 0',
    group: 'Group id: 0',
  });
  // Beyond float64's exact-integer range the string still renders DIGIT FOR
  // DIGIT: 2^53+1 = 9007199254740993, exactly, no rounding, no coercion.
  eq('9007199254740993 renders exactly', ownerText({ uid: '9007199254740993', gid: '100', uidState: 'ok', gidState: 'ok' }), {
    owner: 'Owner id: 9007199254740993',
    group: 'Group id: 100',
  });
  // The same value as a JSON NUMBER has already lost the fight: the value
  // 2**53+1 parses to 9007199254740992 — showing it would state a wrong id —
  // so a typeof-number value is refused without any Number()/String() trip.
  eq('a JSON number id is refused, not coerced', ownerText({ uid: 9007199254740993, gid: 100, uidState: 'ok', gidState: 'ok' }), {
    owner: 'Owner id: not available',
    group: 'Group id: not available',
  });
  // The name state: the server answered with a name for that field. The Go
  // side sends '' alongside it; no number is ever displayed.
  eq('name state words the field', ownerText({ uid: '', gid: '100', uidState: 'name', gidState: 'ok' }), {
    owner: 'Owner: a name, not a numeric id',
    group: 'Group id: 100',
  });
  eq('both name', ownerText({ uid: '', gid: '', uidState: 'name', gidState: 'name' }), {
    owner: 'Owner: a name, not a numeric id',
    group: 'Group: a name, not a numeric id',
  });
  // Unavailable, and every state the read did not actually produce: a
  // missing object, a missing state word, an unknown word. Never a number.
  eq('unavailable state', ownerText({ uid: '1000', gid: '100', uidState: 'unavailable', gidState: 'unavailable' }), {
    owner: 'Owner id: not available',
    group: 'Group id: not available',
  });
  eq('missing owner object', ownerText(undefined), {
    owner: 'Owner id: not available',
    group: 'Group id: not available',
  });
  eq('null owner object', ownerText(null), {
    owner: 'Owner id: not available',
    group: 'Group id: not available',
  });
  eq('unknown state word', ownerText({ uid: '7', gid: '7', uidState: 'ok maybe', gidState: '' }), {
    owner: 'Owner id: not available',
    group: 'Group id: not available',
  });
  // null / undefined / '' under an 'ok' state must say "not available" —
  // NEVER coerce to 0 (Number(null) === 0 is exactly the bug this pins).
  eq('null under ok is not 0', ownerText({ uid: null, gid: undefined, uidState: 'ok', gidState: 'ok' }), {
    owner: 'Owner id: not available',
    group: 'Group id: not available',
  });
  eq('empty string under ok shows nothing', ownerText({ uid: '', gid: '', uidState: 'ok', gidState: 'ok' }), {
    owner: 'Owner id: not available',
    group: 'Group id: not available',
  });
  // Non-digit strings are refused: markup, spaces, signs, separators, NaN.
  eq('markup under ok is refused', ownerText({ uid: '1000<script>', gid: 'NaN', uidState: 'ok', gidState: 'ok' }), {
    owner: 'Owner id: not available',
    group: 'Group id: not available',
  });
  eq('padded or signed digits refused', ownerText({ uid: ' 1000', gid: '+7', uidState: 'ok', gidState: 'ok' }), {
    owner: 'Owner id: not available',
    group: 'Group id: not available',
  });
  // A negative can never render: '-1' fails the digit class outright.
  eq('negative id string under ok is refused', ownerText({ uid: '-1', gid: '1', uidState: 'ok', gidState: 'ok' }), {
    owner: 'Owner id: not available',
    group: 'Group id: 1',
  });
  eq('numeric -1 under ok is refused too', ownerText({ uid: -1, gid: 1, uidState: 'ok', gidState: 'ok' }).owner, 'Owner id: not available');
  // A server-shaped string can never echo: the value is only ever shown when
  // it is pure digits.
  ok('no raw server string can appear', !JSON.stringify(ownerText({ uid: 'alice@x', uidState: 'ok', gidState: 'x' })).includes('alice@x'));
}

// ---------- one-screen ObjectResult summary and DACL groups ----------
{
  eq('object summary uses kind, modeText and ownerText', objectSummary({
    kind: 'file', mode: 0o660,
    owner: { uid: '1000', gid: '100', uidState: 'ok', gidState: 'ok' },
  }), 'File: mode 0660 (rw-rw----); Owner id: 1000; Group id: 100. Read from the server.');
  eq('object summary names a directory', objectSummary({ kind: 'dir' }), 'Folder: mode not available; Owner id: not available; Group id: not available. Read from the server.');
  eq('unknown kind is an object', objectSummary({ kind: 'other', mode: 0 }).startsWith('Object: mode 0000 (---------);'), true);
  eq('DACL split by the I flag', groupEntries([
    'A::OWNER@:r', 'A:I:10010:r', 'garbage', 'D:fdInI:EVERYONE@:w',
  ]), {
    own: ['A::OWNER@:r', 'garbage'],
    inherited: ['A:I:10010:r', 'D:fdInI:EVERYONE@:w'],
  });
  eq('empty or missing DACL groups are empty', groupEntries(null), { own: [], inherited: [] });
}

ok('every string check passed', true);
report();
`, url)
	runNodeDriver(t, "aclview.mjs", driver)
}
