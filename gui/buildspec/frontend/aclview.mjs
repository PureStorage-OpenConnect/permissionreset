// aclview.mjs — turns the stored NFSv4 ACE lines ("type:flags:who:perms",
// the grammar of internal/nfs4acl.ParseACELine) into the plain words the
// Build spec screen shows (docs/design-gui-linear-flow.md section 13.2), plus
// the mode text and the "The spec will apply" sentences. Pure: strings and
// numbers in, strings out; no DOM, so `node` asserts its exact shape (see
// frontend_aclview_test.go). This module produces TEXT ONLY — every value it
// returns still goes through screens.esc() before reaching the DOM.
//
// The rules, stated once:
//   - a line this module cannot parse never throws: it comes back as
//     {type:'unknown', raw} and the screen shows the raw text;
//   - a friendly summary ("full control") replaces the word list ONLY where
//     the set is exactly the full text-grammar set; every other set lists its
//     words, so the screen never paraphrases permissions it did not read.

// PERM_WORDS is the text grammar of internal/nfs4acl (permCharToMask), in the
// order the words are shown. One word per character; the character IS the key
// the server reports.
const PERM_WORDS = [
  ['r', 'read'],
  ['w', 'write'],
  ['a', 'append'],
  ['n', 'read named attributes'],
  ['N', 'write named attributes'],
  ['x', 'execute'],
  ['D', 'delete child'],
  ['t', 'read attributes'],
  ['T', 'write attributes'],
  ['d', 'delete'],
  ['c', 'read permissions'],
  ['C', 'change permissions'],
  ['o', 'take ownership'],
  ['y', 'synchronize'],
];
const PERM_WORD = {};
for (const [ch, word] of PERM_WORDS) PERM_WORD[ch] = word;
const FULL_SET_SIZE = PERM_WORDS.length; // 14: every char the text grammar has

// ACE types, as internal/nfs4acl typeCharToVal maps them.
const TYPE_WORD = { A: 'allow', D: 'deny', U: 'audit', L: 'alarm' };

// The flag characters internal/nfs4acl accepts. S/F (audit on success / on
// failure) parse but have no plain-word phrase here: audit entries are
// refused by the flow anyway, and their raw lines stay visible under Details.
const KNOWN_FLAGS = new Set(['f', 'd', 'n', 'i', 'S', 'F', 'g', 'I']);

// parseAce reads one stored line. On anything it cannot make sense of (wrong
// shape, unknown type char) it returns {type:'unknown', raw} — never throws.
export function parseAce(line) {
  const raw = String(line === undefined || line === null ? '' : line);
  // SplitN(":", 4) semantics: the first three colons split the fields; a
  // colon inside the perms field (which the grammar never uses, but a
  // corrupted line might) keeps the tail intact instead of failing the split.
  const parts = raw.split(':');
  if (parts.length < 4) return { type: 'unknown', raw };
  const type = TYPE_WORD[parts[0]];
  if (!type) return { type: 'unknown', raw };
  const flagStr = parts[1];
  for (const ch of flagStr) {
    if (!KNOWN_FLAGS.has(ch)) return { type: 'unknown', raw }; // corrupted flags: show raw, never guess
  }
  const who = parts[2];
  const permStr = parts.slice(3).join(':');

  const has = (ch) => flagStr.indexOf(ch) >= 0;
  const group = has('g');
  const inherited = has('I');

  // Principal: the three special names get their plain label; anything else
  // is shown exactly as stored, with the group flag carried into the words.
  // The specials arrive upper-case ("OWNER@"); the match is by name, and the
  // label is fixed text so the screen never shows a case the grammar did not
  // define.
  const lower = who.toLowerCase();
  let whoLabel;
  if (lower === 'owner@') whoLabel = 'Owner (owner@)';
  else if (lower === 'group@') whoLabel = 'Group (group@)';
  else if (lower === 'everyone@') whoLabel = 'Everyone (everyone@)';
  else if (group) whoLabel = 'Group ' + who;
  else whoLabel = who;

  // Permissions: the set of recognized chars, shown in grammar order. The
  // collapse to "full control" is exact-set only; anything else lists words.
  const set = new Set();
  for (const ch of permStr) {
    if (PERM_WORD[ch]) set.add(ch); // an unknown perm char is skipped, not fatal
  }
  let perms;
  if (set.size === FULL_SET_SIZE) {
    perms = ['full control'];
  } else {
    perms = [];
    for (const [ch, word] of PERM_WORDS) if (set.has(ch)) perms.push(word);
  }

  // Inheritance flags, stated as facts (design 13.2's wording lives in
  // inheritText): an inheritable ACE applies to the CURRENT object too
  // unless 'i' (inherit-only) is set — the old "this object only" phrase hid
  // that f/d entries apply here AND pass down. 'n' stops the entry one level
  // lower; an 'i' entry with neither f nor d inherits nothing and applies to
  // nothing: it has no effect at all, and the screen must say so.
  const flagF = has('f');
  const flagD = has('d');
  const flagN = has('n');
  const flagI = has('i');
  const noEffect = flagI && !flagF && !flagD;

  return { type, who, whoLabel, perms, flagF, flagD, flagN, flagI, noEffect, inherited, raw };
}

// inheritText words the parsed entry's inheritance for the screen, in two
// parts: what it applies to HERE, and what it is also inherited BY.
// objectWord names the exemplar kind ("folder" or "file"). The I flag (the
// entry arrived from a parent) is not part of this text — the entry row
// carries its own "(inherited)" mark. Returns [] when there is nothing
// inheritance-shaped to say.
//
// A FILE has no children for f/d/n to act on: on the file panel these flags
// are only STORED on the entry (they ride along from where the entry was
// created; they propagate nothing from a file). The file wording states them
// as stored facts and claims no propagation — "also inherited by" /
// "not passed further down" describe directory entries only.
export function inheritText(parsed, objectWord) {
  if (!parsed || parsed.type === 'unknown') return [];
  if (parsed.noEffect) return ['this entry has no effect (inherit-only with no inheritance)'];
  const word = String(objectWord || 'object');
  const parts = [];
  if (!parsed.flagI) parts.push('applies to: this ' + word);
  const kids = [];
  if (parsed.flagF) kids.push('files');
  if (parsed.flagD) kids.push('subfolders');
  if (word === 'file') {
    const stored = kids.slice();
    if (parsed.flagN) stored.push('no propagation');
    if (stored.length) parts.push('inheritance flags stored: ' + stored.join(', '));
    return parts;
  }
  if (kids.length) parts.push('also inherited by: ' + kids.join(', '));
  if (parsed.flagN) parts.push('not passed further down');
  return parts;
}

// modeText renders the mode the server reported the way an ls -l would:
// "0770 (rwxrwx---)", with the special bits in BOTH forms — a fourth octal
// digit ("1770") and the matching s/S/t/T in the symbolic string (setuid and
// setgid set the execute slot to s, or S when the execute bit is absent;
// sticky sets it to t, or T without execute). 0 is a REAL mode: "0000
// (----------)" — nobody may do anything — and is never shown as missing.
// Only missing data (undefined/null) returns the empty string, which the
// screen words as "not available".
export function modeText(mode) {
  if (mode === undefined || mode === null || mode === '') return '';
  const m = Number(mode);
  if (!isFinite(m) || m < 0) return '';
  const bits = (m >>> 0) & 0o7777;
  // sp: the special bit for this triad; onChar/offChar: what the execute slot
  // shows when the bit is set (with and without the execute bit itself).
  const tri = (v, sp, onChar, offChar) =>
    (v & 4 ? 'r' : '-') +
    (v & 2 ? 'w' : '-') +
    (sp ? (v & 1 ? onChar : offChar) : (v & 1 ? 'x' : '-'));
  const special = (bits >> 9) & 7; // setuid / setgid / sticky, as one octal digit
  const rwx =
    tri((bits >> 6) & 7, !!(special & 4), 's', 'S') +
    tri((bits >> 3) & 7, !!(special & 2), 's', 'S') +
    tri(bits & 7, !!(special & 1), 't', 'T');
  const three = (bits & 0o777).toString(8).padStart(3, '0');
  return special.toString(8) + three + ' (' + rwx + ')';
}

// SMB_STATE_NOTE states which inheritance facts an NFS ACL read cannot show.
// Both the capture summary and the per-object ACL view use the same wording.
export const SMB_STATE_NOTE =
  'SMB-only state (protected, auto-inherit) is not visible over NFS; inherited flags are shown per entry.';

// rulesSummary is the "The spec will apply" block: the two result sentences
// (entry counts from the two example ACLs) and the note of what this view
// cannot show (design 13.2's closing paragraph — SMB-only state is not read
// over NFS, so the screen states that instead of guessing). The owner/group
// ids the old second note disclaimed are now read per exemplar and shown in
// the panels (ownerText), so that note is gone; what the read cannot answer
// per field it states in place, not as a global disclaimer.
export function rulesSummary(dirAces, fileAces) {
  const dn = Array.isArray(dirAces) ? dirAces.length : 0;
  const fn = Array.isArray(fileAces) ? fileAces.length : 0;
  return {
    lines: [
      'Every folder under the folder to repair gets the folder permissions (' + dn + ' entries).',
      'Every file gets the file permissions (' + fn + ' entries).',
    ],
    notes: [SMB_STATE_NOTE],
  };
}

// ownerText words one exemplar's owner and group ids for its panel. The
// input is the read's owner object {uid, gid, uidState, gidState} (the
// server's answer, carried through CaptureResult.dirOwner / fileOwner); each
// field has three states and the states are independent — the owner can be a
// name while the group is a numeric id.
//
// The ids arrive as DECIMAL STRINGS, never JSON numbers: a server id is an
// int64 and JS numbers are float64, so anything above 2^53-1 would land
// silently rounded. The string is printed digit-for-digit and is NEVER put
// through Number() — coercion is exactly what loses the precision.
//
//   - 'ok': the value must be a string of ASCII digits (/^[0-9]+$/) —
//     "Owner id: 1000". Anything else — a number, null, undefined, '',
//     a sign, spaces, markup — degrades to "not available" rather than
//     showing a coerced, rounded, or invented id;
//   - 'name': the server answered with a name, not a numeric id, for that
//     field — stated as such, and no number is shown (the Go side sends ''
//     for the id in this state; the old -1 sentinel never crosses the wire);
//   - 'unavailable' — and any unrecognized or missing state, including a
//     missing owner object: the read could not be made (kernel transport,
//     unproven read, changed object, or read failure). "not available",
//     never a guess.
//
// Returns {owner, group} as plain text. Fixed words everywhere: the only
// dynamic part is a validated digit string, so nothing server-shaped reaches
// the screen raw; screens still esc()s the result like every other value.
export function ownerText(owner) {
  const o = owner && typeof owner === 'object' ? owner : {};
  const field = (value, state, word) => {
    if (state === 'name') return word + ': a name, not a numeric id';
    if (state !== 'ok') return word + ' id: not available';
    // A digit string only, validated as text. No Number(), no BigInt: a
    // JSON number (typeof 'number') was already rounded by the parser if it
    // needed rounding, and null/undefined must never become 0. A leading
    // '-' or '+' fails the class, so no negative can render either.
    if (typeof value !== 'string' || !/^\d+$/.test(value)) return word + ' id: not available';
    return word + ' id: ' + value;
  };
  return {
    owner: field(o.uid, o.uidState, 'Owner'),
    group: field(o.gid, o.gidState, 'Group'),
  };
}

// objectSummary is the selected object's one-line identity: its kind, the
// exact mode words already used by the ACL panels, both ownership fields, and
// their source. It makes no access claim beyond the values ReadObject returned.
export function objectSummary(view) {
  const v = view && typeof view === 'object' ? view : {};
  const kind = v.kind === 'dir' ? 'Folder' : v.kind === 'file' ? 'File' : 'Object';
  const mode = modeText(v.mode);
  const owner = ownerText(v.owner);
  return kind + ': mode ' + (mode || 'not available') + '; ' + owner.owner + '; ' + owner.group + '. Read from the server.';
}

// groupEntries keeps stored ACE order within own and inherited groups. Unknown
// lines stay with the object's own entries: without a parseable flags field
// there is no basis to call them inherited.
export function groupEntries(dacl) {
  const groups = { own: [], inherited: [] };
  if (!Array.isArray(dacl)) return groups;
  for (const line of dacl) {
    const parsed = parseAce(line);
    groups[parsed.inherited ? 'inherited' : 'own'].push(line);
  }
  return groups;
}
