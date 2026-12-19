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

  // Inheritance, in the words of design 13.2. "this object only" is the state
  // of neither f nor d; the I flag also marks the entry (screens.aceItem).
  const inherit = [];
  if (!has('f') && !has('d')) inherit.push('this object only');
  if (has('f')) inherit.push('files');
  if (has('d')) inherit.push('subfolders');
  if (has('n')) inherit.push('do not pass further');
  if (has('i')) inherit.push('only inherited by children (not this object)');
  if (inherited) inherit.push('inherited from a parent');

  return { type, who, whoLabel, perms, inherit, inherited, raw };
}

// modeText renders the mode the server reported the way an ls -l would:
// "0770 (rwxrwx---)". 0 is the backend's "the transport reported no mode"
// sentinel (app.go CaptureResult), so it renders as the empty string and the
// screen says the mode was not reported instead of inventing one.
export function modeText(mode) {
  if (mode === undefined || mode === null) return '';
  const m = Number(mode);
  if (!isFinite(m) || m <= 0) return '';
  const bits = (m >>> 0) & 0o7777;
  const tri = (v) => (v & 4 ? 'r' : '-') + (v & 2 ? 'w' : '-') + (v & 1 ? 'x' : '-');
  const rwx = tri((bits >> 6) & 7) + tri((bits >> 3) & 7) + tri(bits & 7);
  const special = (bits >> 9) & 7; // setuid / setgid / sticky, as one octal digit
  const three = (bits & 0o777).toString(8).padStart(3, '0');
  return special.toString(8) + three + ' (' + rwx + ')';
}

// rulesSummary is the "The spec will apply" block: the two result sentences
// (entry counts from the two example ACLs) and the two notes of what this
// view cannot show (design 13.2's closing paragraph — ids and SMB-only state
// are not read over NFS, so the screen states that instead of guessing).
export function rulesSummary(dirAces, fileAces) {
  const dn = Array.isArray(dirAces) ? dirAces.length : 0;
  const fn = Array.isArray(fileAces) ? fileAces.length : 0;
  return {
    lines: [
      'Every folder under the folder to repair gets the folder permissions (' + dn + ' entries).',
      'Every file gets the file permissions (' + fn + ' entries).',
    ],
    notes: [
      'Owner and group ids are not read by this tool; the Owner and Group entries are shown.',
      'SMB-only state (protected, auto-inherit) is not visible over NFS; inherited flags are shown per entry.',
    ],
  };
}
