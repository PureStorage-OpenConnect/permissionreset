// browse.mjs — state for the one-screen Build spec (design section 14).
// Pure data in, pure data out: no DOM, no API calls and no mutation of the
// input state, so the node-driven Go tests can exercise every transition.
//
// A selection owns a monotonically increasing sequence. Only a read reply for
// the current sequence and selected path may fill the panel; an old reply must
// never draw a different object after the operator has moved on. Any proof
// transition that invalidates reads also advances the sequence, retiring every
// reply from the old proof. Examples survive a proof end, but their cached
// views do not: changedSinceViewed therefore requires a fresh capture to be
// staged before those examples can be accepted.

import { cleanPosix } from './folder.mjs';

export const ARROW_SETTLE_MS = 250;

// testFolderValue is the single draft-field source shared by the renderer,
// action selector and proof launcher. lastDir is proof history, never a draft.
export function testFolderValue(state) {
  return String((state && state.testFolderInput) || '');
}

function treeParentPath(path) {
  const clean = cleanPosix(path);
  if (clean === '/') return '/';
  const index = clean.lastIndexOf('/');
  return index <= 0 ? '/' : clean.slice(0, index);
}

// pathWithinExport applies the export boundary to every typed or navigated
// listing request. A relative path is never a server-side folder, even when
// cleanPosix could make it look absolute.
export function pathWithinExport(root, path) {
  const rootText = String(root || '');
  const pathText = String(path || '');
  if (!rootText.startsWith('/') || !pathText.startsWith('/')) return false;
  const exportRoot = cleanPosix(rootText);
  const candidate = cleanPosix(pathText);
  return exportRoot === '/' || candidate === exportRoot || candidate.startsWith(exportRoot + '/');
}

// treeRowMatches is the one filter predicate used by both tree renderers and
// the in-place DOM filter. Only immediate children of the selected folder are
// candidates; its own row, ancestors, siblings and deeper rows stay untouched.
export function treeRowMatches(tree, path) {
  const model = tree || {};
  const needle = String(model.filter || '').toLowerCase();
  if (!needle) return true;
  const pathText = String(path || '');
  const selected = model.pathIsDir === false ? treeParentPath(model.path || model.root) : String(model.path || model.root || '/');
  const filterAt = cleanPosix(model.filterAt || selected);
  if (treeParentPath(pathText) !== filterAt) return true;
  const name = cleanPosix(pathText).split('/').pop().toLowerCase();
  return name.includes(needle);
}

// initialBrowse returns the state for a new visit to the screen. lastDir is
// only the remembered field default for this app run; it is not a proof. The
// read sequence continues across visits so replies from an old visit are stale.
export function initialBrowse(prev) {
  const proofAttempt = prev ? prev.proofAttempt + 1 : 0;
  return {
    proof: { state: 'none', dir: '', error: '', attempt: proofAttempt },
    selected: null,
    seq: prev ? prev.seq + 1 : 0,
    proofAttempt,
    panel: null,
    cache: {},
    examples: { dir: null, file: null },
    staged: null,
    lastDir: prev && typeof prev.lastDir === 'string' ? prev.lastDir : '',
  };
}

const EVENT_TYPES = new Set([
  'proofStarted',
  'proofPassed',
  'proofExpired',
  'proofFailed',
  'proofEnded',
  'selected',
  'readDone',
  'readFailed',
  'useForFolders',
  'useForFiles',
  'clearExample',
  'staged',
  'stageDropped',
  'newSpec',
]);

function retireReads(state) {
  // Keep the marks, but retire their comparison baselines with the old reads.
  const examples = { ...state.examples };
  for (const which of ['dir', 'file']) {
    if (examples[which]) examples[which] = { ...examples[which], view: null };
  }
  return {
    ...state,
    seq: state.seq + 1,
    panel: null,
    cache: {},
    examples,
    staged: null,
  };
}

// browseReduce applies one event without modifying state. Unknown events and
// inapplicable example buttons return the input object unchanged.
export function browseReduce(state, event) {
  const s = state || initialBrowse();
  if (!event || !EVENT_TYPES.has(event.type)) return s;
  switch (event.type) {
    case 'proofStarted': {
      // Starting a new proof ends the old proof's reads immediately, including
      // when the replacement proof later fails (design 14.10 item 4).
      const proofAttempt = s.proofAttempt + 1;
      return {
        ...retireReads(s),
        proofAttempt,
        proof: { state: 'proving', dir: event.dir || '', error: '', attempt: proofAttempt },
      };
    }
    case 'proofPassed':
      if (event.attempt !== s.proofAttempt || s.proof.state !== 'proving') return s;
      return {
        ...s,
        proof: { state: 'proven', dir: event.dir || '', error: '', attempt: s.proofAttempt, at: event.at || 0, deadline: event.deadline || (event.at || 0) + 900000 },
        lastDir: event.dir || '',
      };
    case 'proofExpired': {
      if (event.attempt !== s.proofAttempt || s.proof.state !== 'proven') return s;
      const proofAttempt = s.proofAttempt + 1;
      return {
        ...retireReads(s),
        staged: s.staged,
        proofAttempt,
        proof: {
          state: 'expired', dir: s.proof.dir || '',
          error: 'Safe-read proof expired. Choose the test folder again.', attempt: proofAttempt, at: s.proof.at || 0, deadline: s.proof.deadline || 0,
        },
      };
    }
    case 'proofFailed':
      if (event.attempt !== s.proofAttempt || s.proof.state !== 'proving') return s;
      return {
        ...retireReads(s),
        proof: {
          state: 'failed', dir: event.dir || '', error: event.error || '', attempt: s.proofAttempt,
        },
      };
    case 'proofEnded': {
      const proofAttempt = s.proofAttempt + 1;
      return {
        ...retireReads(s),
        proofAttempt,
        proof: {
          state: 'none',
          dir: s.proof && typeof s.proof.dir === 'string' ? s.proof.dir : '',
          error: '',
          attempt: proofAttempt,
        },
      };
    }
    case 'selected':
      return {
        ...s,
        selected: { path: event.path, kind: event.kind },
        seq: s.seq + 1,
        panel: null,
      };
    case 'readDone': {
      if (
        event.seq !== s.seq ||
        !s.selected ||
        !event.result ||
        event.result.path !== s.selected.path
      ) {
        return s;
      }
      const examples = { ...s.examples };
      for (const which of ['dir', 'file']) {
        if (examples[which] && examples[which].path === event.result.path) {
          examples[which] = { ...examples[which], view: event.result };
        }
      }
      return {
        ...s,
        examples,
        panel: event.result,
        cache: { ...s.cache, [event.result.path]: event.result },
      };
    }
    case 'readFailed':
      if (event.seq !== s.seq || !s.selected) return s;
      return {
        ...s,
        panel: { path: s.selected.path, kind: s.selected.kind, error: event.error || '' },
      };
    case 'useForFolders':
      if (!s.panel || s.panel.kind !== 'dir' || s.panel.error) return s;
      return {
        ...s,
        examples: { ...s.examples, dir: { path: s.panel.path, view: s.panel } },
        staged: null,
      };
    case 'useForFiles':
      if (!s.panel || s.panel.kind !== 'file' || s.panel.error) return s;
      return {
        ...s,
        examples: { ...s.examples, file: { path: s.panel.path, view: s.panel } },
        staged: null,
      };
    case 'clearExample':
      if (event.which !== 'dir' && event.which !== 'file') return s;
      return {
        ...s,
        examples: { ...s.examples, [event.which]: null },
        staged: null,
      };
    case 'staged':
      return { ...s, staged: event.build };
    case 'stageDropped':
      return { ...s, staged: null };
    case 'newSpec': {
      // Keep the connection-level proof, under a fresh attempt/sequence so old
      // reads cannot settle. Everything derived from marked examples is reset.
      const proofAttempt = s.proofAttempt + 1;
      return {
        ...retireReads(s),
        proofAttempt,
        proof: { ...s.proof, attempt: proofAttempt },
        selected: null,
        examples: { dir: null, file: null },
        staged: null,
      };
    }
    default:
      return s;
  }
}

function sameOwner(a, b) {
  const left = a || {};
  const right = b || {};
  return (
    left.uid === right.uid &&
    left.gid === right.gid &&
    left.uidState === right.uidState &&
    left.gidState === right.gidState
  );
}

// samePermissions is the one byte-level comparison for panel reads, staged
// captures and accepted captures. Owner ids stay strings and retain their
// independent uid/gid states.
export function samePermissions(a, b) {
  const left = a || {};
  const right = b || {};
  return (
    JSON.stringify(left.dacl) === JSON.stringify(right.dacl) &&
    JSON.stringify(left.sacl) === JSON.stringify(right.sacl) &&
    left.mode === right.mode &&
    sameOwner(left.owner, right.owner)
  );
}

// capturePermissions maps CaptureResult's dir/file-prefixed JSON into the same
// shape as ReadObject. Clone arrays and owner so an accepted snapshot cannot
// move if a caller later reuses its capture result.
export function capturePermissions(build, which) {
  if (!build || (which !== 'dir' && which !== 'file')) return null;
  const copy = (value) => Array.isArray(value) ? value.slice() : value;
  const owner = build[which + 'Owner'];
  return {
    dacl: copy(build[which === 'dir' ? 'dirAces' : 'fileAces']),
    sacl: copy(build[which + 'Sacl']),
    mode: build[which + 'Mode'],
    owner: owner && typeof owner === 'object' ? { ...owner } : owner,
  };
}

// changedSinceViewed compares the panel read used to mark an example with the
// fresh BuildSpec result. CaptureResult's JSON calls the DACL fields dirAces /
// fileAces (not dirDacl / fileDacl); SACL, mode and owner use the dir/file
// prefix directly.
export function changedSinceViewed(example, built, which) {
  if (!example || !example.view || !built) return true;
  if (which !== 'dir' && which !== 'file') return true;
  return !samePermissions(example.view, capturePermissions(built, which));
}

// treeTags lists every test/example choice for a row. A test-folder tag exists
// only while that exact path has a live proof. Example marks survive proof end.
// Rows without a test/example tag keep the single read chip: an audited read
// outranks a plain read. Directory listings alone never add a cache entry.
export function treeTags(state, path) {
  const s = state || initialBrowse();
  const examples = s.examples || {};
  const proof = s.proof || {};
  const tags = [];
  if (proof.state === 'proven' && cleanPosix(proof.dir) === cleanPosix(path)) tags.push('Test folder');
  if (examples.dir && examples.dir.path === path) tags.push('Folder example');
  if (examples.file && examples.file.path === path) tags.push('File example');
  if (tags.length) return tags;
  const cached = s.cache && s.cache[path];
  if (!cached) return [];
  if (Array.isArray(cached.sacl) && cached.sacl.length > 0) return ['audited'];
  return ['read'];
}
