// renderkeep preserves interaction state when innerHTML replaces a screen.
// The DOM and roots are injected so the boundary can be tested without a
// browser. No state is kept in this module: every call uses a fresh snapshot.

// View position and focus destination are different clocks. Dialog changes
// alter focus destination without invalidating the underlying view's scroll.
export function renderViewKey(state, applyPhase) {
  const s = state || {};
  const current = s.flow && s.flow.current;
  return JSON.stringify([
    s.fatal ? 'fatal' : '',
    current,
    !!s.scanEdit,
    s.applySub || '',
    current === 'apply' ? applyPhase || '' : '',
    s.err ? 'error' : '',
  ]);
}

export function renderScreenKey(state) {
  const s = state || {};
  const dialog = s.dialog;
  return JSON.stringify([
    renderViewKey(s),
    dialog ? [
      dialog.tree ? 'tree' : 'browse',
      dialog.kind || '',
      dialog.field || '',
      dialog.root || '',
    ] : null,
  ]);
}

function attr(node, name) {
  return node && typeof node.getAttribute === 'function' ? node.getAttribute(name) : null;
}

function isSelectedRow(node) {
  if (node && node.classList && typeof node.classList.contains === 'function' && node.classList.contains('is-selected')) return true;
  return /\bis-selected\b/.test(attr(node, 'class') || '');
}

function findSelected(roots) {
  for (const root of roots) {
    if (!root || typeof root.querySelectorAll !== 'function') continue;
    const rows = root.querySelectorAll('[data-action="tree-select"]') || [];
    for (let i = 0; i < rows.length; i++) {
      if (isSelectedRow(rows[i])) return rows[i];
    }
  }
  return null;
}

function focusPane(node) {
  const pane = node && typeof node.closest === 'function' ? node.closest('[data-focus-pane]') : null;
  return attr(pane, 'data-focus-pane');
}

// captureRenderState records names and selection ranges, never replacement-
// node references. Rendered field values remain authoritative on restore.
export function captureRenderState(roots, doc) {
  const rootList = (roots || []).filter(Boolean);
  const snapshot = { focus: null, scroll: [], details: [], window: null };
  const active = doc && doc.activeElement;
  if (active) {
    snapshot.focus = {
      id: active.id || '',
      pane: focusPane(active),
      selection: typeof active.selectionStart === 'number' && typeof active.selectionEnd === 'number' ? {
        start: active.selectionStart,
        end: active.selectionEnd,
        direction: active.selectionDirection || 'none',
      } : null,
    };
  }
  for (const root of rootList) {
    if (typeof root.querySelectorAll !== 'function') continue;
    const panes = root.querySelectorAll('[data-scroll]') || [];
    for (let i = 0; i < panes.length; i++) {
      const name = attr(panes[i], 'data-scroll');
      if (name && typeof panes[i].scrollTop === 'number') snapshot.scroll.push({ name, top: panes[i].scrollTop });
    }
    const disclosures = root.querySelectorAll('details[data-keep]:not([data-logs])') || [];
    for (let i = 0; i < disclosures.length; i++) {
      const key = attr(disclosures[i], 'data-keep');
      if (key && disclosures[i].open) snapshot.details.push(key);
    }
  }
  const win = doc && doc.defaultView;
  if (win && typeof win.scrollTo === 'function') {
    snapshot.window = { x: win.pageXOffset || 0, y: win.pageYOffset || 0 };
  }
  return snapshot;
}

function restoreScroll(snapshot, roots, doc, viewChanged, skipName, skipWindow) {
  for (const saved of snapshot.scroll) {
    if (saved.name === skipName) continue;
    // Main pane positions belong to the underlying view. Dialog scroll has
    // its own lifecycle and is restored independently of that view change.
    if (viewChanged && saved.name !== 'dialog-list') continue;
    for (const root of roots) {
      if (!root || typeof root.querySelectorAll !== 'function') continue;
      const panes = root.querySelectorAll('[data-scroll]') || [];
      for (let i = 0; i < panes.length; i++) {
        if (attr(panes[i], 'data-scroll') === saved.name) panes[i].scrollTop = saved.top;
      }
    }
  }
  const win = doc && doc.defaultView;
  if (!viewChanged && !skipWindow && snapshot.window && win && typeof win.scrollTo === 'function') {
    win.scrollTo(snapshot.window.x, snapshot.window.y);
  }
}

function restoreDetails(snapshot, roots) {
  for (const root of roots) {
    if (!root || typeof root.querySelectorAll !== 'function') continue;
    const disclosures = root.querySelectorAll('details[data-keep]:not([data-logs])') || [];
    for (let i = 0; i < disclosures.length; i++) {
      if (snapshot.details.indexOf(attr(disclosures[i], 'data-keep')) < 0) continue;
      // The attribute is canonical in both the DOM and the tag-level fake.
      disclosures[i].setAttribute('open', '');
    }
  }
}

function canFocus(node) {
  if (!node || node.disabled || node.hidden) return false;
  if (attr(node, 'hidden') !== null || attr(node, 'aria-hidden') === 'true') return false;
  if (typeof node.closest === 'function' && node.closest('[inert]')) return false;
  const closed = typeof node.closest === 'function' ? node.closest('details:not([open])') : null;
  if (closed && !(String(node.tagName).toUpperCase() === 'SUMMARY' && node.parentElement === closed)) return false;
  return true;
}

function nearestPaneControl(roots, pane) {
  if (!pane) return null;
  const selector = 'button:not([disabled]), input:not([disabled]), textarea:not([disabled]), select:not([disabled]), summary';
  for (const root of roots) {
    if (!root || typeof root.querySelectorAll !== 'function') continue;
    const controls = root.querySelectorAll(selector) || [];
    for (let i = 0; i < controls.length; i++) {
      if (focusPane(controls[i]) === pane && canFocus(controls[i])) return controls[i];
    }
  }
  return null;
}

function headingTarget(roots, doc) {
  const dialogRoot = roots[1];
  const dialogTarget = dialogRoot && typeof dialogRoot.querySelector === 'function'
    ? dialogRoot.querySelector('[tabindex="-1"]')
    : null;
  return dialogTarget || (doc && doc.getElementById('screen-heading')) || null;
}

function focusTarget(node, preventScroll) {
  if (!canFocus(node) || typeof node.focus !== 'function') return false;
  if (preventScroll) node.focus({ preventScroll: true });
  else node.focus(); // a real view change lets the heading scroll into view
  return true;
}

function restoreCaret(node, selection) {
  if (!selection || !node || typeof node.setSelectionRange !== 'function') return;
  const length = String(node.value || '').length;
  const start = Math.max(0, Math.min(selection.start, length));
  const end = Math.max(0, Math.min(selection.end, length));
  try { node.setSelectionRange(start, end, selection.direction); } catch (e) { /* non-text inputs */ }
}

// revealRowWithMargin puts the whole selected row and 16 px of breathing room
// inside its scroller. Native nearest-block can stop at the row's exact edge,
// which clips focus outlines at narrow widths.
function revealRowWithMargin(selected, scroller) {
  if (!scroller || typeof scroller.scrollTop !== 'number' || typeof scroller.clientHeight !== 'number') return false;
  const margin = 16;
  let top = typeof selected.offsetTop === 'number' ? selected.offsetTop : 0;
  let height = typeof selected.offsetHeight === 'number' ? selected.offsetHeight : 0;
  if (typeof selected.getBoundingClientRect === 'function' && typeof scroller.getBoundingClientRect === 'function') {
    const rowRect = selected.getBoundingClientRect();
    const paneRect = scroller.getBoundingClientRect();
    top = rowRect.top - paneRect.top + scroller.scrollTop;
    height = typeof rowRect.height === 'number' ? rowRect.height : height;
  }
  if (top - margin < scroller.scrollTop) {
    scroller.scrollTop = Math.max(0, top - margin);
  } else if (top + height + margin > scroller.scrollTop + scroller.clientHeight) {
    scroller.scrollTop = Math.max(0, top + height + margin - scroller.clientHeight);
  } else {
    return false;
  }
  return true;
}

// restoreRenderState applies a snapshot after replacement. Explicit focusId
// retains the controller's existing navigation requests. Only a lost control
// inside the Build tree may fall back to the selected tree row.
export function restoreRenderState(snapshot, roots, doc, options) {
  if (!snapshot) return;
  const rootList = (roots || []).filter(Boolean);
  const opts = options || {};
  restoreDetails(snapshot, rootList);
  restoreScroll(snapshot, rootList, doc, !!opts.viewChanged);

  const saved = snapshot.focus;
  let target = null;
  if (opts.focusId && doc && typeof doc.getElementById === 'function') {
    const requested = doc.getElementById(opts.focusId);
    if (canFocus(requested)) target = requested;
  }
  if (!target && !opts.screenChanged && saved && saved.id && doc) {
    const replacement = doc.getElementById(saved.id);
    if (canFocus(replacement)) target = replacement;
  }
  if (!target && saved && !opts.screenChanged) {
    if (saved.pane === 'build-tree') {
      const selected = findSelected(rootList);
      if (canFocus(selected)) target = selected;
    }
    if (!target) target = nearestPaneControl(rootList, saved.pane);
  }
  if (!target && (opts.screenChanged || opts.focusId || saved)) {
    const heading = headingTarget(rootList, doc);
    if (canFocus(heading)) target = heading;
  }

  if (target) {
    focusTarget(target, !opts.viewChanged);
    if (!opts.viewChanged && saved && saved.id === target.id) restoreCaret(target, saved.selection);
  }

  let revealedScroll = '';
  let didReveal = false;
  if (opts.revealSelected) {
    const selected = findSelected(rootList);
    if (selected && typeof selected.scrollIntoView === 'function') {
      const scroller = typeof selected.closest === 'function' ? selected.closest('[data-scroll]') : null;
      revealedScroll = attr(scroller, 'data-scroll') || '';
      if (!revealRowWithMargin(selected, scroller) && typeof selected.scrollIntoView === 'function') {
        selected.scrollIntoView({ block: 'nearest' });
      }
      didReveal = true;
    }
  }

  // Repair focus/reveal side effects without undoing the selected row's own
  // reveal. With no reveal, every saved position is restored again.
  restoreScroll(snapshot, rootList, doc, !!opts.viewChanged, revealedScroll, didReveal);
}
