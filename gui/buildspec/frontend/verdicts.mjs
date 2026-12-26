// verdicts.mjs — the words a finished run gets, derived only from the report.
// Pure data in, pure data out: no DOM, so `node` can assert the exact wording
// (see frontend_flow_test.go). The wording comes from
// docs/design-gui-linear-flow.md sections 5-8: one plain headline, one plain
// sentence, counts that carry their scope, and actions that match the verdict.
//
// Two families:
//   - scanHeadline: the five scan/Verify verdicts the engine produces
//     ("all match", "mismatches", "nothing-compared", "incomplete",
//     "cancelled" — internal/scan/scan.go). Verify is a scan after a write, so
//     it renders through this same function, never a different claim.
//   - applyHeadline: the four apply verdicts the engine produces ("applied",
//     "partly-applied", "nothing-to-change", "interrupted" —
//     internal/repair/repair.go). Apply counts say Written / Already correct /
//     No rule / Errors, and NEVER "Remaining N": the counter cannot prove what
//     changed, so the number is not shown and not promised.
//
// warningsBlock keeps ONE warnings list for every screen and reuses
// reportlines.mjs, so probe-leftover warnings lead the list under EVERY
// verdict — green included (a probe whose CREATE reply was lost is exactly
// what an interrupted clean-looking run leaves behind).

import { reportBannerLines } from './reportlines.mjs';
import { START_CANCEL_HEADLINE, START_CANCEL_LINE, PREVIEW_STOP_HEADLINE, PREVIEW_STOP_LINE } from './errors.mjs';
import { formatCount } from './rate.mjs';

function countsOf(report) {
  const c = (report && report.counts) || {};
  const n = (v) => (typeof v === 'number' && isFinite(v) ? v : 0);
  return {
    enumerated: n(c.enumerated),
    matched: n(c.matched),
    mismatched: n(c.mismatched),
    noConstraint: n(c.noConstraint),
    unreadableDirs: n(c.unreadableDirs),
    objectErrors: n(c.objectErrors),
  };
}

// scanHeadline maps a scan (or Verify) report to its screen text.
// tone: 'ok' green, 'warn' amber (never green for a result nobody checked),
// 'bad' red, 'neutral' colourless. primaryAction is the step's main button,
// {label, step}; secondaryAction is the smaller companion, or null.
export function scanHeadline(report) {
  const verdict = (report && report.verdict) || '';
  const c = countsOf(report);
  switch (verdict) {
    case 'all match': {
      // Never "every object matched": a partially constrained spec can land
      // on all-match, and the not-compared count says so.
      const counts = [{ label: 'Matched', value: c.matched }];
      if (c.noConstraint > 0) counts.push({ label: 'Not compared', value: c.noConstraint });
      return {
        key: 'all match',
        headline: 'All compared objects matched.',
        line: 'Every object the spec covers matches it, so there is nothing to apply.',
        tone: 'ok',
        counts,
        primaryAction: null,
        secondaryAction: { label: 'Scan again', step: 'scan' },
      };
    }
    case 'mismatches': {
      const counts = [
        { label: 'Mismatched', value: c.mismatched },
        { label: 'Matched', value: c.matched },
      ];
      if (c.noConstraint > 0) counts.push({ label: 'Not compared', value: c.noConstraint });
      return {
        key: 'mismatches',
        headline: 'Some objects differ.',
        line: formatCount(c.mismatched) + ' objects differ from the spec.',
        tone: 'bad',
        counts,
        primaryAction: { label: 'Preview apply', step: 'apply' },
        secondaryAction: { label: 'Scan again', step: 'scan' },
      };
    }
    case 'nothing-compared':
      // A warning style, never a green result: an untested tree must not read
      // as a clean one (the CLI's exit-4 case).
      return {
        key: 'nothing-compared',
        headline: 'Nothing was checked against the spec.',
        line: 'No object matched a rule, so nothing was checked.',
        tone: 'warn',
        counts: [
          { label: 'Enumerated', value: c.enumerated },
          { label: 'Not compared', value: c.noConstraint },
        ],
        primaryAction: { label: 'Review spec', step: 'build' },
        secondaryAction: { label: 'Scan again', step: 'scan' },
      };
    case 'incomplete': {
      const counts = [{ label: 'Unreadable dirs', value: c.unreadableDirs }];
      if (c.objectErrors > 0) counts.push({ label: 'Object errors', value: c.objectErrors });
      if (c.mismatched > 0) counts.push({ label: 'Known mismatches', value: c.mismatched });
      return {
        key: 'incomplete',
        headline: 'Could not check everything.',
        line:
          c.unreadableDirs === 1
            ? '1 directory could not be read, so its contents were not checked.'
            : formatCount(c.unreadableDirs) + ' directories could not be read, so their contents were not checked.',
        tone: 'bad',
        counts,
        primaryAction: { label: 'Scan again', step: 'scan' },
        secondaryAction: null,
      };
    }
    case 'cancelled': {
      const previewStop = !!(report && report.previewStopped);
      const beforeStart = !previewStop && !!(report && report.preflightCancelled);
      return {
        key: 'cancelled',
        headline: previewStop ? PREVIEW_STOP_HEADLINE : beforeStart ? START_CANCEL_HEADLINE : 'Scan stopped.',
        line: previewStop ? PREVIEW_STOP_LINE : beforeStart ? START_CANCEL_LINE : 'The scan was stopped before it finished.',
        tone: 'neutral',
        counts: beforeStart || previewStop ? [] : [{ label: 'Found so far', value: c.enumerated }],
        primaryAction: { label: 'Scan again', step: 'scan' },
        secondaryAction: null,
      };
    }
    default:
      // No verdict: the run was refused before the walk (a guard or a bad
      // spec). Its story is the error text, not a count.
      return {
        key: 'no-result',
        headline: 'No result from this run.',
        line: 'The run stopped before it checked the tree.',
        tone: 'bad',
        counts: [],
        primaryAction: { label: 'Scan again', step: 'scan' },
        secondaryAction: null,
      };
  }
}

function applyCountsOf(report) {
  const c = (report && report.counts) || {};
  const n = (v) => (typeof v === 'number' && isFinite(v) ? v : 0);
  return {
    written: n(c.written),
    alreadyCorrect: n(c.alreadyCorrect),
    noRule: n(c.noRule),
    errors: n(c.errors),
    candidates: n(c.candidates),
  };
}

// applyHeadline maps an apply report to its screen text. Written / Already
// correct / No rule / Errors only — never "Remaining N" (the engine's counter
// cannot prove what still differs, and naming a number would).
export function applyHeadline(report) {
  const verdict = (report && report.verdict) || '';
  const c = applyCountsOf(report);
  switch (verdict) {
    case 'applied': {
      const counts = [
        { label: 'Written', value: c.written },
        { label: 'Already correct', value: c.alreadyCorrect },
      ];
      if (c.noRule > 0) counts.push({ label: 'No rule', value: c.noRule });
      return {
        key: 'applied',
        headline: 'Objects updated.',
        line:
          formatCount(c.written) + ' objects written. ' + formatCount(c.alreadyCorrect) + ' already matched and were left alone.',
        tone: 'ok',
        counts,
        primaryAction: { label: 'Verify', step: 'verify' },
        secondaryAction: null,
      };
    }
    case 'partly-applied': {
      const counts = [
        { label: 'Written', value: c.written },
        { label: 'Already correct', value: c.alreadyCorrect },
        { label: 'No rule', value: c.noRule },
        { label: 'Errors', value: c.errors },
      ];
      return {
        key: 'partly-applied',
        headline: 'Applied, with errors.',
        line: 'Some objects failed. Run a fresh scan before deciding what is next.',
        tone: 'bad',
        counts,
        primaryAction: { label: 'Scan again', step: 'scan' },
        secondaryAction: null,
      };
    }
    case 'nothing-to-change': {
      const counts = [{ label: 'Already correct', value: c.alreadyCorrect }];
      if (c.noRule > 0) counts.push({ label: 'No rule', value: c.noRule });
      return {
        key: 'nothing-to-change',
        headline: 'Already correct.',
        line: 'No object needed a change.',
        tone: 'ok',
        counts,
        primaryAction: { label: 'Verify', step: 'verify' },
        secondaryAction: null,
      };
    }
    case 'interrupted':
      return {
        key: 'interrupted',
        headline: 'Stopped partway — scan again.', // exact design wording; em dash
        line: 'Writes may have completed. The tree is unknown until you scan again.',
        tone: 'bad',
        counts: [{ label: 'Written', value: c.written }],
        primaryAction: { label: 'Scan again', step: 'scan' },
        secondaryAction: null,
      };
    case 'preview':
      // A preview report rendered through the apply headlines (shouldn't
      // normally happen; keep it neutral rather than wrong).
      return {
        key: 'preview',
        headline: 'Preview finished.',
        line: 'This was a dry run. Nothing was written.',
        tone: 'neutral',
        counts: [{ label: 'Candidates', value: c.candidates }],
        primaryAction: null,
        secondaryAction: null,
      };
    default:
      return {
        key: 'no-result',
        headline: 'Apply did not run.',
        line: 'The run stopped before it wrote anything.',
        tone: 'bad',
        counts: [],
        primaryAction: null,
        secondaryAction: null,
      };
  }
}

// shortTime renders the "at 09:12" half of the differed line. An
// unparseable stamp is shown as its raw text rather than dropped.
function shortTime(at) {
  if (!at) return '';
  const d = new Date(at);
  if (isNaN(d.getTime())) return String(at);
  const p = (x) => String(x).padStart(2, '0');
  return p(d.getHours()) + ':' + p(d.getMinutes());
}

// previewSummary words the preview screen. The dry run reads no current
// permissions, so candidates are an UPPER BOUND on what may be written — the
// text says "most that could change", never a promise. The gate carries the
// backend's DifferedAtScan {mismatched, at}: the scan's number on its own
// line, kept separate from candidates because they mean different things.
export function previewSummary(report, gate) {
  const c = applyCountsOf(report);
  const out = {
    candidates: c.candidates,
    candidatesLine: 'Candidates seen: ' + formatCount(c.candidates) + '.',
    upperBound:
      'A dry run reads no current permissions, so this is the most that could change, not a write set.',
    driftNote: 'Already-correct objects are skipped at apply; new or changed objects since the scan may be written.',
    differedLine: null,
  };
  if (gate && typeof gate.mismatched === 'number' && isFinite(gate.mismatched)) {
    const t = shortTime(gate.at);
    out.differedLine = 'Differed at last scan: ' + formatCount(gate.mismatched) + (t ? ' at ' + t : '');
  }
  return out;
}

// warningsBlock is the ONE list every result screen shows under its headline.
// It delegates the ordering to reportlines.mjs (probe-leftover warnings first,
// then the run's own uncheckable reasons, then a surfaced error text) so there
// is exactly one definition of the order, and a warning is flagged as a
// warning under every verdict including "all match". Returns the list of
// {text, warn}; callers count it for the "Warnings (N)" title.
export function warningsBlock(report, errorText) {
  return reportBannerLines(report, errorText);
}
