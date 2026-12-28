// rate.mjs — shared count, elapsed-time and throughput formatting for live
// progress and persisted reports. Invalid timing or counts produce no invented
// result. Formatting is deliberately locale-independent.

function validCount(value) {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0;
}

// groupedFixed is the one number formatter used by every count, rate and
// elapsed value. Hand-written comma grouping keeps output stable regardless of
// the machine locale; toFixed supplies small-value precision and BigInt keeps
// large finite integers out of exponent notation.
function groupedFixed(value, decimals) {
  const number = typeof value === 'number' && Number.isFinite(value) ? value : 0;
  const absolute = Math.abs(number);
  if (absolute >= 1e21) {
    const whole = BigInt(Math.trunc(absolute)).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
    return (number < 0 ? '-' : '') + whole;
  }
  const fixed = absolute.toFixed(decimals);
  const parts = fixed.split('.');
  const whole = parts[0].replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  const fraction = (parts[1] || '').replace(/0+$/, '');
  return (number < 0 ? '-' : '') + whole + (fraction ? '.' + fraction : '');
}

export function formatCount(value) {
  const number = typeof value === 'number' && Number.isFinite(value) ? Math.trunc(value) : 0;
  return groupedFixed(number, 0);
}

export function formatElapsed(seconds) {
  return groupedFixed(seconds, 1);
}

export function formatRate(value) {
  const rate = typeof value === 'number' && Number.isFinite(value) ? value : 0;
  if (rate > 0 && rate < 0.1) return '<0.1';
  return groupedFixed(rate, rate >= 100 ? 0 : 1);
}

const longestProgressSeconds = new Map();

function monotonicProgressSeconds(progress, seconds) {
  const id = progress.id;
  if (id === undefined || id === null || id === '') return seconds;
  const key = typeof id + ':' + String(id);
  const longest = Math.max(longestProgressSeconds.get(key) || 0, seconds);
  longestProgressSeconds.set(key, longest);
  return longest;
}

// rateLines returns zero, one or two complete UI lines. Progress uses
// elapsedMs; reports use elapsedNs. Apply adds a separately labelled written
// rate only when its written count is present and valid.
export function rateLines(options) {
  const opts = options || {};
  const progress = opts.progress || null;
  const report = opts.report || null;
  const source = progress || report || {};
  const enumerated = source.enumerated !== undefined ? source.enumerated : source.counts && source.counts.enumerated;
  if (!validCount(enumerated)) return [];
  const elapsedValue = progress ? source.elapsedMs : source.elapsedNs;
  if (typeof elapsedValue !== 'number' || !Number.isFinite(elapsedValue) || elapsedValue <= 0) return [];
  let seconds = elapsedValue / (progress ? 1000 : 1e9);
  if (progress) seconds = monotonicProgressSeconds(source, seconds);
  const elapsed = seconds < 1 ? 'under 1 s' : formatElapsed(seconds) + ' s';
  if (seconds < 1) {
    return [progress
      ? formatCount(enumerated) + ' objects seen · ' + elapsed + ' elapsed · too short to measure'
      : 'Total time: ' + elapsed + ' · too short to measure'];
  }
  if (progress) {
    const average = enumerated / seconds;
    return [formatCount(enumerated) + ' objects seen · ' + elapsed + ' elapsed · ' + formatRate(average) + ' objects/s average'];
  }
  const stopped = source.complete === false || source.verdict === 'cancelled';
  const seenLabel = 'Objects seen per second' + (stopped ? ' (until it stopped)' : '');
  const lines = ['Total time: ' + elapsed + ' · ' + seenLabel + ': ' + formatRate(enumerated / seconds)];
  if (opts.apply) {
    const written = source.counts && source.counts.written;
    if (validCount(written)) {
      const writtenLabel = 'Objects written per second' + (stopped ? ' (until it stopped)' : '');
      lines.push(writtenLabel + ': ' + formatRate(written / seconds));
    }
  }
  return lines;
}
