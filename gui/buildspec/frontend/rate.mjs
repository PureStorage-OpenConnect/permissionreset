// rate.mjs — shared elapsed-time and throughput formatting for live progress
// and persisted reports. Invalid timing or counts produce no invented result.

function validCount(value) {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0;
}

function numberText(value) {
  const rounded = Math.round(value * 100) / 100;
  if (value > 0 && rounded === 0) return '<0.01';
  return String(rounded);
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
  const elapsed = seconds < 1 ? 'under 1 s' : numberText(seconds) + ' s';
  if (seconds < 1) {
    return [progress
      ? String(enumerated) + ' objects seen · ' + elapsed + ' elapsed · too short to measure'
      : 'Total time: ' + elapsed + ' · too short to measure'];
  }
  if (progress) {
    const average = enumerated / seconds;
    return [String(enumerated) + ' objects seen · ' + elapsed + ' elapsed · ' + numberText(average) + ' objects/s average'];
  }
  const stopped = source.complete === false || source.verdict === 'cancelled';
  const seenLabel = 'Objects seen per second' + (stopped ? ' (until it stopped)' : '');
  const lines = ['Total time: ' + elapsed + ' · ' + seenLabel + ': ' + numberText(enumerated / seconds)];
  if (opts.apply) {
    const written = source.counts && source.counts.written;
    if (validCount(written)) {
      const writtenLabel = 'Objects written per second' + (stopped ? ' (until it stopped)' : '');
      lines.push(writtenLabel + ': ' + numberText(written / seconds));
    }
  }
  return lines;
}
