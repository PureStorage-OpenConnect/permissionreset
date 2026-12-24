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
  const seconds = progress ? source.elapsedMs / 1000 : source.elapsedNs / 1e9;
  if (typeof seconds !== 'number' || !Number.isFinite(seconds) || seconds <= 0) return [];
  const elapsed = numberText(seconds);
  if (seconds < 1) {
    return [progress
      ? String(enumerated) + ' objects seen · ' + elapsed + ' s elapsed · too short to measure'
      : 'Total time: ' + elapsed + ' s · too short to measure'];
  }
  if (progress) {
    const average = enumerated / seconds;
    return [String(enumerated) + ' objects seen · ' + elapsed + ' s elapsed · ' + numberText(average) + ' objects/s average'];
  }
  const stopped = source.complete === false || source.verdict === 'cancelled';
  const seenLabel = 'Objects seen per second' + (stopped ? ' (until it stopped)' : '');
  const lines = ['Total time: ' + elapsed + ' s · ' + seenLabel + ': ' + numberText(enumerated / seconds)];
  if (opts.apply) {
    const written = source.counts && source.counts.written;
    if (validCount(written)) {
      const writtenLabel = 'Objects written per second' + (stopped ? ' (until it stopped)' : '');
      lines.push(writtenLabel + ': ' + numberText(written / seconds));
    }
  }
  return lines;
}
