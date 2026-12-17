// Which lines a finished scan's result banner shows, and how each one reads.
//
// A report's warnings are notices the run could not close out -- today, a
// disposable probe directory the client left in the tree because it could not
// prove the directory was its own, so it warned instead of deleting. They arrive
// with ANY verdict, including "all match". Printed in the same style as the
// server/export header line, a warning inside a green success banner reads as
// part of the success, which is the opposite of what it is for. So every line
// here carries a flag the caller styles on: a warning gets the banner's warning
// look (the same amber the nothing-compared verdict uses for its whole banner),
// and every other line keeps the plain body style.
//
// This lives in its own module, for the same reason scanid.mjs does: app.js is a
// browser module whose load touches the document, so node can syntax-check it
// but cannot import it to exercise a rule inside. Here the rule is plain data,
// and the GUI's frontend test can assert exactly what a report turns into.

export function reportBannerLines(rep, errorText) {
  const report = rep || {};
  const lines = [];
  (report.warnings || []).forEach((w) => lines.push({ text: String(w), warn: true }));
  (report.incomplete || []).forEach((r) => lines.push({ text: String(r), warn: false }));
  if (errorText) lines.push({ text: String(errorText), warn: false });
  return lines;
}
