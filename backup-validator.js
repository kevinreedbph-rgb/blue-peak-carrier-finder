'use strict';
// Read-only validation of a blue-peak-postgres-data-snapshot JSON file.
// Never writes to a database; used for dry-run compatibility checks before any approved restore.

const FORMAT = 'blue-peak-postgres-data-snapshot';

function validateSnapshot(snapshot, liveSchema) {
  const errors = [], warnings = [], summary = {};
  if (!snapshot || typeof snapshot !== 'object') return { ok: false, errors: ['Snapshot is not a JSON object.'], warnings, summary };
  if (snapshot.format !== FORMAT) errors.push('Unexpected format.');
  if (snapshot.version !== 1) errors.push('Unsupported version.');
  if (!Array.isArray(snapshot.tables)) { errors.push('Missing tables array.'); return { ok: false, errors, warnings, summary }; }
  const seen = new Set();
  for (const t of snapshot.tables) {
    if (!t || typeof t.name !== 'string' || !Array.isArray(t.rows) || !Array.isArray(t.columns)) { errors.push('Malformed table entry.'); continue; }
    if (seen.has(t.name)) errors.push('Duplicate table ' + t.name);
    seen.add(t.name);
    summary[t.name] = t.rows.length;
    if (t.rowCount !== t.rows.length) errors.push('Row count mismatch in ' + t.name);
    const live = liveSchema && liveSchema[t.name];
    if (liveSchema && !live) { warnings.push('Table ' + t.name + ' does not exist in the live schema.'); continue; }
    if (live) {
      const cols = new Set(t.columns.map(c => c.column_name));
      for (const c of cols) if (!live.includes(c)) errors.push(t.name + ': column ' + c + ' not in live schema.');
      for (const c of live) if (!cols.has(c)) warnings.push(t.name + ': live column ' + c + ' missing from snapshot.');
    }
  }
  return { ok: errors.length === 0, errors, warnings, summary };
}

module.exports = { FORMAT, validateSnapshot };
