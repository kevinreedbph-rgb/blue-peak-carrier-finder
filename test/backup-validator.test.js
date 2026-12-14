'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { validateSnapshot } = require('../backup-validator');

const good = () => ({ format: 'blue-peak-postgres-data-snapshot', version: 1, tables: [{ name: 'carriers', rowCount: 1, columns: [{ column_name: 'id' }], rows: [{ id: 1 }] }] });

test('valid snapshot passes and reports row counts only', () => {
  const r = validateSnapshot(good(), { carriers: ['id', 'mc_number'] });
  assert.equal(r.ok, true);
  assert.deepEqual(r.summary, { carriers: 1 });
  assert.equal(r.warnings.length, 1);
});
test('wrong format, count mismatch, unknown column are rejected', () => {
  assert.equal(validateSnapshot({ format: 'x' }).ok, false);
  const s = good(); s.tables[0].rowCount = 5;
  assert.equal(validateSnapshot(s).ok, false);
  assert.equal(validateSnapshot(good(), { carriers: ['mc_number'] }).ok, false);
});
