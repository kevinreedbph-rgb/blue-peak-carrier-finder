'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { applyCarrierAgeRangeFilter } = require('./carrier-age-filter');

test('builds exact parameterized age bounds for every scanner age range', () => {
  for (const [value, older, younger] of [
    ['range-1-2', 2, 1], ['range-2-4', 4, 2], ['range-4-6', 6, 4],
    ['range-6-8', 8, 6], ['range-8-10', 10, 8], ['range-10-12', 12, 10]
  ]) {
    const where = [], args = [];
    assert.equal(applyCarrierAgeRangeFilter(value, where, args), true);
    assert.deepEqual(args, [older, younger]);
    assert.match(where[0], />= CURRENT_DATE - \(\$1 \* INTERVAL '1 month'\)/);
    assert.match(where[1], /< CURRENT_DATE - \(\$2 \* INTERVAL '1 month'\)/);
  }
});

test('keeps the 1-2 truck rule for age ranges wholly within five months', () => {
  for (const value of ['range-1-2', 'range-2-4']) {
    const where = [], args = [];
    applyCarrierAgeRangeFilter(value, where, args);
    assert.equal(where.includes('c.truck_units IN (1,2)'), true);
  }
});

test('applies the 1-2 truck rule only to the under-five-month part of 4-6', () => {
  const where = [], args = [];
  applyCarrierAgeRangeFilter('range-4-6', where, args);
  assert.equal(where.some(x => x.includes('OR c.truck_units IN (1,2)')), true);
});

test('does not restrict truck count for ranges wholly older than five months', () => {
  for (const value of ['range-6-8', 'range-8-10', 'range-10-12']) {
    const where = [], args = [];
    applyCarrierAgeRangeFilter(value, where, args);
    assert.equal(where.some(x => x.includes('truck_units')), false);
  }
});

test('rejects unknown or malformed age ranges without changing query state', () => {
  const where = [], args = [];
  assert.equal(applyCarrierAgeRangeFilter('range-3-5', where, args), false);
  assert.deepEqual(where, []);
  assert.deepEqual(args, []);
});
