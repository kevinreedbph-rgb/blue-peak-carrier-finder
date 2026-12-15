'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { normalizeFmcsaScanMode, isTruckCountEligibleForScan } = require('./scanner-policy');

const NOW = new Date('2026-12-15T12:00:00.000Z');

test('normalizes all scanner modes shown in the dashboard', () => {
  for (const mode of ['today', 'last-5-months', 'five-plus-months', 'all-active', 'age-1-2', 'age-2-4', 'age-4-6', 'age-5-6', 'age-6-7', 'age-7-8', 'age-8-9', 'age-9-10', 'age-10-11', 'age-11-12', 'age-12-13', 'older-12', 'age-6-8', 'age-8-10', 'age-10-12']) {
    assert.equal(normalizeFmcsaScanMode(mode), mode);
  }
});

test('falls back safely for unknown scanner modes', () => {
  assert.equal(normalizeFmcsaScanMode('age-3-5'), 'last-5-months');
  assert.equal(normalizeFmcsaScanMode(''), 'last-5-months');
});

test('applies the 1-2 truck rule to young MCs, including the 1-2 month scan', () => {
  assert.equal(isTruckCountEligibleForScan('age-1-2', '2026-10-15', 1, NOW), true);
  assert.equal(isTruckCountEligibleForScan('age-1-2', '2026-10-15', 2, NOW), true);
  assert.equal(isTruckCountEligibleForScan('age-1-2', '2026-10-15', 3, NOW), false);
});

test('does not restrict truck count for MCs older than five months', () => {
  assert.equal(isTruckCountEligibleForScan('five-plus-months', '2026-06-15', 0, NOW), true);
  assert.equal(isTruckCountEligibleForScan('age-6-8', '2026-05-15', 40, NOW), true);
  assert.equal(isTruckCountEligibleForScan('age-5-6', '2026-06-15', 40, NOW), true);
  assert.equal(isTruckCountEligibleForScan('age-4-6', '2026-08-15', 1, NOW), true);
  assert.equal(isTruckCountEligibleForScan('older-12', '2025-01-01', 40, NOW), true);
});

test('the 4-6 month scanner applies the truck rule only to its under-five-month portion', () => {
  assert.equal(isTruckCountEligibleForScan('age-4-6', '2026-08-15', 3, NOW), false);
  assert.equal(isTruckCountEligibleForScan('age-4-6', '2026-06-15', 3, NOW), true);
});
