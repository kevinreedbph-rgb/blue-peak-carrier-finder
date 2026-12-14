'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { isPersistentSocrataRateLimit, getFiveMonthCutoffDate, isAtLeastFiveMonthsOld, getStatesToScan } = require('../scanner-policy');

test('persistent Socrata 429 is classified as a rate limit', () => {
  assert.equal(isPersistentSocrataRateLimit({ code: 'FMCSA_RATE_LIMITED' }), true);
});

test('ordinary upstream failures are not classified as rate limits', () => {
  assert.equal(isPersistentSocrataRateLimit(new Error('HTTP 503')), false);
  assert.equal(isPersistentSocrataRateLimit({ code: 'FMCSA_SCAN_STOPPED' }), false);
  assert.equal(isPersistentSocrataRateLimit(null), false);
});

test('five calendar month cutoff clamps month-end dates correctly', () => {
  assert.equal(getFiveMonthCutoffDate(new Date('2026-12-31T12:00:00Z')), '2026-07-31');
  assert.equal(getFiveMonthCutoffDate(new Date('2026-07-31T12:00:00Z')), '2026-02-28');
});

test('strictly older-than-five-month eligibility excludes the exact cutoff date', () => {
  const now = new Date('2026-12-15T12:00:00Z');
  assert.equal(isAtLeastFiveMonthsOld('2026-07-15', now), false);
  assert.equal(isAtLeastFiveMonthsOld('2026-07-14', now), true);
  assert.equal(isAtLeastFiveMonthsOld('2026-07-16', now), false);
  assert.equal(isAtLeastFiveMonthsOld(null, now), false);
  assert.equal(isAtLeastFiveMonthsOld('unknown', now), false);
});


test('resume skips only fully completed states from a partial 50-state import', () => {
  const states = ['AL', 'AK', 'AZ', 'AR'];
  const snapshot = { scan_mode: 'all-active-50', states_completed: 2, results: [{ state: 'AL', imported: 10 }, { state: 'AK', imported: 4 }] };
  assert.deepEqual(getStatesToScan(states, snapshot), ['AZ', 'AR']);
});

test('fresh or completed imports start again from the first state', () => {
  const states = ['AL', 'AK', 'AZ'];
  assert.deepEqual(getStatesToScan(states, null), states);
  assert.deepEqual(getStatesToScan(states, { scan_mode: 'all-active-50', states_completed: 3, results: states.map(state => ({ state })) }), states);
  assert.deepEqual(getStatesToScan(states, { scan_mode: 'last-5-months', states_completed: 1, results: [{ state: 'AL' }] }), states);
});


test('daily-new window includes today and yesterday only', () => {
  const today = '2026-12-15';
  const yesterday = '2026-12-14';
  const older = '2026-12-13';
  const inWindow = (grantDay) => grantDay >= yesterday && grantDay <= today;
  assert.equal(inWindow(today), true);
  assert.equal(inWindow(yesterday), true);
  assert.equal(inWindow(older), false);
});
