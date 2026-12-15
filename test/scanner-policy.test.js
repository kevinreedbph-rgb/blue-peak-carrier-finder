'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { isPersistentSocrataRateLimit, getFiveMonthCutoffDate, isAtLeastFiveMonthsOld, isTruckCountEligibleForScan, getStatesToScan } = require('../scanner-policy');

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

test('5+ month eligibility includes cutoff date and older grants only', () => {
  const now = new Date('2026-12-15T12:00:00Z');
  assert.equal(isAtLeastFiveMonthsOld('2026-07-15', now), true);
  assert.equal(isAtLeastFiveMonthsOld('2026-07-14', now), true);
  assert.equal(isAtLeastFiveMonthsOld('2026-07-16', now), false);
  assert.equal(isAtLeastFiveMonthsOld(null, now), false);
  assert.equal(isAtLeastFiveMonthsOld('unknown', now), false);
});


test('daily and zero-to-five scans require one or two truck units', () => {
  const now = new Date('2026-12-15T12:00:00Z');
  assert.equal(isTruckCountEligibleForScan('today', '2026-12-15', 1, now), true);
  assert.equal(isTruckCountEligibleForScan('today', '2026-12-15', 2, now), true);
  assert.equal(isTruckCountEligibleForScan('today', '2026-12-15', 3, now), false);
  assert.equal(isTruckCountEligibleForScan('today', '2026-12-15', null, now), false);
  assert.equal(isTruckCountEligibleForScan('last-5-months', '2026-10-01', 1, now), true);
  assert.equal(isTruckCountEligibleForScan('last-5-months', '2026-10-01', 4, now), false);
});

test('the four-to-six month scan applies the small-fleet rule only through five months', () => {
  const now = new Date('2026-12-15T12:00:00Z');
  assert.equal(isTruckCountEligibleForScan('age-4-6', '2026-07-15', 2, now), true);
  assert.equal(isTruckCountEligibleForScan('age-4-6', '2026-07-15', 5, now), false);
  assert.equal(isTruckCountEligibleForScan('age-4-6', '2026-07-14', 5, now), true);
  assert.equal(isTruckCountEligibleForScan('age-6-8', '2026-06-01', 10, now), true);
});

test('all requested month bands accept their mode and apply truck rules only through five months', () => {
  const now = new Date('2026-12-15T12:00:00Z');
  assert.equal(isTruckCountEligibleForScan('age-2-4', '2026-09-15', 2, now), true);
  assert.equal(isTruckCountEligibleForScan('age-2-4', '2026-09-15', 3, now), false);
  assert.equal(isTruckCountEligibleForScan('age-4-6', '2026-07-15', 1, now), true);
  assert.equal(isTruckCountEligibleForScan('age-4-6', '2026-07-15', 3, now), false);
  assert.equal(isTruckCountEligibleForScan('age-4-6', '2026-06-15', 18, now), true);
  assert.equal(isTruckCountEligibleForScan('age-6-8', '2026-05-15', 18, now), true);
  assert.equal(isTruckCountEligibleForScan('age-8-10', '2026-03-15', 18, now), true);
  assert.equal(isTruckCountEligibleForScan('age-10-12', '2026-01-15', 18, now), true);
});

test('five-plus and older month ranges have no truck-count restriction', () => {
  const now = new Date('2026-12-15T12:00:00Z');
  assert.equal(isTruckCountEligibleForScan('five-plus-months', '2020-01-01', 18, now), true);
  assert.equal(isTruckCountEligibleForScan('age-8-10', '2026-03-01', 12, now), true);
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
