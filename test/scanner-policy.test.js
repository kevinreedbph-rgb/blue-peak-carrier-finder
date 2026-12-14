'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { isPersistentSocrataRateLimit, getFiveMonthCutoffDate, isAtLeastFiveMonthsOld } = require('../scanner-policy');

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
