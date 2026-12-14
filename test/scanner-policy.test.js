'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { isPersistentSocrataRateLimit } = require('../scanner-policy');

test('persistent Socrata 429 is classified as a rate limit', () => {
  assert.equal(isPersistentSocrataRateLimit({ code: 'FMCSA_RATE_LIMITED' }), true);
});

test('ordinary upstream failures are not classified as rate limits', () => {
  assert.equal(isPersistentSocrataRateLimit(new Error('HTTP 503')), false);
  assert.equal(isPersistentSocrataRateLimit({ code: 'FMCSA_SCAN_STOPPED' }), false);
  assert.equal(isPersistentSocrataRateLimit(null), false);
});
