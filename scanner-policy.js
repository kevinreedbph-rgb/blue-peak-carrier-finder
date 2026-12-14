'use strict';

function isPersistentSocrataRateLimit(error) {
  return Boolean(error && error.code === 'FMCSA_RATE_LIMITED');
}

module.exports = { isPersistentSocrataRateLimit };
