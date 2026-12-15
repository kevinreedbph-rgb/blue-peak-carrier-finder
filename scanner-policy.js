'use strict';

const SUPPORTED_FMCSA_SCAN_MODES = new Set([
  'today', 'last-5-months', 'five-plus-months', 'all-active',
  'age-1-2', 'age-2-4', 'age-4-6', 'age-5-6', 'age-6-7', 'age-7-8', 'age-8-9', 'age-9-10', 'age-10-11', 'age-11-12', 'age-12-13', 'age-6-8', 'age-8-10', 'age-10-12', 'older-12'
]);

function normalizeFmcsaScanMode(mode) {
  const value = String(mode || '');
  return SUPPORTED_FMCSA_SCAN_MODES.has(value) ? value : 'last-5-months';
}

function getFiveMonthCutoffDate(now = new Date()) {
  const year = now.getUTCFullYear();
  const month = now.getUTCMonth() - 5;
  const targetYear = year + Math.floor(month / 12);
  const targetMonth = (month % 12 + 12) % 12;
  const day = Math.min(now.getUTCDate(), new Date(Date.UTC(targetYear, targetMonth + 1, 0)).getUTCDate());
  return new Date(Date.UTC(targetYear, targetMonth, day)).toISOString().slice(0, 10);
}

function isAtLeastFiveMonthsOld(grantDate, now = new Date()) {
  if (typeof grantDate !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(grantDate)) return false;
  return grantDate <= getFiveMonthCutoffDate(now);
}

function isTruckCountEligibleForScan(mode, grantDate, truckUnits, now = new Date()) {
  const scanMode = String(mode || '');
  const restrictedByAge = scanMode === 'today' || scanMode === 'last-5-months' ||
    (/^age-(1|2|4|5|6|7|8|9|10|11|12)-(2|4|6|7|8|9|10|11|12|13)$/.test(scanMode) &&
      typeof grantDate === 'string' && grantDate >= getFiveMonthCutoffDate(now));
  if (!restrictedByAge) return true;
  return Number.isInteger(Number(truckUnits)) && [1, 2].includes(Number(truckUnits));
}

function getStatesToScan(states, snapshot) {
  if (!Array.isArray(states) || !states.length) return [];
  if (!snapshot || snapshot.scan_mode !== 'all-active-50' || Number(snapshot.states_completed || 0) >= states.length) return [...states];
  const completed = new Set((Array.isArray(snapshot.results) ? snapshot.results : []).map(x => String(x?.state || '').toUpperCase()));
  return states.filter(state => !completed.has(String(state).toUpperCase()));
}

function isPersistentSocrataRateLimit(error) {
  return Boolean(error && error.code === 'FMCSA_RATE_LIMITED');
}

module.exports = { isPersistentSocrataRateLimit, normalizeFmcsaScanMode, getFiveMonthCutoffDate, isAtLeastFiveMonthsOld, isTruckCountEligibleForScan, getStatesToScan };
