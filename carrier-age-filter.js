'use strict';

function applyCarrierAgeRangeFilter(ageValue, where, args) {
  const match = /^range-(1|2|4|6|8|10)-(2|4|6|8|10|12)$/.exec(String(ageValue || ''));
  if (!match || !Array.isArray(where) || !Array.isArray(args)) return false;

  const youngerMonths = Number(match[1]);
  const olderMonths = Number(match[2]);
  if (youngerMonths >= olderMonths) return false;

  args.push(olderMonths);
  where.push('c.authority_start_date >= CURRENT_DATE - ($' + args.length + " * INTERVAL '1 month')");
  args.push(youngerMonths);
  where.push('c.authority_start_date < CURRENT_DATE - ($' + args.length + " * INTERVAL '1 month')");

  if (olderMonths <= 5) {
    where.push('c.truck_units IN (1,2)');
  } else if (youngerMonths < 5) {
    where.push("(c.authority_start_date < CURRENT_DATE - INTERVAL '5 months' OR c.truck_units IN (1,2))");
  }

  return true;
}

module.exports = { applyCarrierAgeRangeFilter };
