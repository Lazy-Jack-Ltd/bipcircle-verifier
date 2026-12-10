/**
 * publishedVerdict.js — what the issuer's OWN status word (Memo 1) does to this verifier's verdict.
 *
 *   clean     nothing: the reserve comparison decides.
 *   surplus   nothing on its own (D-183, D-694: a reserve above supply is never FAIL). After the reserve comparison, this verifier's
 *             own figures must show reserves AT OR ABOVE supply in the named cell; then the surplus is stated as a note. A shortfall,
 *             even one inside a declared tolerance, contradicts the issuer's word and is FAIL. A cell that was not compared is
 *             INCONCLUSIVE.
 *   drift     FAIL: the anchored record is itself evidence of a discrepancy.
 *   coverage, or a word this release does not know: INCONCLUSIVE.
 */

'use strict';

import { PUBLISHED_CLEAN_VERDICTS, PUBLISHED_SURPLUS_VERDICTS, PUBLISHED_DRIFT_VERDICTS, PUBLISHED_COVERAGE_VERDICTS } from './attestationRecord.js';

export function gradePublishedVerdict(result, record) {
  const { verdict, currency, asOfDate } = record;
  if (PUBLISHED_CLEAN_VERDICTS.has(verdict) || PUBLISHED_SURPLUS_VERDICTS.has(verdict)) return;
  if (PUBLISHED_DRIFT_VERDICTS.has(verdict)) {
    result.failures.push({
      stage: 'record',
      reason: `PUBLISHED_VERDICT_DRIFT: the anchored record itself declares verdict '${verdict}' for the ${currency} cell — the issuer's own attestation records a detected discrepancy on ${asOfDate}. This transaction is evidence of drift, not of backing.`,
    });
    return;
  }
  result.inconclusive.push({
    stage: 'record',
    reason: `PUBLISHED_VERDICT_NOT_BALANCED: the anchored record declares verdict '${verdict}' for the ${currency} cell — the issuer's own attestation does not claim the cell was fully verified on ${asOfDate} (coverage/view incomplete${PUBLISHED_COVERAGE_VERDICTS.has(verdict) ? '' : ', or an unrecognised verdict token'}). The verdict cannot be PASS.`,
  });
}

/** Runs after the reserve comparison: a surplus word is only worth what this verifier's own figures show. */
export function gradeSurplusClaim(result, record) {
  if (!record || !PUBLISHED_SURPLUS_VERDICTS.has(record.verdict)) return;
  const supply = result.stages.supply;
  const cell = supply?.verifiedCell ? (supply.cells || []).find((c) => c.currency === supply.verifiedCell) : null;
  if (!cell) {
    result.inconclusive.push({
      stage: 'record',
      reason: `PUBLISHED_SURPLUS_UNCONFIRMED: the anchored record declares '${record.verdict}' for the ${record.currency} cell but this run did not compare that cell's reserves with its supply. The verdict cannot be PASS.`,
    });
    return;
  }
  const surplus = BigInt(cell.reservesMinorUnits) - BigInt(cell.onChainSupplyMinorUnits);
  if (surplus < 0n) {
    result.failures.push({
      stage: 'record',
      reason: `PUBLISHED_SURPLUS_NOT_SEEN: the anchored record declares '${record.verdict}' for the ${record.currency} cell but the signed reserves are ${-surplus} minor units BELOW the on-chain supply.`,
    });
    return;
  }
  result.notes.push({
    code: 'OVER_RESERVED',
    stage: 'record',
    currency: cell.currency,
    decimals: cell.decimals,
    surplusMinorUnits: surplus.toString(),
    reason: `OVER_RESERVED: the issuer discloses a reserve above its liability; this verifier's own figures show ${surplus} minor units (at ${cell.decimals}dp) more in the ${cell.currency} reserve than in issue.`,
  });
}
