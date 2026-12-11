/**
 * anchorFreshness.js — VERIFIERFIX2 B2 (REQ-VFIX2-001, D-1044). The witness date must be close to the
 * time the anchor transaction actually closed on the ledger.
 *
 * Seal freshness (onchain.js) judges each seal against the witness asOfDate, and the asOfDate is chosen by the
 * producer. On its own that let an old witness, with its old asOfDate and old seals, be anchored again much later and
 * still look fresh. The ledger's close time of the anchor transaction is the one time here no producer chooses, so
 * the asOfDate (start of that UTC day) must lie within POLICY.anchorFreshness.maxAsOfDistanceHours of it. Outside the
 * window, or with no close time at all, the verdict cannot be PASS: INCONCLUSIVE.
 *
 * VERIFIERFIX3 (REQ-VFIX3-002, D-NEW-VERIFIERFIX3, review H finding 9): the window is one sided. A witness whose date
 * starts after its anchor closed covers a day that had not begun when it was published, so it is out of window too.
 */

'use strict';

import { POLICY } from '../config/policy.js';

const HOUR_MS = 3600 * 1000;

/** Writes result.stages.freshness and, when the anchor cannot be shown fresh, an inconclusive entry. */
export function checkAnchorFreshness(result, { asOfDate, closeTimeMs }) {
  const windowHours = POLICY.anchorFreshness.maxAsOfDistanceHours;
  if (!Number.isFinite(closeTimeMs)) {
    result.stages.freshness = { ok: null, asOfDate, closeTime: null, windowHours };
    result.inconclusive.push({
      stage: 'freshness',
      reason: 'ANCHOR_CLOSE_TIME_MISSING: the anchor transaction carries no ledger close time (date), so the witness date cannot be checked against when the anchor was published. The verdict cannot be PASS.',
    });
    return;
  }
  const closeTime = new Date(closeTimeMs).toISOString();
  const asOfMs = Date.parse(`${asOfDate}T00:00:00Z`);
  const distanceHours = (closeTimeMs - asOfMs) / HOUR_MS;
  const ok = Number.isFinite(asOfMs) && distanceHours >= 0 && distanceHours <= windowHours;
  result.stages.freshness = { ok: ok ? true : null, asOfDate, closeTime, windowHours };
  if (!ok) {
    result.inconclusive.push({
      stage: 'freshness',
      reason: `ANCHOR_ASOF_OUT_OF_WINDOW: the witness covers ${asOfDate} but its anchor transaction closed at ${closeTime}, ${distanceHours < 0 ? 'before that day began' : `more than ${windowHours} hours later`}. Reserve evidence published that far from its date may be a replay of an older witness, so the verdict cannot be PASS.`,
    });
  }
}
