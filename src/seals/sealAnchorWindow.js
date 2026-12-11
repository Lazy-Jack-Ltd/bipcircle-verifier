/**
 * sealAnchorWindow.js — VERIFIERFIX3 (REQ-VFIX3-002, D-NEW-VERIFIERFIX3, Grok review H finding 9). ONE window bounds
 * how far apart the reserve and the supply may be.
 *
 * The supply is read at the anchor: XRPL obligations at the anchor transaction's ledger, ERC-20 totalSupply() at the
 * last Ethereum block at or before the anchor close time. Before this, each seal was judged only against the
 * producer-chosen witness asOfDate (48 hours either side), and the asOfDate against the close time (another 48 hours
 * either side), so a reserve and the supply it backed could be about 96 hours apart and still PASS. Here each summed
 * seal's SIGNED time is judged against the anchor close time itself:
 *
 *   close - reserveAtAnchor.maxSealBeforeCloseHours  <=  signed time  <=  close + reserveAtAnchor.maxSealAfterCloseSeconds
 *
 * The after allowance only covers XRPL close time rounding; the witness is hashed into the anchor, so an honest seal is
 * never signed after the anchor closed. A seal outside the window, or an anchor with no close time, cannot back the
 * supply: RESERVE_SEAL_OUTSIDE_ANCHOR_WINDOW, which the supply stage reports as INCONCLUSIVE (never PASS).
 */

'use strict';

import { POLICY } from '../config/policy.js';

export const RESERVE_SEAL_OUTSIDE_ANCHOR_WINDOW = 'RESERVE_SEAL_OUTSIDE_ANCHOR_WINDOW';
const HOUR_MS = 3600 * 1000;

function outside(message) {
  const err = new Error(`${RESERVE_SEAL_OUTSIDE_ANCHOR_WINDOW}: ${message}`);
  err.code = RESERVE_SEAL_OUTSIDE_ANCHOR_WINDOW;
  return err;
}

/**
 * Throws RESERVE_SEAL_OUTSIDE_ANCHOR_WINDOW unless the seal's signed time `sealMs` lies inside the one window around
 * `closeTimeMs`. `window` defaults to POLICY.reserveAtAnchor.
 */
export function checkSealAtAnchor({ eventId, sealTs, sealMs, closeTimeMs, window = POLICY.reserveAtAnchor }) {
  if (!Number.isFinite(closeTimeMs)) {
    throw outside(`the anchor transaction has no close time, so seal ${eventId} cannot be shown to be from the time the supply was read.`);
  }
  const close = new Date(closeTimeMs).toISOString();
  const earliestMs = closeTimeMs - window.maxSealBeforeCloseHours * HOUR_MS;
  const latestMs = closeTimeMs + window.maxSealAfterCloseSeconds * 1000;
  if (!Number.isFinite(sealMs) || sealMs < earliestMs) {
    throw outside(`seal ${eventId} was signed ${sealTs}, more than ${window.maxSealBeforeCloseHours} hours before the anchor closed (${close}), where the supply was read. A reserve that old cannot back that supply.`);
  }
  if (sealMs > latestMs) {
    throw outside(`seal ${eventId} was signed ${sealTs}, after the anchor that publishes it closed (${close}, allowance ${window.maxSealAfterCloseSeconds} s). An anchored witness cannot hold a seal from after the anchor.`);
  }
}
