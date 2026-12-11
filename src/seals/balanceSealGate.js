/**
 * balanceSealGate.js — the checks one balance seal must pass before sumBankReserves (onchain.js) may sum it. Moved
 * out of onchain.js by VERIFIERFIX3 (D-NEW-VERIFIERFIX3) to keep that file under its size limit; the endpoint and
 * witness date checks are unchanged, the anchor window (REQ-VFIX3-002) and the refusal of a seal with no endpoint
 * (REQ-VFIX3-004) are new.
 */

'use strict';

import { POLICY } from '../config/policy.js';
import { checkSealAtAnchor } from './sealAnchorWindow.js';

/** The per-seal gate settings from sumBankReserves opts (defaults from POLICY). */
export function sealGateOf(opts) {
  const asOfDate = typeof opts.asOfDate === 'string' ? opts.asOfDate : null;
  const asOfEpochMs = asOfDate ? Date.parse(`${asOfDate}T00:00:00Z`) : NaN;
  if (asOfDate && Number.isNaN(asOfEpochMs)) {
    throw new Error(`sumBankReserves: witness asOfDate is not a valid date: ${asOfDate}`);
  }
  return {
    asOfDate,
    asOfEpochMs,
    maxSealAgeHours: Number.isFinite(opts.maxSealAgeHours) ? opts.maxSealAgeHours : POLICY.sealFreshness.maxSealAgeHours,
    expectedEndpoint: opts.expectedEndpoint === undefined ? POLICY.sealFreshness.balanceEndpoint : opts.expectedEndpoint,
    // VERIFIERFIX3 (REQ-VFIX3-002): verify() always passes the anchor close time (NaN when the anchor has none, which
    // refuses every seal). A direct library caller that passes none gets no anchor window; such a total is not a verdict.
    anchorWindow: Object.hasOwn(opts, 'anchorCloseTimeMs'),
    anchorCloseTimeMs: opts.anchorCloseTimeMs,
  };
}

/**
 * The checks one balance seal must pass before it can be summed. Moved out of sumBankReservesDetailed unchanged
 * (endpoint, signed time against the witness date) by VERIFIERFIX3, which then added the anchor window (REQ-VFIX3-002)
 * and refuses a seal with NO endpoint (REQ-VFIX3-004).
 */
export function gateBalanceSeal(seal, payload, gate) {
  const { asOfDate, asOfEpochMs, maxSealAgeHours, expectedEndpoint } = gate;
  // POR-SEAL-FRESHNESS-01: a balance seal MUST be from the balance endpoint —
  // reject any bank-kid-signed blob of another endpoint/type being summed as a
  // reserve. Enforced only when the caller pins expectedEndpoint (real flow does).
  // VERIFIERFIX3 (REQ-VFIX3-004, review H finding 11): a seal that names NO endpoint is refused the same way; before,
  // the check ran only when the field was present, so leaving it out skipped it.
  if (expectedEndpoint && payload.endpoint !== expectedEndpoint) {
    throw new Error(`sumBankReserves: seal ${seal.eventId} endpoint '${payload.endpoint}' is not the expected balance endpoint '${expectedEndpoint}' — a non-balance seal must not be counted as a reserve (POR-SEAL-FRESHNESS-01)`);
  }
  // POR-SEAL-FRESHNESS-01: gate the seal's signed timestamp to the witness date.
  // VERIFIERFIX2 B2 (REQ-VFIX2-002): only times inside the signed bytes count. The envelope `seal.signedAt` is
  // written by whoever built the witness and is never read here.
  if (asOfDate) {
    const sealTs = signedTimeOf(payload);
    const sealMs = Date.parse(sealTs);
    if (Number.isNaN(sealMs)) {
      throw new Error(`sumBankReserves: seal ${seal.eventId} has no parseable signed timestamp (asOf/signedAt='${sealTs}') — cannot verify freshness (POR-SEAL-FRESHNESS-01)`);
    }
    const ageMs = Math.abs(sealMs - asOfEpochMs);
    if (ageMs > maxSealAgeHours * 3600 * 1000) {
      throw new Error(`sumBankReserves: seal ${seal.eventId} signed ${sealTs} is > ${maxSealAgeHours}h from the witness asOfDate ${asOfDate} — a stale/replayed reserve seal must not back a current supply (POR-SEAL-FRESHNESS-01: attest-then-drain-then-replay)`);
    }
  }
  if (gate.anchorWindow) {
    const anchorTs = signedTimeOf(payload);
    checkSealAtAnchor({ eventId: seal.eventId, sealTs: anchorTs, sealMs: Date.parse(anchorTs), closeTimeMs: gate.anchorCloseTimeMs });
  }
}

/** The seal's signed time: payload.asOf, else payload.signedAt (both inside the signed canonical bytes), else ''. */
export function signedTimeOf(payload) {
  const t = [payload.asOf, payload.signedAt].find((v) => typeof v === 'string' && v.length > 0);
  return t || '';
}
