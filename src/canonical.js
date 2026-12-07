/**
 * canonical.js — byte-identical canonicalisation to the producer side
 * (BIPCircle's audit.js buildBankServiceSealCanonicalInput, which
 * itself mirrors bank-service's sealSigner.js).
 *
 * THIS FILE IS THE PROTOCOL CONTRACT. If the producer canonicalisation
 * changes, this MUST change in lockstep — verifiers built against an
 * out-of-date canonicalisation will produce false-FAIL verdicts. The
 * shape is pinned by the public-reserve-verifier-protocol.md
 * specification in the BIPCircle repo.
 *
 * Algorithm:
 *   canonicalInput = JSON.stringify(
 *     sortedKeys({ ...payload, tenantId, eventId, signedAt, endpoint })
 *   )
 *
 * - Top-level keys are alphabetically sorted (JS engine-independent).
 * - Nested values are serialised verbatim. Producers MUST construct
 *   payloads with canonical orderings for nested objects; the producer
 *   side (bank-service) builds these from typed route handlers, so
 *   in practice the nested ordering is stable.
 * - Output is a JavaScript string. The signature operates on the
 *   UTF-8 bytes of this string.
 */

'use strict';

export function buildCanonicalInput({ payload, tenantId, eventId, signedAt, endpoint }) {
  if (typeof tenantId !== 'string' || tenantId.length === 0) {
    throw new Error('canonical: tenantId is required');
  }
  if (typeof eventId !== 'string' || eventId.length === 0) {
    throw new Error('canonical: eventId is required');
  }
  if (typeof signedAt !== 'string' || signedAt.length === 0) {
    throw new Error('canonical: signedAt is required');
  }
  if (typeof endpoint !== 'string' || endpoint.length === 0) {
    throw new Error('canonical: endpoint is required (cross-endpoint replay defence)');
  }
  const merged = { ...(payload || {}), tenantId, eventId, signedAt, endpoint, ...canonicalVersionFor(payload) };
  const sortedKeys = Object.keys(merged).sort();
  const sorted = {};
  for (const k of sortedKeys) sorted[k] = merged[k];
  return JSON.stringify(sorted);
}

const has = (o, k) => o != null && typeof o === 'object' && Object.prototype.hasOwnProperty.call(o, k);

// Same rule as the bank service and BIPCircle: a payload with an own bankAccountId or
// sourceConnectionId is signed with canonicalVersion 2. Anything else: bytes unchanged.
export function canonicalVersionFor(payload) {
  return has(payload, 'bankAccountId') || has(payload, 'sourceConnectionId') ? { canonicalVersion: 2 } : {};
}

/**
 * Rebuild a payment seal's payload and compare it with the seal's own canonicalInput.
 * `base` is the payment payload without a source connection; `namedConnectionId` is the
 * sourceConnectionId the recorded request or anchor names (undefined when none was named).
 * Returns { ok: true } or { ok: false, reason }. Fails closed.
 */
export function checkPaymentSealSource({ base, namedConnectionId, seal, tenantId, endpoint = '/v1/payment', answer }) {
  const fail = (reason) => ({ ok: false, reason });
  if (!seal || typeof seal !== 'object') return fail('no seal');
  const named = namedConnectionId !== undefined;
  if (named && (typeof namedConnectionId !== 'string' || namedConnectionId.length === 0)) {
    return fail('named sourceConnectionId must be a non-empty string');
  }
  let stored;
  try { stored = Buffer.from(seal.canonicalInput, 'base64').toString('utf8'); } catch { return fail('canonicalInput unreadable'); }
  if (typeof seal.canonicalInput !== 'string' || stored.length === 0) return fail('seal has no canonicalInput');
  const hasVersion = has(seal, 'canonicalVersion');
  if (!named) {
    if (hasVersion) return fail('canonicalVersion present but no source connection named');
    if (has(answer, 'sourceConnectionId')) return fail('answer carries a sourceConnectionId that was not named');
    if (has(base, 'sourceConnectionId')) return fail('sourceConnectionId present but none named');
  } else {
    if (seal.version !== 'v2' && seal.version !== 'v3') return fail('a connection is named but the seal is not v2/v3');
    if (seal.canonicalVersion !== 2) return fail('a connection is named but canonicalVersion is not 2');
    if (answer !== undefined && answer.sourceConnectionId !== namedConnectionId) {
      return fail('answer sourceConnectionId differs from the named one');
    }
  }
  const payload = named ? { ...base, sourceConnectionId: namedConnectionId } : { ...base };
  let rebuilt;
  try {
    rebuilt = buildCanonicalInput({ payload, tenantId, eventId: seal.eventId, signedAt: seal.signedAt, endpoint });
  } catch (err) { return fail(`rebuild failed: ${err.message}`); }
  if (rebuilt !== stored) return fail('rebuilt bytes differ from seal.canonicalInput');
  return { ok: true };
}
