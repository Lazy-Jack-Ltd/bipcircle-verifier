/**
 * VENDORED TEST FIXTURE — not part of the published package, never imported by src/.
 *
 * VERSION: bank-service functions/src/services/sealSigner.js as of the
 * coord/bs-acct commits 4a7b3a5 and 8a6e509 (BSACCT, 5 Dec 2026): canonicalVersion 2
 * is signed into the canonical input and the envelope when the payload has an own
 * property `bankAccountId`.
 *
 * Changes from the original, and only these (the signing logic is verbatim):
 *   - CommonJS to ESM; `uuid` v4 replaced by crypto.randomUUID (same format);
 *   - the three constants from config/defaults.js are inlined;
 *   - the secret-presence guard is dropped (tests pass secretOverride);
 *   - the `verify` method (HMAC self-check) is omitted: this verifier checks ECDSA.
 *
 * If the bank-service signer changes, re-vendor it and bump this VERSION note.
 */

import crypto from 'node:crypto';

const SEAL_VERSION_V1 = 'v1';
const SEAL_VERSION_V2 = 'v2';
const SEAL_HMAC_ALGORITHM = 'sha256';
const SEAL_CANONICAL_VERSION_ACCOUNT = 2;

const canonicalVersionFor = (payload) => (
  Object.prototype.hasOwnProperty.call(payload, 'bankAccountId')
    ? { canonicalVersion: SEAL_CANONICAL_VERSION_ACCOUNT }
    : {}
);

export const buildSealSigner = ({ kmsSigner = null, secretOverride = 'test-secret' } = {}) => {
  const effectiveSecret = secretOverride;
  const secretVersion = 1;

  const canonicalise = (payload) => {
    const sortedKeys = Object.keys(payload).sort();
    const sorted = {};
    for (const k of sortedKeys) sorted[k] = payload[k];
    return JSON.stringify(sorted);
  };

  const sign = async (payload, tenantId, endpoint) => {
    if (typeof endpoint !== 'string' || endpoint.length === 0) {
      throw new Error('sealSigner.sign: endpoint is required');
    }
    if (typeof tenantId !== 'string' || tenantId.length === 0) {
      throw new Error('sealSigner.sign: tenantId is required');
    }

    const eventId = crypto.randomUUID();
    const signedAt = new Date().toISOString();

    const canonicalVersion = canonicalVersionFor(payload);
    const canonicalInput = canonicalise({
      ...payload,
      ...canonicalVersion,
      tenantId,
      eventId,
      signedAt,
      endpoint,
    });
    const canonicalBytes = Buffer.from(canonicalInput, 'utf8');

    const hmac = crypto
      .createHmac(SEAL_HMAC_ALGORITHM, effectiveSecret)
      .update(canonicalBytes)
      .digest('base64');

    if (!kmsSigner) {
      return { hmac, version: SEAL_VERSION_V1, secretVersion, signedAt, eventId, ...canonicalVersion };
    }

    const signatureBuf = await kmsSigner.sign(canonicalBytes);

    return {
      hmac,
      version: SEAL_VERSION_V2,
      secretVersion,
      signedAt,
      eventId,
      signature: signatureBuf.toString('base64'),
      publicKeyId: kmsSigner.keyVersionName,
      ...canonicalVersion,
      canonicalInput: Buffer.from(canonicalBytes).toString('base64'),
    };
  };

  return { sign, secretVersion };
};
