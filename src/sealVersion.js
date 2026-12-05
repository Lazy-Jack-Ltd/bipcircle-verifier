/**
 * sealVersion.js — the canonical-input version of a bank-service seal.
 *
 * The bank service signs a balance answer for a NAMED account with
 * canonicalVersion 2: the signed canonical input then carries both
 * `bankAccountId` and `canonicalVersion: 2`. A seal made without an account is
 * canonical version 1: no `canonicalVersion` key at all, byte-identical to
 * every seal signed before account binding existed.
 *
 * The signed bytes (the seal's canonicalInput) are the truth. An envelope
 * `canonicalVersion`, when the witness copies it, is only a claim and must
 * agree with the signed bytes; it can never upgrade or downgrade them.
 *
 * Rules (fail closed):
 *   - signed canonicalVersion absent or 1 → v1 (the legacy shape; a signed
 *     `bankAccountId` here is the pre-0.8 multi-bank reference, still read)
 *   - signed canonicalVersion 2 → needs a non-empty string `bankAccountId`
 *   - any other value (3, "2", null, ...) → refused: an unknown version must
 *     never be read as a version this verifier understands
 *   - envelope canonicalVersion present and different from the signed one → refused
 *   - the registry says the coin is account bound and the seal is v1 → refused,
 *     including a version 1 input that still carries `bankAccountId` (the
 *     pre-account-binding multi-bank reference). Naming an account does not
 *     make the seal version 2.
 */

'use strict';

export const SEAL_CANONICAL_VERSION_ACCOUNT = 2;

export class SealVersionError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'SealVersionError';
    this.code = code;
  }
}

const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

/**
 * @param {object} signedPayload — JSON parsed from the seal's signed canonicalInput
 * @param {object} [opts]
 * @param {*} [opts.envelopeVersion] — canonicalVersion on the witness envelope, if present
 * @param {boolean} [opts.accountBound] — registry: this coin's reserves are account bound
 * @returns {{ version: 1|2, bankAccountId: string|null }}
 */
export function classifySealVersion(signedPayload, { envelopeVersion, accountBound = false } = {}) {
  if (signedPayload === null || typeof signedPayload !== 'object' || Array.isArray(signedPayload)) {
    throw new SealVersionError('SEAL_PAYLOAD_MALFORMED', 'signed canonical input is not a JSON object');
  }
  let version;
  if (!own(signedPayload, 'canonicalVersion')) {
    version = 1;
  } else if (signedPayload.canonicalVersion === 1) {
    version = 1;
  } else if (signedPayload.canonicalVersion === SEAL_CANONICAL_VERSION_ACCOUNT) {
    version = 2;
  } else {
    throw new SealVersionError(
      'SEAL_VERSION_UNKNOWN',
      `signed canonicalVersion ${JSON.stringify(signedPayload.canonicalVersion)} is not understood by this verifier (supported: absent/1, 2). Upgrade @lazyjackorg/bipcircle-verifier.`,
    );
  }
  if (envelopeVersion !== undefined && envelopeVersion !== null) {
    const envelope = envelopeVersion === 1 || envelopeVersion === 2 ? envelopeVersion : null;
    if (envelope === null) {
      throw new SealVersionError('SEAL_VERSION_UNKNOWN', `envelope canonicalVersion ${JSON.stringify(envelopeVersion)} is not understood by this verifier`);
    }
    if (envelope !== version) {
      throw new SealVersionError('SEAL_VERSION_MISMATCH', `envelope canonicalVersion ${envelope} disagrees with the signed canonical input (version ${version})`);
    }
  }
  const id = signedPayload.bankAccountId;
  if (version === 2) {
    if (typeof id !== 'string' || id.length === 0) {
      throw new SealVersionError('SEAL_ACCOUNT_MISSING', 'canonicalVersion 2 seal carries no bankAccountId: an account bound seal must name its account');
    }
  } else if (accountBound) {
    throw new SealVersionError('SEAL_V1_FOR_ACCOUNT_BOUND', 'a version 1 seal was presented for a coin the registry marks account bound');
  }
  return { version, bankAccountId: typeof id === 'string' && id.length > 0 ? id : null };
}
