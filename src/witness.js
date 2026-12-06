/**
 * witness.js — fetch + validate the witness JSON file.
 *
 * 1. HTTPS GET the witnessUrl (public bucket, no auth).
 * 2. Compute SHA-256 of the raw bytes; compare to witnessSha256 from
 *    the XRPL memo. Mismatch = FAIL (object tampered or wrong URL).
 * 3. Parse JSON. Validate schema (structural). Mismatch = FAIL.
 * 4. Verify the witness's claimed sealMerkleRoot matches the XRPL
 *    memo's anchored root (cross-check; both should be derived from
 *    the same seal set).
 */

'use strict';

import crypto from 'node:crypto';

// v3 (2026-07-29): the multi-bank / per-cell witness generation. Same
// RFC-6962 Merkle tree as v2; balance seal payloads additionally carry an
// account reference (bankAccountId) so several accounts at one provider sum
// correctly. Pre-0.5.0 verifiers do NOT list v3 and therefore refuse a v3
// witness loudly instead of collapsing same-provider accounts into a false
// FAIL — SUPPORTED_PROTOCOL_VERSIONS is the protocol's only fail-closed
// evolution lever, and the producer MUST stamp v3 the moment it emits
// multi-account witnesses.
//
// v4 (SEAL-V3, 0.8.0): same Merkle tree as v3, but every seal entry ALSO carries
// `signatures` = [{alg:'ES256',kid,sig},{alg:'ML-DSA-65',kid,sig}], the bank service v3
// seal's two signatures over the same canonicalInput. Both are required, so this is a new
// protocolVersion: an older verifier refuses it loudly instead of ignoring the second
// signature. `signatures` is NOT allowed in a v1-v3 witness (no silent partial read).
const SUPPORTED_PROTOCOL_VERSIONS = new Set(['v1', 'v2', 'v3', 'v4']);
// Self-audit (v0.1.1): bounded fetch — witness files are operator-
// hosted but cold or rate-limited GCS responses must not hang the
// verifier. 30s gives slack for slow regional fetches.
const DEFAULT_FETCH_TIMEOUT_MS = 30000;

export async function fetchAndValidateWitness({ witnessUrl, expectedWitnessSha256, expectedMerkleRoot, fetchImpl = fetch, timeoutMs = DEFAULT_FETCH_TIMEOUT_MS }) {
  if (typeof witnessUrl !== 'string' || !witnessUrl.startsWith('https://')) {
    throw new Error(`fetchAndValidateWitness: witnessUrl must be https://, got '${witnessUrl}'`);
  }
  if (typeof expectedWitnessSha256 !== 'string' || !/^[0-9a-f]{64}$/.test(expectedWitnessSha256)) {
    throw new Error(`fetchAndValidateWitness: expectedWitnessSha256 must be 64-char lower-hex`);
  }
  if (typeof expectedMerkleRoot !== 'string' || !/^[0-9a-f]{64}$/.test(expectedMerkleRoot)) {
    throw new Error(`fetchAndValidateWitness: expectedMerkleRoot must be 64-char lower-hex`);
  }

  const res = await fetchImpl(witnessUrl, { signal: AbortSignal.timeout(timeoutMs) });
  if (!res.ok) {
    throw new Error(`fetchAndValidateWitness: HTTP ${res.status} from ${witnessUrl}`);
  }
  const bytes = Buffer.from(await res.arrayBuffer());
  const actualSha = crypto.createHash('sha256').update(bytes).digest('hex');
  if (actualSha !== expectedWitnessSha256) {
    throw new Error(
      `WITNESS_TAMPERED: SHA-256 mismatch (expected ${expectedWitnessSha256}, got ${actualSha}). ` +
      `The bytes returned by ${witnessUrl} do not match what was anchored on XRPL — possible tampering or wrong URL.`,
    );
  }

  let witness;
  try {
    witness = JSON.parse(bytes.toString('utf8'));
  } catch (err) {
    throw new Error(`WITNESS_INVALID_JSON: ${err.message}`);
  }

  // Structural schema validation
  for (const f of ['protocolVersion', 'asOfDate', 'tenantId', 'bankServicePublicKeyId', 'sealMerkleRoot', 'sealCount', 'seals']) {
    if (witness[f] === undefined || witness[f] === null) {
      throw new Error(`WITNESS_SCHEMA: missing required field '${f}'`);
    }
  }
  if (!SUPPORTED_PROTOCOL_VERSIONS.has(witness.protocolVersion)) {
    throw new Error(`WITNESS_SCHEMA: unsupported protocolVersion '${witness.protocolVersion}' (supported: ${[...SUPPORTED_PROTOCOL_VERSIONS].join(', ')}). A newer protocol usually means this verifier is out of date — upgrade @lazyjackorg/bipcircle-verifier rather than trusting a partial read.`);
  }
  if (!Array.isArray(witness.seals) || witness.seals.length === 0) {
    throw new Error('WITNESS_SCHEMA: seals[] must be a non-empty array');
  }
  if (typeof witness.sealCount !== 'number' || !Number.isInteger(witness.sealCount) || witness.sealCount < 1) {
    throw new Error(`WITNESS_SCHEMA: sealCount must be a positive integer, got ${JSON.stringify(witness.sealCount)}`);
  }
  if (witness.seals.length !== witness.sealCount) {
    throw new Error(`WITNESS_SCHEMA: sealCount (${witness.sealCount}) does not match seals.length (${witness.seals.length})`);
  }
  if (witness.sealMerkleRoot !== expectedMerkleRoot) {
    throw new Error(
      `MERKLE_ROOT_MISMATCH: witness claims sealMerkleRoot=${witness.sealMerkleRoot} but XRPL memo anchored ${expectedMerkleRoot}`,
    );
  }

  // Per-seal structural check
  for (let i = 0; i < witness.seals.length; i += 1) {
    const s = witness.seals[i];
    for (const f of ['eventId', 'signedAt', 'canonicalInput', 'signature', 'publicKeyId']) {
      if (typeof s[f] !== 'string' || s[f].length === 0) {
        throw new Error(`WITNESS_SCHEMA: seals[${i}].${f} missing or empty`);
      }
    }
    if (witness.protocolVersion === 'v4') {
      const sg = s.signatures;
      const okShape = Array.isArray(sg) && sg.length === 2
        && sg[0] && sg[0].alg === 'ES256' && sg[1] && sg[1].alg === 'ML-DSA-65'
        && sg.every((e) => typeof e.kid === 'string' && e.kid.length > 0 && typeof e.sig === 'string' && e.sig.length > 0);
      if (!okShape) {
        throw new Error(`WITNESS_SCHEMA: seals[${i}].signatures must be exactly [ES256, ML-DSA-65] entries, each with kid and sig, in a v4 witness`);
      }
    } else if (s.signatures !== undefined) {
      throw new Error(`WITNESS_SCHEMA: seals[${i}].signatures is only valid in a v4 witness (this one is ${witness.protocolVersion})`);
    }
  }

  return witness;
}
