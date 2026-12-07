/**
 * sealStages.js — stages 3 to 5 of verify(): the bank-service key set and its
 * kid pattern binding, the seal signatures (P-256 and ML-DSA-65) and the Merkle
 * root. Called only by index.js.
 */

'use strict';

import { fetchKeySet } from './keys.js';
import { verifySealSignatures } from './sigverify.js';
import { computeMerkleRootForVersion } from './merkle.js';

/**
 * Writes stages, failures and inconclusive entries onto `result`.
 * Returns false when the key set cannot be trusted, in which case the caller
 * must stop with verdict FAIL; true otherwise.
 */
export async function verifySealStages({ result, witness, memo, bankService, fetchImpl, mlDsaAvailable }) {
  // Stage 3: JWKS + kid pattern binding
  let jwksByKid;
  let pqKeysByKid;
  try {
    ({ ecKeys: jwksByKid, pqKeys: pqKeysByKid } = await fetchKeySet({ bankServiceUrl: bankService.bankServiceUrl, fetchImpl }));
    if (bankService.kidRegex) {
      // Every advertised kid, P-256 and ML-DSA-65 alike, must match the pinned pattern.
      for (const kid of [...jwksByKid.keys(), ...pqKeysByKid.keys()]) {
        if (!bankService.kidRegex.test(kid)) {
          throw new Error(
            `JWKS_KID_PATTERN_MISMATCH: JWKS advertised kid '${kid}' that does not match the tenant's pinned pattern. ` +
            `Refusing to trust this JWKS — possible attacker-controlled bank-service URL.`,
          );
        }
      }
    }
    result.stages.jwks = {
      ok: true,
      bankService: bankService.label,
      bankServiceUrl: bankService.bankServiceUrl,
      keyCount: jwksByKid.size,
      kids: [...jwksByKid.keys()],
      pqKids: [...pqKeysByKid.keys()],
    };
  } catch (err) {
    result.failures.push({ stage: 'jwks', reason: err.message });
    return false;
  }

  // Stages 4+5: ECDSA + Merkle
  const { results: sigResults, leaves } = verifySealSignatures({
    witnessSeals: witness.seals,
    jwksByKid,
    pqKeysByKid,
    protocolVersion: witness.protocolVersion,
    mlDsaAvailable,
  });
  const sigFailures = sigResults.filter((r) => !r.ok);
  result.stages.signatures = {
    ok: sigFailures.length === 0,
    sealsVerified: sigResults.filter((r) => r.ok).length,
    sealsTotal: sigResults.length,
    failures: sigFailures,
    pq: {
      verified: sigResults.filter((r) => r.pq === 'verified').length,
      unchecked: sigResults.filter((r) => r.pq === 'unchecked').length,
      failed: sigResults.filter((r) => r.pq === 'failed').length,
    },
  };

  // SEAL-V3: a post quantum signature that was present but not checked (Node below 24.7) is a
  // check that did not run, so the verdict is capped at INCONCLUSIVE, never PASS.
  if (result.stages.signatures.pq.unchecked > 0) {
    result.inconclusive.push({
      stage: 'signatures',
      reason: `PQ_SIGNATURE_UNCHECKED: ${result.stages.signatures.pq.unchecked} ML-DSA-65 signature(s) were present but NOT checked because this Node has no ML-DSA (needs Node 24.7 or newer). Only the P-256 signature was verified, so the verdict cannot be PASS.`,
    });
  }

  // POR-MERKLE-V1-MALLEABLE-02: dispatch the Merkle algorithm on the witness's
  // declared protocolVersion. v2 witnesses use the RFC-6962 domain-separated
  // root (non-malleable); already-published v1 witnesses still verify with v1.
  const derivedRoot = computeMerkleRootForVersion(leaves, witness.protocolVersion);
  result.stages.merkle = {
    ok: derivedRoot === memo.sealMerkleRoot,
    claimed: memo.sealMerkleRoot,
    derived: derivedRoot,
    protocolVersion: witness.protocolVersion || 'v1',
  };
  if (!result.stages.merkle.ok) {
    result.failures.push({
      stage: 'merkle',
      reason: `Merkle root mismatch — claimed=${memo.sealMerkleRoot} derived=${derivedRoot}`,
    });
  }
  if (!result.stages.signatures.ok) {
    result.failures.push({
      stage: 'signatures',
      reason: `${sigFailures.length} of ${sigResults.length} seal signatures failed verification`,
      details: sigFailures,
    });
  }
  return true;
}
