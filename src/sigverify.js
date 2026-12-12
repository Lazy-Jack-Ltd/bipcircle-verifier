/**
 * sigverify.js — signature verification of each seal entry in the witness file.
 * This is the ONE helper for signature crypto in this package (keys.js imports its
 * ML-DSA key import from here).
 *
 * For each seal:
 *   1. Decode the canonical-input base64 → bytes.
 *   2. Decode the signature base64 → DER bytes.
 *   3. Look up the public key by seal.publicKeyId in the JWKS map.
 *   4. crypto.verify('sha256', canonicalBytes, key, signature) — Node's
 *      built-in ECDSA verification. dsaEncoding='der' matches bank-
 *      service's signing.
 *   5. Compare the leaf digest SHA-256(canonical-input) to its
 *      ordered position in the Merkle leaf list; the Merkle root
 *      comparison is done separately in verify.js.
 *
 * v4 witness (SEAL-V3, 0.8.0): each seal also carries `signatures`
 * [{alg:'ES256',kid,sig},{alg:'ML-DSA-65',kid,sig}] over the SAME canonical bytes.
 *   - The ES256 entry must repeat seal.publicKeyId and seal.signature exactly, and is
 *     verified as above.
 *   - The ML-DSA-65 entry's kid must be in the pinned deployment's key list (the caller
 *     has already required every kid to match the pinned kidPattern) and the signature
 *     is verified with node:crypto (pure ML-DSA, no digest, no context) by verifyMlDsa65.
 *     Reserve attestation packs call that same function. There is no second ML-DSA verify.
 *   - If this Node has no ML-DSA (Node < 24.7), the PQ signature is reported as
 *     'unchecked' ("present, not checked on this Node"), the seal's verdict rests on
 *     ES256 plus the structural and kid checks, and the report says so. It never
 *     counts as verified.
 *
 * Returns: a result object listing each seal's verify outcome.
 * Throws ONLY for structural failures (missing kid, malformed
 * signature). Crypto failures are reported in the result, not
 * thrown — the verifier wants to surface ALL bad seals, not just
 * the first.
 */

'use strict';

import crypto from 'node:crypto';

import { leafDigest } from './merkle.js';

export const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
export const ML_DSA_65_SIGNATURE_BYTES = 3309;

let mlDsaSupportedCache = null;

/** True when this Node's crypto can verify ML-DSA-65 (Node 24.7+). */
export function mlDsaSupported() {
  if (mlDsaSupportedCache === null) {
    try {
      crypto.generateKeyPairSync('ml-dsa-65');
      mlDsaSupportedCache = true;
    } catch {
      mlDsaSupportedCache = false;
    }
  }
  return mlDsaSupportedCache;
}

/**
 * Parse an AKP / ML-DSA-65 JWK (IETF JOSE/COSE ML-DSA draft, draft-ietf-cose-dilithium:
 * kty 'AKP', alg 'ML-DSA-65', pub = base64url raw key) into { pub: Buffer, keyObject|null }.
 * Returns null for anything that is not exactly that (unknown types are skipped by the caller).
 * keyObject is null on a Node without ML-DSA; the raw bytes are still kept.
 */
export function importMlDsaJwk(jwk) {
  if (!jwk || jwk.kty !== 'AKP' || jwk.alg !== 'ML-DSA-65' || typeof jwk.pub !== 'string') return null;
  if (!/^[A-Za-z0-9_-]+$/.test(jwk.pub)) return null;
  const pub = Buffer.from(jwk.pub, 'base64url');
  if (pub.length !== ML_DSA_65_PUBLIC_KEY_BYTES) return null;
  let keyObject = null;
  if (mlDsaSupported()) {
    try {
      keyObject = crypto.createPublicKey({ key: { kty: 'AKP', alg: 'ML-DSA-65', pub: jwk.pub }, format: 'jwk' });
    } catch {
      return null;
    }
  }
  return { pub, keyObject };
}

/** The one ML-DSA-65 verify in this package (pure, no digest). Seals and attestation packs both call it. */
export function verifyMlDsa65(keyObject, bytes, sigBytes) {
  return crypto.verify(null, bytes, keyObject, sigBytes);
}

export function verifySealSignatures({ witnessSeals, jwksByKid, pqKeysByKid = new Map(), protocolVersion = 'v3', mlDsaAvailable = mlDsaSupported() }) {
  const results = [];
  const leaves = [];
  const requirePq = protocolVersion === 'v4';
  for (const seal of witnessSeals) {
    const canonicalBytes = Buffer.from(seal.canonicalInput, 'base64');
    const signatureBytes = Buffer.from(seal.signature, 'base64');
    leaves.push(leafDigest(canonicalBytes));
    const key = jwksByKid.get(seal.publicKeyId);
    if (!key) {
      results.push({
        eventId: seal.eventId,
        publicKeyId: seal.publicKeyId,
        ok: false,
        reason: `KID_NOT_IN_JWKS: '${seal.publicKeyId}' not found in advertised keys (rotation gap or wrong bank-service URL?)`,
      });
      continue;
    }
    let ok = false;
    let reason = null;
    try {
      ok = crypto.verify(
        'sha256',
        canonicalBytes,
        { key, dsaEncoding: 'der' },
        signatureBytes,
      );
      if (!ok) reason = 'ECDSA_VERIFY_FAILED: signature does not match canonical input for this public key';
    } catch (err) {
      reason = `ECDSA_VERIFY_ERROR: ${err.message}`;
    }

    let pq = 'absent';
    if (requirePq) {
      const [es, ml] = Array.isArray(seal.signatures) ? seal.signatures : [];
      if (!es || !ml || es.alg !== 'ES256' || ml.alg !== 'ML-DSA-65') {
        ok = false;
        pq = 'failed';
        reason = reason || 'SIGNATURES_MALFORMED: a v4 seal needs signatures [ES256, ML-DSA-65]';
      } else if (es.kid !== seal.publicKeyId || es.sig !== seal.signature) {
        ok = false;
        pq = 'failed';
        reason = reason || 'ES256_ENTRY_MISMATCH: the ES256 entry in signatures does not repeat publicKeyId and signature';
      } else {
        const pqKey = pqKeysByKid.get(ml.kid);
        const mlSig = Buffer.from(ml.sig, 'base64');
        if (!pqKey) {
          ok = false;
          pq = 'failed';
          reason = reason || `PQ_KID_NOT_IN_JWKS: ML-DSA-65 key '${ml.kid}' not found in the pinned deployment's advertised keys`;
        } else if (mlSig.length !== ML_DSA_65_SIGNATURE_BYTES) {
          ok = false;
          pq = 'failed';
          reason = reason || `ML_DSA_SIGNATURE_LENGTH: expected ${ML_DSA_65_SIGNATURE_BYTES} bytes, got ${mlSig.length}`;
        } else if (!mlDsaAvailable || !pqKey.keyObject) {
          pq = 'unchecked'; // present, not checked on this Node
        } else {
          let pqOk = false;
          try {
            pqOk = verifyMlDsa65(pqKey.keyObject, canonicalBytes, mlSig);
          } catch (err) {
            reason = reason || `ML_DSA_VERIFY_ERROR: ${err.message}`;
          }
          if (pqOk) {
            pq = 'verified';
          } else {
            pq = 'failed';
            ok = false;
            reason = reason || 'ML_DSA_VERIFY_FAILED: ML-DSA-65 signature does not match canonical input for this public key';
          }
        }
      }
    }
    results.push({
      eventId: seal.eventId,
      publicKeyId: seal.publicKeyId,
      ok,
      reason,
      pq,
    });
  }
  return { results, leaves };
}
