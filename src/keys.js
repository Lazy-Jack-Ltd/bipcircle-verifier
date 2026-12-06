/**
 * keys.js — fetch + parse the bank-service JWKS for a tenant.
 *
 * Endpoint: ${bankServiceUrl}/.well-known/bank-service-keys
 * Response shape per RFC 7517: { keys: [JWK, ...] }
 * Each JWK has kid + kty=EC + crv=P-256 + use=sig + alg=ES256 + x,y.
 * v0.8.0: a kty=AKP alg=ML-DSA-65 entry (pub = base64url raw key) is also read.
 *
 * Returns a Map<kid, crypto.KeyObject> ready for ECDSA verification.
 * The verifier matches seal.publicKeyId against kid to select the
 * key for each signature.
 */

'use strict';

import crypto from 'node:crypto';

import { importMlDsaJwk } from './sigverify.js';

// Self-audit (v0.1.1): bounded fetch — bank-service /.well-known should
// respond in well under a second; 10s timeout catches a dead endpoint
// without dragging out the verifier.
const DEFAULT_FETCH_TIMEOUT_MS = 10000;

/**
 * v0.8.0: returns { ecKeys: Map<kid, KeyObject>, pqKeys: Map<kid, {pub, keyObject|null}> }.
 * pqKeys holds ML-DSA-65 'AKP' entries (IETF JOSE/COSE ML-DSA draft). Any other key type is
 * still skipped, exactly as before. fetchJwks below keeps its old return type (EC keys only).
 */
export async function fetchKeySet({ bankServiceUrl, fetchImpl = fetch, timeoutMs = DEFAULT_FETCH_TIMEOUT_MS }) {
  if (typeof bankServiceUrl !== 'string' || !bankServiceUrl.startsWith('https://')) {
    throw new Error(`fetchJwks: bankServiceUrl must be https://, got '${bankServiceUrl}'`);
  }
  const url = `${bankServiceUrl.replace(/\/$/, '')}/.well-known/bank-service-keys`;
  const res = await fetchImpl(url, { signal: AbortSignal.timeout(timeoutMs) });
  if (!res.ok) {
    throw new Error(`fetchJwks: HTTP ${res.status} from ${url}`);
  }
  const body = await res.json();
  if (!body || !Array.isArray(body.keys)) {
    throw new Error(`fetchJwks: response from ${url} missing keys[] array`);
  }

  const keysByKid = new Map();
  const pqKeysByKid = new Map();
  for (const jwk of body.keys) {
    if (!jwk || typeof jwk.kid !== 'string' || jwk.kid.length === 0) continue;
    if (jwk.kty === 'AKP') {
      // ML-DSA-65 only; any other AKP algorithm, or a malformed one, is skipped like any unknown type.
      const pq = importMlDsaJwk(jwk);
      if (!pq) continue;
      if (keysByKid.has(jwk.kid) || pqKeysByKid.has(jwk.kid)) {
        throw new Error(
          `fetchJwks: JWKS at ${url} contains duplicate kid '${jwk.kid}' — refusing to load (potential key-substitution attack)`,
        );
      }
      pqKeysByKid.set(jwk.kid, pq);
      continue;
    }
    if (jwk.kty !== 'EC' || jwk.crv !== 'P-256') {
      // Algorithm pin: skip anything that isn't EC P-256.
      continue;
    }
    // v0.1.2 audit-F4: strict alg pin. The producer side advertises
    // alg=ES256; rejecting silently-mismatched alg fields blocks a
    // future drift where a JWKS publishes EC P-256 keys with the
    // wrong alg header (which crypto.verify would still attempt to
    // use, possibly with confusing results).
    if (jwk.alg !== undefined && jwk.alg !== 'ES256') {
      throw new Error(
        `fetchJwks: JWKS at ${url} advertises EC P-256 key '${jwk.kid}' with alg='${jwk.alg}' (expected 'ES256'). ` +
        `Producer drift or attacker poisoning — refusing to load this JWKS.`,
      );
    }
    // v0.1.2 audit-F4: duplicate kid is fail-loud. An attacker who
    // controls the JWKS could otherwise insert a duplicate kid with
    // their own key, causing the Map.set to overwrite the legitimate
    // entry. Throwing here makes the operator notice immediately.
    if (keysByKid.has(jwk.kid) || pqKeysByKid.has(jwk.kid)) {
      throw new Error(
        `fetchJwks: JWKS at ${url} contains duplicate kid '${jwk.kid}' — refusing to load (potential key-substitution attack)`,
      );
    }
    try {
      const keyObject = crypto.createPublicKey({ key: jwk, format: 'jwk' });
      keysByKid.set(jwk.kid, keyObject);
    } catch (err) {
      // Malformed JWK — skip with the implicit error path (the seal
      // that references this kid will FAIL verification with a clear
      // "kid not found" message instead).
    }
  }

  if (keysByKid.size === 0) {
    throw new Error(`fetchJwks: ${url} returned zero valid EC P-256 keys`);
  }
  return { ecKeys: keysByKid, pqKeys: pqKeysByKid };
}

export async function fetchJwks(opts) {
  return (await fetchKeySet(opts)).ecKeys;
}
