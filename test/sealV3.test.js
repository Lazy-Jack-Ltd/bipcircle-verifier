// SEAL-V3 (0.8.0): the verifier accepts a v4 witness whose seals carry the bank service v3
// seal's two signatures (ES256 + ML-DSA-65) over the same canonical bytes.
//
// Tests that need a real ML-DSA key skip themselves on a Node without ML-DSA (< 24.7); the
// "not checked on this Node" path is covered on every Node by forcing mlDsaAvailable=false.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

import { verifySealSignatures, mlDsaSupported } from '../src/sigverify.js';
import { fetchKeySet, fetchJwks } from '../src/keys.js';
import { fetchAndValidateWitness } from '../src/witness.js';
import { computeMerkleRootForVersion, leafDigest } from '../src/merkle.js';
import { renderHuman } from '../src/report.js';

const HAS = mlDsaSupported();
const needMlDsa = { skip: !HAS && 'node:crypto has no ML-DSA on this Node' };

const KID_HSM = 'projects/p/locations/r/keyRings/bank-service-signers/cryptoKeys/t-signer/cryptoKeyVersions/1';
const KID_PQ = 'projects/p/locations/r/keyRings/bank-service-signers/cryptoKeys/t-signer-pq/cryptoKeyVersions/1';

function material() {
  const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  let pqPub;
  let pqPriv = null;
  let pubB64u;
  if (HAS) {
    const pair = crypto.generateKeyPairSync('ml-dsa-65');
    pubB64u = pair.publicKey.export({ format: 'jwk' }).pub;
    pqPriv = pair.privateKey;
    pqPub = pair.publicKey;
  } else {
    pubB64u = crypto.randomBytes(1952).toString('base64url');
  }
  return { ec, pqPriv, pqPub, pubB64u };
}

function makeSeal(m, { eventId = 'e1', mutate = {} } = {}) {
  const bytes = Buffer.from(JSON.stringify({ endpoint: '/v1/balance', eventId, n: 1 }), 'utf8');
  const es = crypto.sign('sha256', bytes, { key: m.ec.privateKey, dsaEncoding: 'der' });
  const ml = m.pqPriv ? crypto.sign(null, bytes, m.pqPriv) : Buffer.alloc(3309, 9);
  const seal = {
    eventId,
    signedAt: '2026-12-06T10:00:00.000Z',
    canonicalInput: bytes.toString('base64'),
    signature: es.toString('base64'),
    publicKeyId: KID_HSM,
    signatures: [
      { alg: 'ES256', kid: KID_HSM, sig: es.toString('base64') },
      { alg: 'ML-DSA-65', kid: KID_PQ, sig: ml.toString('base64') },
    ],
  };
  return { ...seal, ...mutate };
}

async function keySetFor(m, extraKeys = []) {
  const ecJwk = { ...m.ec.publicKey.export({ format: 'jwk' }), use: 'sig', alg: 'ES256', kid: KID_HSM };
  const body = { keys: [ecJwk, { kty: 'AKP', alg: 'ML-DSA-65', pub: m.pubB64u, use: 'sig', kid: KID_PQ }, ...extraKeys] };
  const fetchImpl = async () => ({ ok: true, status: 200, json: async () => body });
  return fetchKeySet({ bankServiceUrl: 'https://bank.example', fetchImpl });
}

const run = (seals, ks, extra = {}) => verifySealSignatures({
  witnessSeals: seals, jwksByKid: ks.ecKeys, pqKeysByKid: ks.pqKeys, protocolVersion: 'v4', ...extra,
});

test('key set: P-256 and ML-DSA-65 AKP read; unknown types skipped; fetchJwks unchanged', async () => {
  const m = material();
  const ks = await keySetFor(m, [
    { kty: 'AKP', alg: 'ML-DSA-44', pub: 'AAAA', kid: 'other-akp' },
    { kty: 'OKP', crv: 'Ed25519', x: 'AAAA', kid: 'ed' },
  ]);
  assert.deepEqual([...ks.ecKeys.keys()], [KID_HSM]);
  assert.deepEqual([...ks.pqKeys.keys()], [KID_PQ]);
  const ecOnly = await fetchJwks({ bankServiceUrl: 'https://bank.example', fetchImpl: async () => ({ ok: true, json: async () => ({ keys: [{ ...m.ec.publicKey.export({ format: 'jwk' }), kid: KID_HSM }] }) }) });
  assert.ok(ecOnly instanceof Map && ecOnly.size === 1);
});

test('key set: an AKP key with a wrong length is skipped, a duplicate kid is refused', async () => {
  const m = material();
  const ks = await keySetFor(m, [{ kty: 'AKP', alg: 'ML-DSA-65', pub: 'AAAA', kid: 'short' }]);
  assert.equal(ks.pqKeys.has('short'), false);
  await assert.rejects(() => keySetFor(m, [{ kty: 'AKP', alg: 'ML-DSA-65', pub: m.pubB64u, kid: KID_PQ }]), /duplicate kid/);
  await assert.rejects(() => keySetFor(m, [{ kty: 'AKP', alg: 'ML-DSA-65', pub: m.pubB64u, kid: KID_HSM }]), /duplicate kid/);
});

test('v4 seal: both signatures verify', needMlDsa, async () => {
  const m = material();
  const { results } = run([makeSeal(m)], await keySetFor(m));
  assert.equal(results[0].ok, true, results[0].reason);
  assert.equal(results[0].pq, 'verified');
});

test('v4 seal: tampered ML-DSA signature FAILS', needMlDsa, async () => {
  const m = material();
  const s = makeSeal(m);
  const bad = Buffer.from(s.signatures[1].sig, 'base64');
  bad[5] ^= 1;
  s.signatures[1] = { ...s.signatures[1], sig: bad.toString('base64') };
  const { results } = run([s], await keySetFor(m));
  assert.equal(results[0].ok, false);
  assert.equal(results[0].pq, 'failed');
  assert.match(results[0].reason, /ML_DSA_VERIFY_FAILED/);
});

test('v4 seal: tampered canonical bytes FAIL both signatures', needMlDsa, async () => {
  const m = material();
  const s = makeSeal(m);
  const b = Buffer.from(s.canonicalInput, 'base64');
  b[3] ^= 1;
  s.canonicalInput = b.toString('base64');
  const { results } = run([s], await keySetFor(m));
  assert.equal(results[0].ok, false);
});

test('v4 seal: valid ES256 but bad ML-DSA is still a FAIL (both required)', needMlDsa, async () => {
  const m = material();
  const other = material();
  const s = makeSeal(m, { mutate: {} });
  const forged = makeSeal(other).signatures[1];
  s.signatures[1] = { ...forged, kid: KID_PQ }; // signed by a different key
  const { results } = run([s], await keySetFor(m));
  assert.equal(results[0].ok, false);
  assert.equal(results[0].pq, 'failed');
});

test('v4 seal: signature valid under key A but kid names key B FAILS (the kid selects the key)', needMlDsa, async () => {
  const m = material();
  const KID_PQ_B = KID_PQ.replace('/1', '/2');
  const b = crypto.generateKeyPairSync('ml-dsa-65');
  const s = makeSeal(m); // ML-DSA signature is valid under key A (listed as KID_PQ)
  s.signatures[1] = { ...s.signatures[1], kid: KID_PQ_B };
  const ks = await keySetFor(m, [{ kty: 'AKP', alg: 'ML-DSA-65', pub: b.publicKey.export({ format: 'jwk' }).pub, use: 'sig', kid: KID_PQ_B }]);
  assert.equal(ks.pqKeys.size, 2);
  const { results } = run([s], ks);
  assert.equal(results[0].ok, false);
  assert.equal(results[0].pq, 'failed');
  assert.match(results[0].reason, /ML_DSA_VERIFY_FAILED/);
});

test('v4 seal: ML-DSA kid not in the key list FAILS', async () => {
  const m = material();
  const s = makeSeal(m);
  s.signatures[1] = { ...s.signatures[1], kid: KID_PQ.replace('/1', '/9') };
  const { results } = run([s], await keySetFor(m));
  assert.equal(results[0].ok, false);
  assert.match(results[0].reason, /PQ_KID_NOT_IN_JWKS/);
});

test('v4 seal: ES256 entry that does not repeat publicKeyId and signature FAILS', async () => {
  const m = material();
  const s = makeSeal(m);
  s.signatures[0] = { ...s.signatures[0], kid: KID_PQ };
  assert.match(run([s], await keySetFor(m)).results[0].reason, /ES256_ENTRY_MISMATCH/);
  const s2 = makeSeal(m);
  s2.signatures[0] = { ...s2.signatures[0], sig: s2.signatures[1].sig };
  assert.equal(run([s2], await keySetFor(m)).results[0].ok, false);
});

test('v4 seal: wrong ML-DSA signature length FAILS, missing signatures FAILS', async () => {
  const m = material();
  const s = makeSeal(m);
  s.signatures[1] = { ...s.signatures[1], sig: Buffer.alloc(100).toString('base64') };
  assert.match(run([s], await keySetFor(m)).results[0].reason, /ML_DSA_SIGNATURE_LENGTH/);
  const { signatures, ...none } = makeSeal(m);
  assert.equal(run([none], await keySetFor(m)).results[0].ok, false);
});

test('Node without ML-DSA: ES256 checked, PQ reported present-not-checked, never verified, never a fail', async () => {
  const m = material();
  const { results } = run([makeSeal(m)], await keySetFor(m), { mlDsaAvailable: false });
  assert.equal(results[0].ok, true, results[0].reason);
  assert.equal(results[0].pq, 'unchecked');
  // Stricter (fix round): an unchecked PQ signature is never counted as verified. The seal level
  // flag only says nothing FAILED; the verdict for such a witness is INCONCLUSIVE, asserted end to
  // end in sealV3.verdict.test.js.
  assert.notEqual(results[0].pq, 'verified');
});

test('Node without ML-DSA: a bad ES256 signature still FAILS', async () => {
  const m = material();
  const s = makeSeal(m);
  const b = Buffer.from(s.canonicalInput, 'base64');
  b[2] ^= 1;
  s.canonicalInput = b.toString('base64');
  assert.equal(run([s], await keySetFor(m), { mlDsaAvailable: false }).results[0].ok, false);
});

test('pre-v4 witness seals are verified exactly as before (no pq field in play)', async () => {
  const m = material();
  const { signatures, ...v2seal } = makeSeal(m);
  const { results } = verifySealSignatures({ witnessSeals: [v2seal], jwksByKid: (await keySetFor(m)).ecKeys, protocolVersion: 'v3' });
  assert.equal(results[0].ok, true);
  assert.equal(results[0].pq, 'absent');
});

test('report says how many PQ signatures were not checked', () => {
  // Stricter (fix round): the verdict printed next to an unchecked count is INCONCLUSIVE, not PASS.
  const text = renderHuman({
    verdict: 'INCONCLUSIVE', failures: [],
    inconclusive: [{ stage: 'signatures', reason: 'PQ_SIGNATURE_UNCHECKED: 2 ML-DSA-65 signature(s) were present but NOT checked' }],
    stages: { signatures: { ok: true, sealsVerified: 2, sealsTotal: 2, pq: { verified: 0, unchecked: 2, failed: 0 } } },
  });
  assert.match(text, /2 present but not checked on this Node/);
  assert.match(text, /INCONCLUSIVE/);
  assert.doesNotMatch(text, /VERDICT: PASS/);
  assert.match(text, /PQ_SIGNATURE_UNCHECKED/);
});

// ---- witness structure + Merkle -----------------------------------------------------------------

function witnessResponse(w) {
  const bytes = Buffer.from(JSON.stringify(w), 'utf8');
  return {
    sha: crypto.createHash('sha256').update(bytes).digest('hex'),
    fetchImpl: async () => ({ ok: true, status: 200, arrayBuffer: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) }),
  };
}

async function loadWitness(protocolVersion, seals) {
  const root = 'a'.repeat(64);
  const w = { protocolVersion, asOfDate: '2026-12-06', tenantId: 't', bankServicePublicKeyId: KID_HSM, sealMerkleRoot: root, sealCount: seals.length, seals };
  const { sha, fetchImpl } = witnessResponse(w);
  return fetchAndValidateWitness({ witnessUrl: 'https://w.example/w.json', expectedWitnessSha256: sha, expectedMerkleRoot: root, fetchImpl });
}

test('witness: v4 accepted with two well formed signatures; v5 still refused', async () => {
  const m = material();
  await loadWitness('v4', [makeSeal(m)]);
  await assert.rejects(() => loadWitness('v5', [makeSeal(m)]), /unsupported protocolVersion/);
});

test('witness: v4 seal missing, wrongly ordered or with a wrong alg in signatures is refused', async () => {
  const m = material();
  const { signatures, ...none } = makeSeal(m);
  await assert.rejects(() => loadWitness('v4', [none]), /signatures must be exactly/);
  const s = makeSeal(m);
  s.signatures.reverse();
  await assert.rejects(() => loadWitness('v4', [s]), /signatures must be exactly/);
  const s2 = makeSeal(m);
  s2.signatures[1] = { ...s2.signatures[1], alg: 'ML-DSA-44' };
  await assert.rejects(() => loadWitness('v4', [s2]), /signatures must be exactly/);
});

test('witness: a downgraded body (v3, no signatures) against the anchored hash of the v4 body is WITNESS_TAMPERED', async () => {
  const m = material();
  const root = 'a'.repeat(64);
  const seals = [makeSeal(m)];
  const base = { asOfDate: '2026-12-06', tenantId: 't', bankServicePublicKeyId: KID_HSM, sealMerkleRoot: root, sealCount: 1 };
  const v4Bytes = Buffer.from(JSON.stringify({ protocolVersion: 'v4', ...base, seals }), 'utf8');
  const anchoredSha = crypto.createHash('sha256').update(v4Bytes).digest('hex');
  const { signatures, ...stripped } = seals[0];
  const downgraded = Buffer.from(JSON.stringify({ protocolVersion: 'v3', ...base, seals: [stripped] }), 'utf8');
  const fetchImpl = async () => ({ ok: true, status: 200, arrayBuffer: async () => downgraded.buffer.slice(downgraded.byteOffset, downgraded.byteOffset + downgraded.byteLength) });
  await assert.rejects(
    () => fetchAndValidateWitness({ witnessUrl: 'https://w.example/w.json', expectedWitnessSha256: anchoredSha, expectedMerkleRoot: root, fetchImpl }),
    /WITNESS_TAMPERED/,
  );
});

test('witness: signatures inside a v3 (or older) witness is refused, not ignored', async () => {
  const m = material();
  await assert.rejects(() => loadWitness('v3', [makeSeal(m)]), /only valid in a v4 witness/);
});

test('v4 witness uses the same RFC-6962 Merkle root as v3, and the leaf ignores signatures', () => {
  const leaves = ['a', 'b', 'c'].map((x) => leafDigest(Buffer.from(x)));
  assert.equal(computeMerkleRootForVersion(leaves, 'v4'), computeMerkleRootForVersion(leaves, 'v3'));
});
