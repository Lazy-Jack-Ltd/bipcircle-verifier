// Dual signature on a reserve attestation pack. Keys are generated in the test. No platform key is used.
// A pack with no signatureEnvelope keeps the one digest signature check.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

import {
  ATTESTATION_PACK_CLASSICAL_ALG,
  ATTESTATION_PACK_ENVELOPE,
  ATTESTATION_PACK_PQ_ALG,
  ATTESTATION_PACK_RECORD,
  attestationPackPqKeyVersion,
  verifyAttestationPack,
} from '../src/attestationPack.js';
import { ML_DSA_65_PUBLIC_KEY_BYTES, ML_DSA_65_SIGNATURE_BYTES, mlDsaSupported } from '../src/sigverify.js';

const HAS = mlDsaSupported();
const needMlDsa = { skip: !HAS && 'node:crypto has no ML-DSA on this Node' };

const ENVELOPE = 'pq-dual-sign.v1';
const RECORD = 'reserve-attestation-pack';
const CLASSICAL = 'EC_SIGN_P256_SHA256';
const PQ_ALG = 'PQ_SIGN_ML_DSA_65';
const HSM = 'projects/p/locations/r/keyRings/ring/cryptoKeys/test-pack-key/cryptoKeyVersions/4';
const PQV = 'projects/p/locations/r/keyRings/ring/cryptoKeys/test-pack-key-pq/cryptoKeyVersions/1';

const FIELDS = {
  tenantId: 'tenant-a',
  tokenAddress: `0x${'AbCdEf01'.repeat(5)}`,
  reserveValue: 1000,
  haircut: '0.25',
  attestorId: 'attestor',
  attestedAt: '2026-12-01T00:00:00.000Z',
  chain: 'ethereum',
  correlationId: 'corr-1',
};

function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

function contentOf(fields) {
  const payload = {
    tenantId: fields.tenantId,
    tokenAddress: fields.tokenAddress.toLowerCase(),
    reserveValue: String(fields.reserveValue),
    haircut: String(fields.haircut),
    attestorId: fields.attestorId,
    attestedAt: fields.attestedAt,
    chain: fields.chain,
  };
  const bytes = Buffer.from(JSON.stringify(payload), 'utf8');
  return { bytes, hex: crypto.createHash('sha256').update(bytes).digest('hex') };
}

function statementFor(hex) {
  const body = {
    envelope: ENVELOPE,
    record: RECORD,
    contentSha256: hex,
    signers: [
      { alg: CLASSICAL, keyVersion: HSM },
      { alg: PQ_ALG, keyVersion: PQV },
    ],
  };
  return Buffer.from(canonicalJson(body), 'utf8');
}

function material() {
  const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const pq = HAS ? crypto.generateKeyPairSync('ml-dsa-65') : null;
  return { ec, pq };
}

function trust(m, extra = {}) {
  const pqPublicKey = m.pq
    ? m.pq.publicKey.export({ format: 'jwk' }).pub
    : crypto.randomBytes(ML_DSA_65_PUBLIC_KEY_BYTES).toString('base64url');
  return {
    classicalPublicKey: m.ec.publicKey.export({ type: 'spki', format: 'pem' }),
    pqPublicKey,
    hsmKeyVersion: HSM,
    ...extra,
  };
}

function flip(b64) {
  const buf = Buffer.from(b64, 'base64');
  buf[buf.length - 1] ^= 0x01;
  return buf.toString('base64');
}

function buildDual(m) {
  const { bytes, hex } = contentOf(FIELDS);
  const statement = statementFor(hex);
  const classicalSig = crypto.sign('sha256', statement, { key: m.ec.privateKey, dsaEncoding: 'der' }).toString('base64');
  const mlSig = m.pq
    ? crypto.sign(null, statement, m.pq.privateKey).toString('base64')
    : Buffer.alloc(ML_DSA_65_SIGNATURE_BYTES, 7).toString('base64');
  const pack = {
    ...FIELDS,
    signature: classicalSig,
    signatureEnvelope: ENVELOPE,
    signatures: [
      { alg: CLASSICAL, keyVersion: HSM, sig: classicalSig },
      { alg: PQ_ALG, keyVersion: PQV, sig: mlSig },
    ],
  };
  return { pack, bytes, hex, statement };
}

function check(pack, m, extra) {
  return verifyAttestationPack(pack, trust(m, extra));
}

test('published dual labels and the composed post-quantum key version', () => {
  assert.equal(ATTESTATION_PACK_ENVELOPE, ENVELOPE);
  assert.equal(ATTESTATION_PACK_RECORD, RECORD);
  assert.equal(ATTESTATION_PACK_CLASSICAL_ALG, CLASSICAL);
  assert.equal(ATTESTATION_PACK_PQ_ALG, PQ_ALG);
  assert.equal(attestationPackPqKeyVersion(HSM), PQV);
  assert.equal(attestationPackPqKeyVersion('not-a-key-version'), null);
});

test('a dual reserve attestation pack built with test keys passes', needMlDsa, () => {
  const m = material();
  const { pack, hex } = buildDual(m);
  assert.equal(pack.signature, pack.signatures[0].sig);
  assert.match(hex, /^[0-9a-f]{64}$/);
  assert.equal(pack.correlationId, 'corr-1');
  const result = check(pack, m);
  assert.equal(result.ok, true, result.reason);
});

test('an unknown signature envelope fails', () => {
  const m = material();
  const { pack } = buildDual(m);
  pack.signatureEnvelope = 'pq-dual-sign.v2';
  const result = check(pack, m);
  assert.equal(result.ok, false);
  assert.match(result.reason, /ENVELOPE/);
});

test('a record label other than reserve-attestation-pack fails', () => {
  const m = material();
  const { pack } = buildDual(m);
  pack.record = 'reserve-attestation-report';
  assert.match(check(pack, m).reason, /RECORD_LABEL/);
  const { pack: other } = buildDual(m);
  assert.match(check(other, m, { record: 'other-record' }).reason, /RECORD_LABEL/);
});

test('a classical algorithm other than EC_SIGN_P256_SHA256 fails', () => {
  const m = material();
  const { pack } = buildDual(m);
  pack.signatures[0] = { ...pack.signatures[0], alg: 'EC_SIGN_P384_SHA384' };
  const result = check(pack, m);
  assert.equal(result.ok, false);
  assert.match(result.reason, /CLASSICAL_ALG/);
});

test('a second algorithm other than PQ_SIGN_ML_DSA_65 fails', () => {
  const m = material();
  const { pack } = buildDual(m);
  pack.signatures[1] = { ...pack.signatures[1], alg: 'ML-DSA-65' };
  assert.match(check(pack, m).reason, /PQ_ALG/);
});

test('an ML-DSA-65 signature of the wrong length fails', () => {
  const m = material();
  const { pack } = buildDual(m);
  pack.signatures[1] = { ...pack.signatures[1], sig: Buffer.alloc(10).toString('base64') };
  const result = check(pack, m);
  assert.equal(result.ok, false);
  assert.match(result.reason, /ML_DSA_SIGNATURE_LENGTH/);
});

test('a classical signature that does not verify over the statement fails', () => {
  const m = material();
  const { pack } = buildDual(m);
  pack.signatures[0] = { ...pack.signatures[0], sig: flip(pack.signatures[0].sig) };
  pack.signature = pack.signatures[0].sig;
  const flipped = check(pack, m);
  assert.equal(flipped.ok, false);
  assert.match(flipped.reason, /does not verify over the statement/);
  const { bytes } = contentOf(FIELDS);
  const overDigest = crypto.sign('sha256', bytes, { key: m.ec.privateKey, dsaEncoding: 'der' }).toString('base64');
  const { pack: pack2 } = buildDual(m);
  pack2.signatures[0] = { ...pack2.signatures[0], sig: overDigest };
  pack2.signature = overDigest;
  assert.match(check(pack2, m).reason, /does not verify over the statement/);
});

test('an ML-DSA-65 signature that does not verify over the same statement fails', needMlDsa, () => {
  const m = material();
  const { pack } = buildDual(m);
  pack.signatures[1] = { ...pack.signatures[1], sig: flip(pack.signatures[1].sig) };
  const result = check(pack, m);
  assert.equal(result.ok, false);
  assert.match(result.reason, /ML_DSA_VERIFY_FAILED/);
});

test('a missing public key fails', () => {
  const m = material();
  const { pack } = buildDual(m);
  assert.match(check(pack, m, { pqPublicKey: null }).reason, /PUBLIC_KEY_MISSING/);
  assert.match(check(pack, m, { classicalPublicKey: null }).reason, /PUBLIC_KEY_MISSING/);
});

test('a key version that is not the configured one fails', () => {
  const m = material();
  const { pack } = buildDual(m);
  pack.signatures[1] = { ...pack.signatures[1], keyVersion: PQV.replace('/cryptoKeyVersions/1', '/cryptoKeyVersions/2') };
  assert.match(check(pack, m).reason, /KEY_VERSION/);
  const { pack: claimed } = buildDual(m);
  const name = 'not-a-key-version';
  claimed.signatures[0] = { ...claimed.signatures[0], keyVersion: name };
  claimed.signatures[1] = { ...claimed.signatures[1], keyVersion: `${name}-pq` };
  assert.match(check(claimed, m, { hsmKeyVersion: name }).reason, /KEY_VERSION/);
});

test('an ML-DSA-65 signature that is not checked fails', () => {
  const m = material();
  const { pack } = buildDual(m);
  const result = check(pack, m, { mlDsaAvailable: false });
  assert.equal(result.ok, false);
  assert.match(result.reason, /PQ_SIGNATURE_UNCHECKED/);
});

test('the bare signature must repeat the first signature', () => {
  const m = material();
  const { pack } = buildDual(m);
  pack.signature = flip(pack.signature);
  assert.match(check(pack, m).reason, /SIGNATURE_FIELD/);
});

test('signatures must be exactly two closed entries', () => {
  const m = material();
  const { pack } = buildDual(m);
  pack.signatures = [pack.signatures[0]];
  assert.match(check(pack, m).reason, /SIGNATURES_MALFORMED/);
  const { pack: extra } = buildDual(m);
  extra.signatures[1] = { ...extra.signatures[1], note: 'x' };
  assert.match(check(extra, m).reason, /SIGNATURES_MALFORMED/);
});

test('a carried content digest that is not the seven-field hash fails', () => {
  const m = material();
  const { pack } = buildDual(m);
  pack.digestHex = 'ab';
  assert.match(check(pack, m).reason, /CONTENT_DIGEST/);
  const { pack: upper } = buildDual(m);
  upper.contentSha256 = contentOf(FIELDS).hex.toUpperCase();
  assert.match(check(upper, m).reason, /CONTENT_DIGEST/);
});

test('a pack with no signatureEnvelope keeps the one digest signature check', () => {
  const m = material();
  const { bytes } = contentOf(FIELDS);
  const signature = crypto.sign('sha256', bytes, { key: m.ec.privateKey, dsaEncoding: 'der' }).toString('base64');
  const pack = { ...FIELDS, signature };
  assert.equal(pack.signatureEnvelope, undefined);
  const result = verifyAttestationPack(pack, { classicalPublicKey: m.ec.publicKey });
  assert.equal(result.ok, true, result.reason);
  const tampered = verifyAttestationPack({ ...pack, reserveValue: 1001 }, { classicalPublicKey: m.ec.publicKey });
  assert.equal(tampered.ok, false);
  assert.match(tampered.reason, /digest signature does not verify/);
  const { pack: dual } = buildDual(m);
  delete dual.signatureEnvelope;
  const asDigest = verifyAttestationPack(dual, { classicalPublicKey: m.ec.publicKey });
  assert.equal(asDigest.ok, false);
  assert.match(asDigest.reason, /digest signature does not verify/);
  const noKey = verifyAttestationPack(pack, {});
  assert.match(noKey.reason, /PUBLIC_KEY_MISSING/);
});
