/**
 * sealV2.test.js — G170: the verifier reads the v2 account seal.
 *
 * Seals here are produced by the bank service's own signer code (vendored in
 * test/fixtures/vendored/bankServiceSealSigner.mjs, VERSION note inside) with a
 * stub KMS key, so the bytes under test are the real producer's, not a
 * re-implementation in the test.
 *
 * Envelope `version` (v1/v2 = HMAC only / HMAC + KMS) is a different axis from
 * `canonicalVersion` (absent = no account named, 2 = account named).
 */

import { test, describe, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

import { buildCanonicalInput } from '../src/canonical.js';
import { computeMerkleRootForVersion, leafDigest } from '../src/merkle.js';
import { verify } from '../src/index.js';
import { verifySealSignatures } from '../src/sigverify.js';
import { sumBankReservesDetailed } from '../src/onchain.js';
import { classifySealVersion } from '../src/sealVersion.js';
import { _setForTests as setRegistryForTests, _resetForTests as resetRegistry } from '../src/tenantRegistry.js';
import { buildSealSigner } from './fixtures/vendored/bankServiceSealSigner.mjs';

const TENANT = 'tvvin-acct';
const ENDPOINT = '/v1/balance';
const KID = 'projects/bipcircle/locations/europe-west2/keyRings/bank-service-signers/cryptoKeys/tvvin-acct-signer/cryptoKeyVersions/1';
const KID_PATTERN = '^projects/bipcircle/locations/europe-west2/keyRings/bank-service-signers/cryptoKeys/tvvin-acct-signer/cryptoKeyVersions/\\d+$';
const TXHASH = 'E'.repeat(64);
const ISSUER = 'rExampleIssuerAddress0000000000000000000';
const ETH_RPC = 'https://eth-rpc.example';
const CONTRACT = `0x${'dd'.repeat(20)}`;
const WITNESS_URL = `https://storage.googleapis.com/witnesses/${TENANT}/w.json`;
const ACCT = 'acct-uid-111';
const OTHER_ACCT = 'acct-uid-222';

const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const kmsSigner = {
  keyVersionName: KID,
  sign: async (bytes) => crypto.sign('sha256', bytes, { key: privateKey, dsaEncoding: 'der' }),
};
const signer = buildSealSigner({ kmsSigner });
const jwksByKid = new Map([[KID, publicKey]]);

const balance = (extra = {}) => ({
  type: 'balance', endpoint: ENDPOINT, provider: 'starling', currency: 'GBP',
  availableBalance: '1000.00', asOf: new Date().toISOString(), ...extra,
});

/** A witness seal entry exactly as a witness would carry the signer's envelope. */
async function signedSeal(payload) {
  const env = await signer.sign(payload, TENANT, ENDPOINT);
  const seal = { eventId: env.eventId, signedAt: env.signedAt, canonicalInput: env.canonicalInput, signature: env.signature, publicKeyId: env.publicKeyId };
  if (env.canonicalVersion !== undefined) seal.canonicalVersion = env.canonicalVersion;
  return { env, seal };
}

/** Hand-sign arbitrary canonical bytes with the real key (for versions the real signer never emits). */
function handSeal(obj, envelopeExtra = {}) {
  const eventId = crypto.randomUUID();
  const signedAt = new Date().toISOString();
  const merged = { ...obj, tenantId: TENANT, eventId, signedAt, endpoint: ENDPOINT };
  const sorted = {};
  for (const k of Object.keys(merged).sort()) sorted[k] = merged[k];
  const bytes = Buffer.from(JSON.stringify(sorted), 'utf8');
  const signature = crypto.sign('sha256', bytes, { key: privateKey, dsaEncoding: 'der' }).toString('base64');
  return { eventId, signedAt, canonicalInput: bytes.toString('base64'), signature, publicKeyId: KID, ...envelopeExtra };
}

const sigResult = (seal) => verifySealSignatures({ witnessSeals: [seal], jwksByKid }).results[0];
const sum = (seals, opts = {}) => sumBankReservesDetailed(seals, 2, 'GBP', opts);
const tamper = (seal, fn) => {
  const obj = JSON.parse(Buffer.from(seal.canonicalInput, 'base64').toString('utf8'));
  fn(obj);
  return { ...seal, canonicalInput: Buffer.from(JSON.stringify(obj), 'utf8').toString('base64') };
};

describe('canonical input: v1 exactly as before, v2 byte for byte as the bank signer', () => {
  test('a v2 seal from the real signer: signed bytes carry bankAccountId and canonicalVersion 2, and buildCanonicalInput rebuilds them exactly', async () => {
    const payload = balance({ bankAccountId: ACCT });
    const { env, seal } = await signedSeal(payload);
    assert.equal(env.canonicalVersion, 2);
    const signed = Buffer.from(seal.canonicalInput, 'base64').toString('utf8');
    assert.equal(JSON.parse(signed).canonicalVersion, 2);
    assert.equal(JSON.parse(signed).bankAccountId, ACCT);
    const rebuilt = buildCanonicalInput({ payload, tenantId: TENANT, eventId: env.eventId, signedAt: env.signedAt, endpoint: ENDPOINT, canonicalVersion: 2 });
    assert.equal(rebuilt, signed);
  });

  test('a v1 seal from the real signer (no account): rebuilt with no canonicalVersion, identical to today', async () => {
    const payload = balance();
    const { env, seal } = await signedSeal(payload);
    assert.equal(env.canonicalVersion, undefined);
    const signed = Buffer.from(seal.canonicalInput, 'base64').toString('utf8');
    assert.ok(!signed.includes('canonicalVersion'));
    for (const v of [undefined, 1]) {
      assert.equal(buildCanonicalInput({ payload, tenantId: TENANT, eventId: env.eventId, signedAt: env.signedAt, endpoint: ENDPOINT, canonicalVersion: v }), signed);
    }
  });

  test('a v2 rebuild with no bankAccountId, an empty one, or an unknown version is refused', () => {
    const base = { tenantId: TENANT, eventId: 'e', signedAt: 's', endpoint: ENDPOINT };
    assert.throws(() => buildCanonicalInput({ ...base, payload: balance(), canonicalVersion: 2 }), /requires payload.bankAccountId/);
    assert.throws(() => buildCanonicalInput({ ...base, payload: balance({ bankAccountId: '' }), canonicalVersion: 2 }), /requires payload.bankAccountId/);
    assert.throws(() => buildCanonicalInput({ ...base, payload: balance({ bankAccountId: ACCT }), canonicalVersion: 3 }), /unknown canonicalVersion/);
    assert.throws(() => buildCanonicalInput({ ...base, payload: balance({ bankAccountId: ACCT }), canonicalVersion: '2' }), /unknown canonicalVersion/);
  });

  test('swapping the account changes the bytes (rebuild differs from the signed input)', async () => {
    const { env, seal } = await signedSeal(balance({ bankAccountId: ACCT }));
    const signed = Buffer.from(seal.canonicalInput, 'base64').toString('utf8');
    const swapped = buildCanonicalInput({ payload: balance({ bankAccountId: OTHER_ACCT }), tenantId: TENANT, eventId: env.eventId, signedAt: env.signedAt, endpoint: ENDPOINT, canonicalVersion: 2 });
    assert.notEqual(swapped, signed);
  });
});

describe('signature stage', () => {
  test('a v2 account seal verifies', async () => {
    const { seal } = await signedSeal(balance({ bankAccountId: ACCT }));
    assert.equal(sigResult(seal).ok, true);
  });

  test('a v1 seal still verifies (old attestations keep verifying)', async () => {
    const { seal } = await signedSeal(balance());
    assert.equal(sigResult(seal).ok, true);
  });

  test('a swapped account fails', async () => {
    const { seal } = await signedSeal(balance({ bankAccountId: ACCT }));
    const r = sigResult(tamper(seal, (o) => { o.bankAccountId = OTHER_ACCT; }));
    assert.equal(r.ok, false);
    assert.match(r.reason, /ECDSA_VERIFY_FAILED/);
  });

  test('a dropped account fails', async () => {
    const { seal } = await signedSeal(balance({ bankAccountId: ACCT }));
    assert.equal(sigResult(tamper(seal, (o) => { delete o.bankAccountId; })).ok, false);
  });

  test('a dropped canonicalVersion fails (a v2 seal cannot be passed off as v1)', async () => {
    const { seal } = await signedSeal(balance({ bankAccountId: ACCT }));
    assert.equal(sigResult(tamper(seal, (o) => { delete o.canonicalVersion; })).ok, false);
  });

  test('a v2 seal whose signed bytes carry no bankAccountId is refused even though the signature is genuine', () => {
    const r = sigResult(handSeal(balance({ canonicalVersion: 2 })));
    assert.equal(r.ok, false);
    assert.match(r.reason, /SEAL_ACCOUNT_MISSING/);
  });

  test('an empty or non-string bankAccountId in a v2 seal is refused', () => {
    for (const bad of ['', null, 7]) {
      const r = sigResult(handSeal(balance({ canonicalVersion: 2, bankAccountId: bad })));
      assert.equal(r.ok, false, `bankAccountId=${JSON.stringify(bad)}`);
      assert.match(r.reason, /SEAL_ACCOUNT_MISSING/);
    }
  });

  test('an unknown version is refused even though the signature is genuine', () => {
    for (const v of [3, 0, '2', null, 2.5, true]) {
      const r = sigResult(handSeal(balance({ bankAccountId: ACCT, canonicalVersion: v })));
      assert.equal(r.ok, false, `canonicalVersion=${JSON.stringify(v)}`);
      assert.match(r.reason, /SEAL_VERSION_UNKNOWN/);
    }
  });

  test('an envelope canonicalVersion that disagrees with the signed bytes is refused, both ways', async () => {
    const v1 = await signedSeal(balance());
    assert.match(sigResult({ ...v1.seal, canonicalVersion: 2 }).reason, /SEAL_VERSION_MISMATCH/);
    const v2 = await signedSeal(balance({ bankAccountId: ACCT }));
    assert.match(sigResult({ ...v2.seal, canonicalVersion: 1 }).reason, /SEAL_VERSION_MISMATCH/);
    assert.match(sigResult({ ...v2.seal, canonicalVersion: 3 }).reason, /SEAL_VERSION_UNKNOWN/);
  });

  test('control: an explicit canonicalVersion 1 in the signed bytes is the v1 form and verifies', () => {
    assert.equal(sigResult(handSeal(balance({ canonicalVersion: 1 }))).ok, true);
  });
});

describe('classifySealVersion', () => {
  test('v1, v2 and the account-bound rule', () => {
    assert.deepEqual(classifySealVersion({ a: 1 }), { version: 1, bankAccountId: null });
    assert.deepEqual(classifySealVersion({ canonicalVersion: 2, bankAccountId: 'x' }), { version: 2, bankAccountId: 'x' });
    assert.deepEqual(classifySealVersion({ canonicalVersion: 2, bankAccountId: 'x' }, { accountBound: true }), { version: 2, bankAccountId: 'x' });
    assert.throws(() => classifySealVersion({ a: 1 }, { accountBound: true }), /SEAL_V1_FOR_ACCOUNT_BOUND/);
    assert.throws(() => classifySealVersion(null), /SEAL_PAYLOAD_MALFORMED/);
  });

  test('a version 1 input that still carries bankAccountId is refused when account bound, and accepted when the flag is off', () => {
    // The pre-account-binding multi-bank reference: bankAccountId is present, canonicalVersion is not 2.
    // A mutant that throws only when the account id is missing would accept this and still pass the v1-with-no-account tests.
    for (const payload of [{ bankAccountId: ACCT }, { bankAccountId: ACCT, canonicalVersion: 1 }]) {
      assert.throws(() => classifySealVersion(payload, { accountBound: true }), /SEAL_V1_FOR_ACCOUNT_BOUND/);
      assert.deepEqual(classifySealVersion(payload), { version: 1, bankAccountId: ACCT });
      assert.deepEqual(classifySealVersion(payload, { accountBound: false }), { version: 1, bankAccountId: ACCT });
    }
  });
});

describe('reserve sum', () => {
  test('a v2 account seal and a v1 seal both sum when the coin is not account bound', async () => {
    const v2 = (await signedSeal(balance({ bankAccountId: ACCT }))).seal;
    assert.equal(sum([v2]).totalMinorUnits, 100000n);
    const v1 = (await signedSeal(balance())).seal;
    assert.equal(sum([v1]).totalMinorUnits, 100000n);
  });

  test('account bound coin: a v1 seal is refused, a v2 seal is accepted', async () => {
    const v1 = (await signedSeal(balance())).seal;
    assert.throws(() => sum([v1], { accountBound: true }), /SEAL_V1_FOR_ACCOUNT_BOUND/);
    const v2 = (await signedSeal(balance({ bankAccountId: ACCT }))).seal;
    assert.equal(sum([v2], { accountBound: true }).totalMinorUnits, 100000n);
  });

  test('a v2 seal with no account and an unknown version are refused when summing', () => {
    assert.throws(() => sum([handSeal(balance({ canonicalVersion: 2 }))]), /SEAL_ACCOUNT_MISSING/);
    assert.throws(() => sum([handSeal(balance({ bankAccountId: ACCT, canonicalVersion: 3 }))]), /SEAL_VERSION_UNKNOWN/);
  });

  test('accountBound is false unless the caller says true (control)', async () => {
    const v1 = (await signedSeal(balance())).seal;
    for (const o of [{}, { accountBound: false }, { accountBound: 'yes' }]) assert.equal(sum([v1], o).matchedSealCount, 1);
  });

  test('account bound applies after the currency filter: a v1 seal for another currency does not fail this cell', async () => {
    const gbp = (await signedSeal(balance({ bankAccountId: ACCT }))).seal;
    const eur = (await signedSeal(balance({ currency: 'EUR', availableBalance: '50.00' }))).seal;
    const pair = [gbp, eur];
    // Mutant killed: classifying with accountBound before the currency filter throws SEAL_V1_FOR_ACCOUNT_BOUND on the EUR seal.
    const bound = sum(pair, { accountBound: true });
    assert.equal(bound.matchedSealCount, 1);
    assert.equal(bound.totalMinorUnits, 100000n);
    const alone = sum([gbp], { accountBound: true });
    assert.equal(alone.totalMinorUnits, 100000n);
    // Control: the same pair with the flag off counts the GBP seal only.
    const unbound = sum(pair);
    assert.equal(unbound.matchedSealCount, 1);
    assert.equal(unbound.totalMinorUnits, 100000n);
    // Control: the EUR seal is a normal v1 seal. Its own cell, not account bound, still sums it.
    const eurCell = sumBankReservesDetailed(pair, 2, 'EUR');
    assert.equal(eurCell.matchedSealCount, 1);
    assert.equal(eurCell.totalMinorUnits, 5000n);
    // The EUR cell, were it account bound, refuses its own v1 seal.
    assert.throws(() => sumBankReservesDetailed([eur], 2, 'EUR', { accountBound: true }), /SEAL_V1_FOR_ACCOUNT_BOUND/);
    // Universal version rules still apply before the filter, to every balance seal.
    assert.throws(() => sum([gbp, handSeal(balance({ currency: 'EUR', canonicalVersion: 3 }))], { accountBound: true }), /SEAL_VERSION_UNKNOWN/);
    assert.throws(() => sum([gbp, handSeal(balance({ currency: 'EUR', canonicalVersion: 2 }))], { accountBound: true }), /SEAL_ACCOUNT_MISSING/);
  });

  test('a version 1 seal that carries bankAccountId is refused in the sum when the coin is account bound', () => {
    const seal = handSeal(balance({ bankAccountId: ACCT }));
    assert.throws(() => sum([seal], { accountBound: true }), /SEAL_V1_FOR_ACCOUNT_BOUND/);
    // Control: the same seal sums when the coin is not account bound.
    assert.equal(sum([seal]).totalMinorUnits, 100000n);
    assert.equal(sum([seal], { accountBound: false }).matchedSealCount, 1);
  });
});

describe('registry accountBound', () => {
  beforeEach(() => resetRegistry());
  const tok = (extra) => ({ label: 'T', chain: 'ethereum', contract: CONTRACT, decimals: 2, currency: 'GBP', reserveCurrency: 'GBP', ...extra });
  const reg = (token) => setRegistryForTests({ tenants: [{ tenantId: TENANT, bankServiceUrl: 'https://bank.example', xrplIssuerAddress: ISSUER, kidPattern: KID_PATTERN, tokens: [token] }] });

  test('accepts true, false and absent; refuses anything else', () => {
    for (const v of [true, false, undefined]) assert.doesNotThrow(() => reg(tok({ accountBound: v })));
    for (const v of ['true', 1, null]) assert.throws(() => reg(tok({ accountBound: v })), /accountBound must be true or false/);
  });
});

/** End to end through verify(): one balance seal, one GBP token. */
async function world(seal) {
  const date = seal.signedAt.slice(0, 10);
  const bytes = Buffer.from(seal.canonicalInput, 'base64');
  const sealMerkleRoot = computeMerkleRootForVersion([leafDigest(bytes)], 'v1');
  const witness = { protocolVersion: 'v1', asOfDate: date, tenantId: TENANT, bankServicePublicKeyId: KID, sealMerkleRoot, sealCount: 1, seals: [seal] };
  const witnessJson = JSON.stringify(witness);
  const witnessSha256 = crypto.createHash('sha256').update(witnessJson, 'utf8').digest('hex');
  const jwk = publicKey.export({ format: 'jwk' });
  const jwks = { keys: [{ kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, use: 'sig', alg: 'ES256', kid: KID }] };
  const memo5 = { protocolVersion: 'v1', sealMerkleRoot, witnessSha256, bankServicePublicKeyId: KID, sealCount: 1, witnessUrl: WITNESS_URL };
  const hex = (s) => Buffer.from(s, 'utf8').toString('hex').toUpperCase();
  const record = ['v2', date, 'ethereum-sepolia', CONTRACT, 'GBP', 'balanced', 'null', 'null', 'null', 'null', `${date}_${TENANT}_ethereum-sepolia_${CONTRACT}`].join('|');
  const xrplTx = { result: { Account: ISSUER, ledger_index: 1, Memos: [
    { Memo: { MemoType: hex('treasury-attestation-v1'), MemoData: hex(record) } },
    { Memo: { MemoType: hex('reserve-verifier-v1'), MemoData: hex(JSON.stringify(memo5)) } },
  ] } };
  return async (url, opts) => {
    if (typeof url === 'string' && url.includes('.well-known/bank-service-keys')) return { ok: true, json: async () => jwks };
    if (url === WITNESS_URL) {
      const b = Buffer.from(witnessJson, 'utf8');
      return { ok: true, arrayBuffer: async () => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) };
    }
    let body = {};
    try { body = JSON.parse(opts?.body || '{}'); } catch { /* not JSON */ }
    if (body.method === 'eth_call') return { ok: true, json: async () => ({ jsonrpc: '2.0', id: 1, result: `0x${(100000n).toString(16)}` }) };
    return { ok: true, json: async () => xrplTx };
  };
}

describe('end to end through verify()', () => {
  beforeEach(() => resetRegistry());
  const setReg = (accountBound) => {
    resetRegistry();
    setRegistryForTests({ tenants: [{ tenantId: TENANT, bankServiceUrl: 'https://bank.example', xrplIssuerAddress: ISSUER, kidPattern: KID_PATTERN,
      tokens: [{ label: 'T', chain: 'ethereum', contract: CONTRACT, decimals: 2, currency: 'GBP', reserveCurrency: 'GBP', ...(accountBound === undefined ? {} : { accountBound }) }] }] });
  };
  const run = async (seal) => verify({ txHash: TXHASH, tenantId: TENANT, fetchImpl: await world(seal), ethRpcUrl: ETH_RPC });

  test('PASS: a v2 account seal backs an account bound coin', async () => {
    setReg(true);
    const r = await run((await signedSeal(balance({ bankAccountId: ACCT }))).seal);
    assert.equal(r.verdict, 'PASS', JSON.stringify([r.failures, r.inconclusive]));
  });

  test('FAIL: a v1 seal presented for an account bound coin', async () => {
    setReg(true);
    const r = await run((await signedSeal(balance())).seal);
    assert.equal(r.verdict, 'FAIL');
    assert.ok(r.failures.some((f) => /SEAL_V1_FOR_ACCOUNT_BOUND/.test(f.reason)), JSON.stringify(r.failures));
  });

  test('FAIL: a version 1 seal that carries bankAccountId is refused for an account bound coin', async () => {
    setReg(true);
    const r = await run(handSeal(balance({ bankAccountId: ACCT })));
    assert.equal(r.verdict, 'FAIL');
    assert.ok(r.failures.some((f) => /SEAL_V1_FOR_ACCOUNT_BOUND/.test(f.reason)), JSON.stringify(r.failures));
  });

  test('control: the same version 1 seal with bankAccountId still PASSes when the coin is not account bound', async () => {
    for (const flag of [undefined, false]) {
      setReg(flag);
      const r = await run(handSeal(balance({ bankAccountId: ACCT })));
      assert.equal(r.verdict, 'PASS', JSON.stringify([r.failures, r.inconclusive]));
    }
  });

  test('control: the same v1 seal still PASSes when the registry does not mark the coin account bound', async () => {
    for (const flag of [undefined, false]) {
      setReg(flag);
      const r = await run((await signedSeal(balance())).seal);
      assert.equal(r.verdict, 'PASS', JSON.stringify([r.failures, r.inconclusive]));
    }
  });

  test('FAIL: a swapped account breaks the signature stage', async () => {
    setReg(false);
    const { seal } = await signedSeal(balance({ bankAccountId: ACCT }));
    const r = await run(tamper(seal, (o) => { o.bankAccountId = OTHER_ACCT; }));
    assert.equal(r.verdict, 'FAIL');
  });

  test('FAIL: an unknown canonical version fails the run', async () => {
    setReg(false);
    const r = await run(handSeal(balance({ bankAccountId: ACCT, canonicalVersion: 3 })));
    assert.equal(r.verdict, 'FAIL');
  });
});
