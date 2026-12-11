// SEAL-V3 fix round: end to end verdicts for a v4 witness, against the REAL kid patterns shipped in
// src/tenants.json for tvvin-sandbox (not patterns written in the test).
//
// - A v4 witness whose ML-DSA signature could not be checked (Node without ML-DSA) is INCONCLUSIVE,
//   never PASS. Forced on any Node with the mlDsaAvailable test seam.
// - The key names this change creates (-pq) load; any other name still fails the whole key list.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

import { buildCanonicalInput } from '../src/canonical.js';
import { computeMerkleRootForVersion, leafDigest } from '../src/merkle.js';
import { verify } from '../src/index.js';
import { mlDsaSupported } from '../src/sigverify.js';
import { anchoredTx, xrplAtHeight } from './support/anchorShape.js';
import {
  _setForTests as setRegistryForTests,
  _resetForTests as resetRegistry,
  lookupTenant,
} from '../src/tenantRegistry.js';

const HAS = mlDsaSupported();
const needMlDsa = { skip: !HAS && 'node:crypto has no ML-DSA on this Node' };

const TENANT = 'tvvin-sandbox';
const DATE = '2026-12-06';
const ENDPOINT = '/v1/balance';
const TXHASH = 'B'.repeat(64);
const PUBLISHER = 'rL78qvWguiRiTjkwX4m8WfXaA84Te1ju2u';
const TOKEN_ISSUER = 'rD1ggC6jCbHD8cK9YFs3rCmQNE8abABt34';
const WITNESS_URL = `https://storage.googleapis.com/witnesses/${TENANT}/${DATE}.json`;
const KEY_ROOT = 'projects/bipcircle/locations/europe-west2/keyRings/bank-service-signers/cryptoKeys';
const BANK_URL = 'https://bank-service-tvvin-sandbox-yrikeqyelq-nw.a.run.app';
const KID_HSM = `${KEY_ROOT}/tvvin-sandbox-signer/cryptoKeyVersions/3`;
const KID_PQ = `${KEY_ROOT}/tvvin-sandbox-signer-pq/cryptoKeyVersions/1`;

const TOKEN = {
  label: 'TVV-XRPL-Testnet', chain: 'xrpl', issuer: TOKEN_ISSUER,
  currency: 'TVV', decimals: 2, reserveCurrency: 'GBP',
};

// The real shipped pattern for the sandbox deployment.
function shippedPattern() {
  resetRegistry();
  const t = lookupTenant(TENANT);
  const entry = t.bankServices.find((s) => s.bankServiceUrl === BANK_URL);
  assert.ok(entry, 'sandbox deployment is pinned in tenants.json');
  return entry.kidRegex.source;
}

function pin() {
  const kidPattern = shippedPattern();
  setRegistryForTests({
    tenants: [{
      tenantId: TENANT, bipcircleTenantId: TENANT, xrplPublishingAccount: PUBLISHER,
      bankServices: [{ label: 'sandbox', bankServiceUrl: BANK_URL, kidPattern }],
      tokens: [TOKEN],
      reserveAccounts: [{ currency: 'GBP', provider: 'starling', bankAccountId: null }], // VERIFIERFIX2 B6
    }],
  });
}

beforeEach(() => { pin(); });

function world({ extraKeys = [], badEs = false } = {}) {
  const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  let pqPriv = null;
  let pubB64u;
  if (HAS) {
    const pair = crypto.generateKeyPairSync('ml-dsa-65');
    pubB64u = pair.publicKey.export({ format: 'jwk' }).pub;
    pqPriv = pair.privateKey;
  } else {
    pubB64u = crypto.randomBytes(1952).toString('base64url');
  }

  const seals = [];
  const leaves = [];
  for (let i = 1; i <= 2; i += 1) {
    const eventId = `00000000-0000-4000-8000-${i.toString().padStart(12, '0')}`;
    const signedAt = `${DATE}T10:00:0${i}.000Z`;
    const payload = { type: 'balance', provider: 'starling', currency: 'GBP', availableBalance: '3000.00', asOf: signedAt };
    const canonical = Buffer.from(
      buildCanonicalInput({ payload, tenantId: TENANT, eventId, signedAt, endpoint: ENDPOINT }), 'utf8',
    );
    const signed = badEs ? Buffer.concat([canonical, Buffer.from('x')]) : canonical;
    const es = crypto.sign('sha256', signed, { key: ec.privateKey, dsaEncoding: 'der' }).toString('base64');
    const ml = (pqPriv ? crypto.sign(null, canonical, pqPriv) : Buffer.alloc(3309, 9)).toString('base64');
    seals.push({
      eventId, signedAt,
      canonicalInput: canonical.toString('base64'),
      signature: es,
      publicKeyId: KID_HSM,
      signatures: [
        { alg: 'ES256', kid: KID_HSM, sig: es },
        { alg: 'ML-DSA-65', kid: KID_PQ, sig: ml },
      ],
    });
    leaves.push(leafDigest(canonical));
  }
  const sealMerkleRoot = computeMerkleRootForVersion(leaves, 'v4');
  const witnessJson = JSON.stringify({
    protocolVersion: 'v4', asOfDate: DATE, tenantId: TENANT,
    bankServicePublicKeyId: KID_HSM, sealMerkleRoot, sealCount: seals.length, seals,
  });
  const witnessSha256 = crypto.createHash('sha256').update(witnessJson, 'utf8').digest('hex');
  const memo5 = {
    protocolVersion: 'v1', sealMerkleRoot, witnessSha256, sealCount: seals.length,
    witnessUrl: WITNESS_URL, bankServicePublicKeyId: KID_HSM,
  };
  const record = `v1|${DATE}|xrpl-testnet|gbp.${TOKEN_ISSUER}|GBP|balanced|1000.00|1000.00|null|null|${DATE}_${TENANT}_xrpl-testnet_gbp.${TOKEN_ISSUER}`;
  const hex = (s) => Buffer.from(s, 'utf8').toString('hex').toUpperCase();
  const xrplTx = {
    result: anchoredTx({
      Account: PUBLISHER, ledger_index: 1,
      Memos: [
        { Memo: { MemoType: hex('treasury-attestation-v1'), MemoData: hex(record) } },
        { Memo: { MemoType: hex('reserve-verifier-v1'), MemoData: hex(JSON.stringify(memo5)) } },
      ],
    }, { txHash: TXHASH, asOfDate: DATE }),
  };
  const ecJwk = { ...ec.publicKey.export({ format: 'jwk' }), use: 'sig', alg: 'ES256', kid: KID_HSM };
  const keys = [ecJwk, { kty: 'AKP', alg: 'ML-DSA-65', pub: pubB64u, use: 'sig', kid: KID_PQ }, ...extraKeys];
  const fetchImpl = async (url, opts) => {
    if (typeof url === 'string' && url.endsWith('/.well-known/bank-service-keys')) {
      return { ok: true, json: async () => ({ keys }) };
    }
    if (url === WITNESS_URL) {
      const b = Buffer.from(witnessJson, 'utf8');
      return { ok: true, arrayBuffer: async () => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) };
    }
    let body = {};
    try { body = JSON.parse(opts?.body || '{}'); } catch { /* not JSON */ }
    if (body.method === 'gateway_balances') {
      return { ok: true, json: async () => xrplAtHeight(body, { TVV: '1000' }) };
    }
    return { ok: true, json: async () => xrplTx };
  };
  return { fetchImpl, pubB64u };
}

const run = (w, extra = {}) => verify({ txHash: TXHASH, tenantId: TENANT, network: 'testnet', fetchImpl: w.fetchImpl, ...extra });
const dump = (r) => JSON.stringify({ failures: r.failures, inconclusive: r.inconclusive }, null, 2);

test('v4 witness, ML-DSA cannot be checked on this Node: INCONCLUSIVE, never PASS', async () => {
  const r = await run(world(), { mlDsaAvailable: false });
  assert.equal(r.failures.length, 0, dump(r));
  assert.equal(r.verdict, 'INCONCLUSIVE', dump(r));
  assert.equal(r.stages.signatures.pq.unchecked, 2);
  assert.ok(r.inconclusive.some((i) => i.stage === 'signatures' && i.reason.startsWith('PQ_SIGNATURE_UNCHECKED')), dump(r));
});

test('v4 witness, ML-DSA cannot be checked, bad P-256 signature: still FAIL', async () => {
  const r = await run(world({ badEs: true }), { mlDsaAvailable: false });
  assert.equal(r.verdict, 'FAIL', dump(r));
});

test('v4 witness, both signatures checked on a Node with ML-DSA: PASS, with the -pq key from the shipped pattern', needMlDsa, async () => {
  const r = await run(world());
  assert.equal(r.verdict, 'PASS', dump(r));
  assert.equal(r.stages.signatures.pq.verified, 2);
  assert.equal(r.stages.signatures.pq.unchecked, 0);
});

test('shipped pattern: the -pq key name loads, any other key name fails the whole key list', async () => {
  const ok = await run(world(), { mlDsaAvailable: false });
  assert.equal(ok.stages.jwks.ok, true, dump(ok));
  assert.equal(ok.failures.length, 0, dump(ok));

  const evilKid = `${KEY_ROOT}/tvvin-sandbox-signer-evil/cryptoKeyVersions/1`;
  const evil = await run(
    world({ extraKeys: [{ kty: 'AKP', alg: 'ML-DSA-65', pub: crypto.randomBytes(1952).toString('base64url'), use: 'sig', kid: evilKid }] }),
    { mlDsaAvailable: false },
  );
  assert.equal(evil.verdict, 'FAIL');
  assert.ok(evil.failures.some((f) => f.reason.startsWith('JWKS_KID_PATTERN_MISMATCH')), dump(evil));
});

test('shipped patterns: exactly the current and -pq names, anchored, for both deployments', () => {
  resetRegistry();
  const t = lookupTenant(TENANT);
  const [sandbox, shared] = t.bankServices.map((s) => s.kidRegex);
  const v = (name) => `${KEY_ROOT}/${name}/cryptoKeyVersions/12`;
  for (const [re, name] of [[sandbox, 'tvvin-sandbox-signer'], [shared, 'tvvin-signer']]) {
    assert.equal(re.test(v(name)), true, name);
    assert.equal(re.test(v(`${name}-pq`)), true, `${name}-pq`);
    for (const bad of [`${name}-evil`, `${name}-pqx`, `${name}-pq-pq`, `x${name}`, `${name}-`, `${name}pq`]) {
      assert.equal(re.test(v(bad)), false, bad);
    }
    assert.equal(re.test(`${v(name)}/extra`), false, 'trailing path');
    assert.equal(re.test(`x${v(name)}`), false, 'leading text');
    assert.equal(re.test(`${v(name)}x`), false, 'trailing text');
  }
  // The two patterns do not overlap.
  assert.equal(sandbox.test(v('tvvin-signer-pq')), false);
  assert.equal(shared.test(v('tvvin-sandbox-signer-pq')), false);
});
