// Cross test with BIPCircle (SEALSRC): test/fixtures/sealPaymentSourceCross.json is the same file as
// api/test/fixtures/sealPaymentSourceCross.json in BIPCircle, made by the bank service's own signer.
// Both sides must rebuild the same bytes and verify the same ES256 signature.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';

import { buildCanonicalInput, canonicalVersionFor, checkPaymentSealSource } from '../src/canonical.js';

const FX = JSON.parse(readFileSync(new URL('./fixtures/sealPaymentSourceCross.json', import.meta.url), 'utf8'));
const pub = crypto.createPublicKey({ key: FX.publicKey, format: 'jwk' });
const decode = (s) => Buffer.from(s.canonicalInput, 'base64').toString('utf8');
const rebuild = (c, extra = {}, seal = c.seal) => buildCanonicalInput({
  payload: { ...c.base, ...extra }, tenantId: FX.tenantId, eventId: seal.eventId, signedAt: seal.signedAt, endpoint: FX.endpoint,
});
const sigOk = (seal) => crypto.verify('sha256', Buffer.from(seal.canonicalInput, 'base64'), { key: pub, dsaEncoding: 'der' }, Buffer.from(seal.signature, 'base64'));
const check = (c, named, over = {}) => checkPaymentSealSource({
  base: c.base, namedConnectionId: named, seal: c.seal, tenantId: FX.tenantId, answer: c.answer, ...over,
});
const W = FX.withConnection, N = FX.withoutConnection;

describe('payment seal cross fixture', () => {
  test('with a connection: rebuilt bytes equal the bank service bytes and the signature verifies', () => {
    assert.equal(rebuild(W, { sourceConnectionId: 'cell-gbp-01' }), decode(W.seal));
    assert.equal(sigOk(W.seal), true);
    assert.equal(JSON.parse(decode(W.seal)).canonicalVersion, 2);
  });
  test('without a connection: bytes unchanged, no canonicalVersion, signature verifies', () => {
    assert.equal(rebuild(N), decode(N.seal));
    assert.equal(sigOk(N.seal), true);
    assert.equal('canonicalVersion' in JSON.parse(decode(N.seal)), false);
  });
  test('canonicalVersionFor: own bankAccountId or sourceConnectionId adds 2, else nothing (C18B rule)', () => {
    assert.deepEqual(canonicalVersionFor({ bankAccountId: 'a' }), { canonicalVersion: 2 });
    assert.deepEqual(canonicalVersionFor({ sourceConnectionId: 'c' }), { canonicalVersion: 2 });
    assert.deepEqual(canonicalVersionFor({ x: 1 }), {});
    assert.deepEqual(canonicalVersionFor(undefined), {});
    assert.deepEqual(canonicalVersionFor(Object.create({ bankAccountId: 'inherited' })), {});
  });
  test('bankAccountId payload is signed as canonicalVersion 2', () => {
    const out = JSON.parse(buildCanonicalInput({ payload: { bankAccountId: 'a1', type: 'balance' }, tenantId: 't', eventId: 'e', signedAt: 's', endpoint: '/v1/balance' }));
    assert.equal(out.canonicalVersion, 2);
  });
});

describe('checkPaymentSealSource fail closed', () => {
  test('named and matching: ok', () => assert.deepEqual(check(W, 'cell-gbp-01'), { ok: true }));
  test('none named and none present: ok', () => assert.deepEqual(check(N, undefined), { ok: true }));
  test('none named but the seal is a connection seal (canonicalVersion present): FAIL', () => {
    assert.equal(check({ ...W, base: W.base }, undefined, { answer: undefined }).ok, false);
  });
  test('none named but the answer carries a sourceConnectionId: FAIL', () => {
    assert.equal(check(N, undefined, { answer: { ...N.answer, sourceConnectionId: 'cell-gbp-01' } }).ok, false);
  });
  test('none named but base carries a sourceConnectionId: FAIL', () => {
    assert.equal(check(N, undefined, { base: { ...N.base, sourceConnectionId: 'x' } }).ok, false);
  });
  test('named but the seal has no canonicalVersion: FAIL', () => {
    const { canonicalVersion, ...seal } = W.seal;
    assert.equal(check(W, 'cell-gbp-01', { seal }).ok, false);
  });
  test('named but the seal is v1: FAIL', () => assert.equal(check(W, 'cell-gbp-01', { seal: { ...W.seal, version: 'v1' } }).ok, false));
  test('named but canonicalVersion is 1: FAIL', () => assert.equal(check(W, 'cell-gbp-01', { seal: { ...W.seal, canonicalVersion: 1 } }).ok, false));
  test('named a different connection than the seal signed: FAIL (bytes differ)', () => {
    const r = check(W, 'cell-gbp-02', { answer: undefined });
    assert.equal(r.ok, false);
    assert.match(r.reason, /differ/);
  });
  test('answer names a different connection: FAIL', () => {
    assert.equal(check(W, 'cell-gbp-01', { answer: { ...W.answer, sourceConnectionId: 'other' } }).ok, false);
  });
  test('answer missing the connection: FAIL', () => {
    const { sourceConnectionId, ...answer } = W.answer;
    assert.equal(check(W, 'cell-gbp-01', { answer }).ok, false);
  });
  test('named connection with a no-connection seal: FAIL', () => {
    assert.equal(check(N, 'cell-gbp-01', { answer: undefined }).ok, false);
  });
  test('empty or non-string name: FAIL', () => {
    assert.equal(check(W, '').ok, false);
    assert.equal(check(W, 5).ok, false);
  });
  test('tampered canonicalInput: FAIL', () => {
    const seal = { ...W.seal, canonicalInput: Buffer.from(decode(W.seal).replace('10.00', '99.00')).toString('base64') };
    assert.equal(check(W, 'cell-gbp-01', { seal }).ok, false);
  });
});
