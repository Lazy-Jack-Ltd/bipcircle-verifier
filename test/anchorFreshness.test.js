// REQ-VFIX2-001 and REQ-VFIX2-002 (finding B2, D-NEW-VERIFIERFIX2).
// 001: the witness date must lie within the configured window (verifierPolicy.json anchorFreshness, 48 hours) of
//      the anchor transaction's close time on the ledger. A witness replayed under a later anchor is INCONCLUSIVE.
// 002: seal freshness reads only times inside the signed bytes (payload.asOf, else payload.signedAt), never the
//      unsigned envelope signedAt a producer can write.
import { test, describe, afterEach } from 'node:test';
import assert from 'node:assert/strict';

import { verify } from '../src/index.js';
import { POLICY } from '../src/config/policy.js';
import { _setForTests, _resetForTests } from '../src/tenantRegistry.js';
import { REAL, ETH_RPC, recorded, txEdit } from './support/recorded.js';
import { makeWorld, registryFor, TENANT, TX_HASH, RIPPLE_EPOCH_OFFSET_S } from './support/world.js';

const runReal = (fetchImpl) => verify({ txHash: REAL.txHashes[0], tenantId: 'tvvin-sandbox', network: 'testnet', ethRpcUrl: ETH_RPC, fetchImpl });
const runWorld = (w) => {
  _setForTests(registryFor(w));
  return verify({ txHash: TX_HASH, tenantId: TENANT, network: 'testnet', ethRpcUrl: 'https://eth.example', fetchImpl: w.fetchImpl });
};
const DAY_START_S = Date.parse('2026-12-09T00:00:00Z') / 1000;
const closingAt = (unixS) => txEdit((t) => ({ ...t, date: unixS - RIPPLE_EPOCH_OFFSET_S }));

afterEach(() => _resetForTests());

describe('REQ-VFIX2-001 the witness date is judged against the anchor close time (B2)', () => {
  test('REQ-VFIX2-001 the window is 48 hours, read from verifierPolicy.json', () => {
    assert.equal(POLICY.anchorFreshness.maxAsOfDistanceHours, 48);
  });

  test('REQ-VFIX2-001 the real anchor (witness 9 Dec, closed 9 Dec 23:05 UTC) is fresh and PASSes', async () => {
    const r = await runReal(recorded().fetchImpl);
    assert.equal(r.verdict, 'PASS', JSON.stringify({ f: r.failures, i: r.inconclusive }));
    assert.equal(r.stages.freshness.ok, true);
    assert.equal(r.stages.freshness.closeTime, '2026-12-09T23:05:11.000Z');
  });

  test('REQ-VFIX2-001 the same witness anchored 48 h 6 min after its date is INCONCLUSIVE (replay of an old witness)', async () => {
    const r = await runReal(recorded(closingAt(DAY_START_S + 48 * 3600 + 360)).fetchImpl);
    assert.equal(r.verdict, 'INCONCLUSIVE', JSON.stringify(r.failures));
    assert.ok(r.inconclusive.some((x) => /^ANCHOR_ASOF_OUT_OF_WINDOW/.test(x.reason)), JSON.stringify(r.inconclusive));
    assert.equal(r.stages.freshness.ok, null);
  });

  test('REQ-VFIX2-001 the same witness anchored 47 h 54 min after its date is still inside the window', async () => {
    const r = await runReal(recorded(closingAt(DAY_START_S + 48 * 3600 - 360)).fetchImpl);
    assert.ok(!r.inconclusive.some((x) => /ANCHOR_ASOF/.test(x.reason)), JSON.stringify(r.inconclusive));
    assert.equal(r.stages.freshness.ok, true);
  });

  test('REQ-VFIX2-001 a witness dated more than 48 h AFTER its anchor closed is INCONCLUSIVE', async () => {
    const w = makeWorld({ asOfDate: '2026-12-12', closeIso: '2026-12-09T23:00:00Z', sealSpecs: [{ signedAt: '2026-12-12T01:00:00.000Z', payload: { provider: 'bank-a', currency: 'GBP', availableBalance: '1000.00' } }] });
    const r = await runWorld(w);
    assert.equal(r.verdict, 'INCONCLUSIVE', JSON.stringify(r.failures));
    assert.ok(r.inconclusive.some((x) => /^ANCHOR_ASOF_OUT_OF_WINDOW/.test(x.reason)));
  });

  test('REQ-VFIX2-001 a transaction with no close time cannot be judged fresh: INCONCLUSIVE', async () => {
    const r = await runReal(recorded(txEdit((t) => ({ ...t, date: undefined }))).fetchImpl);
    assert.equal(r.verdict, 'INCONCLUSIVE', JSON.stringify(r.failures));
    assert.ok(r.inconclusive.some((x) => /^ANCHOR_CLOSE_TIME_MISSING/.test(x.reason)), JSON.stringify(r.inconclusive));
  });

  test('REQ-VFIX2-001 a synthetic fresh world PASSes (control)', async () => {
    const r = await runWorld(makeWorld());
    assert.equal(r.verdict, 'PASS', JSON.stringify({ f: r.failures, i: r.inconclusive }));
  });
});

describe('REQ-VFIX2-002 seal freshness reads only signed times (B2)', () => {
  test('REQ-VFIX2-002 a stale signed time cannot be refreshed by a new unsigned envelope signedAt', async () => {
    const w = makeWorld({ sealSpecs: [{ signedAt: '2026-12-01T10:00:00.000Z', envelopeSignedAt: '2026-12-09T22:00:00.000Z', payload: { asOf: undefined, provider: 'bank-a', currency: 'GBP', availableBalance: '1000.00' } }] });
    const r = await runWorld(w);
    assert.equal(r.verdict, 'FAIL', JSON.stringify({ f: r.failures, i: r.inconclusive }));
    assert.ok(r.failures.some((f) => /POR-SEAL-FRESHNESS-01/.test(f.reason)), JSON.stringify(r.failures));
  });

  test('REQ-VFIX2-002 with no signed asOf the signed signedAt is used, and a fresh one PASSes', async () => {
    const w = makeWorld({ sealSpecs: [{ signedAt: '2026-12-09T21:00:00.000Z', envelopeSignedAt: '2020-01-01T00:00:00.000Z', payload: { asOf: undefined, provider: 'bank-a', currency: 'GBP', availableBalance: '1000.00' } }] });
    const r = await runWorld(w);
    assert.equal(r.verdict, 'PASS', JSON.stringify({ f: r.failures, i: r.inconclusive }));
  });

  test('REQ-VFIX2-002 the latest read of one account is chosen by its signed time, not the envelope', async () => {
    const w = makeWorld({
      sealSpecs: [
        { signedAt: '2026-12-09T20:00:00.000Z', envelopeSignedAt: '2026-12-09T23:59:00.000Z', payload: { asOf: undefined, provider: 'bank-a', currency: 'GBP', availableBalance: '5000.00' } },
        { signedAt: '2026-12-09T21:00:00.000Z', envelopeSignedAt: '2026-12-09T00:00:00.000Z', payload: { asOf: undefined, provider: 'bank-a', currency: 'GBP', availableBalance: '100.00' } },
      ],
    });
    const r = await runWorld(w);
    assert.equal(r.verdict, 'FAIL', JSON.stringify({ f: r.failures, i: r.inconclusive }));
    assert.equal(r.stages.supply.cells[0].reservesMinorUnits, String(100n * 10n ** 18n));
  });
});
