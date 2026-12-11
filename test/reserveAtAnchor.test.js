// VERIFIERFIX3 (D-NEW-VERIFIERFIX3), from Grok review H findings 8, 9 and 11. Every case drives verify() end to end.
// REQ-VFIX3-001: a gateway_balances answer is read as a supply of 0 only when XRPL itself means 0 (the issuer has
//                nothing issued, so XRPL omits `obligations`). An answer about another account, an `obligations` that
//                is not a map, or a non string amount is SUPPLY_HEIGHT_UNAVAILABLE (INCONCLUSIVE), never 0.
// REQ-VFIX3-002: ONE configured window bounds the reserve against the supply. Every summed seal's signed time lies in
//                [close - reserveAtAnchor.maxSealBeforeCloseHours, close + reserveAtAnchor.maxSealAfterCloseSeconds],
//                and the witness date never starts after its anchor closed. Outside: INCONCLUSIVE, never PASS.
// REQ-VFIX3-004: a balance seal whose signed bytes name no endpoint is refused like a wrong endpoint, never summed.
import { test, describe, afterEach } from 'node:test';
import assert from 'node:assert/strict';

import { verify } from '../src/index.js';
import { POLICY } from '../src/config/policy.js';
import { _setForTests, _resetForTests } from '../src/tenantRegistry.js';
import { REAL, ETH_RPC, recorded, txEdit } from './support/recorded.js';
import { makeWorld, registryFor, TENANT, TX_HASH, RIPPLE_EPOCH_OFFSET_S } from './support/world.js';

const runReal = (fetchImpl, txHash = REAL.txHashes[0]) => verify({ txHash, tenantId: 'tvvin-sandbox', network: 'testnet', ethRpcUrl: ETH_RPC, fetchImpl });
const runWorld = (w) => {
  _setForTests(registryFor(w));
  return verify({ txHash: TX_HASH, tenantId: TENANT, network: 'testnet', ethRpcUrl: 'https://eth.example', fetchImpl: w.fetchImpl });
};
const gateway = (change) => (method, body) => (method === 'gateway_balances' ? { ...body, result: change({ ...body.result }) } : body);
const why = (r) => JSON.stringify({ f: r.failures, i: r.inconclusive });
const seal = (signedAt, extra = {}) => ({ signedAt, payload: { provider: 'bank-a', currency: 'GBP', availableBalance: '1000.00' }, ...extra });
const CLOSE = '2026-12-09T23:05:11Z';
const CLOSE_MS = Date.parse(CLOSE);
const iso = (ms) => new Date(ms).toISOString();
const HOUR = 3600 * 1000;

afterEach(() => _resetForTests());

describe('REQ-VFIX3-001 the XRPL obligations answer (review H finding 8)', () => {
  test('REQ-VFIX3-001 the real 9 Dec answers carry no obligations map: XRPL omits it when nothing is issued, read as 0 and PASS', async () => {
    const answers = Object.entries(REAL.answers).filter(([k]) => k.includes(' gateway_balances ')).map(([, v]) => JSON.parse(v).result);
    assert.ok(answers.length >= 2 && answers.every((a) => a.status === 'success' && !('obligations' in a)));
    for (const txHash of REAL.txHashes) {
      const r = await runReal(recorded().fetchImpl, txHash);
      assert.equal(r.verdict, 'PASS', why(r));
      assert.equal(r.stages.supply.cells[0].perToken.find((p) => p.chain === 'xrpl').supplyMinor, '0');
    }
  });

  test('REQ-VFIX3-001 an answer about another account is INCONCLUSIVE, never a supply of 0', async () => {
    const r = await runReal(recorded(gateway((g) => ({ ...g, account: 'rL78qvWguiRiTjkwX4m8WfXaA84Te1ju2u' }))).fetchImpl);
    assert.equal(r.verdict, 'INCONCLUSIVE', why(r));
    assert.ok(r.inconclusive.some((x) => /SUPPLY_HEIGHT_UNAVAILABLE.*answered about account/.test(x.reason)), why(r));
  });

  test('REQ-VFIX3-001 an answer with no account at all is INCONCLUSIVE', async () => {
    const r = await runReal(recorded(gateway(({ account, ...g }) => g)).fetchImpl);
    assert.equal(r.verdict, 'INCONCLUSIVE', why(r));
  });

  for (const [label, obligations] of [['a string', '5000000'], ['an array', [{ TVV: '5000000' }]], ['null', null]]) {
    test(`REQ-VFIX3-001 obligations that is ${label}, not a currency map, is INCONCLUSIVE, never 0`, async () => {
      const r = await runReal(recorded(gateway((g) => ({ ...g, obligations }))).fetchImpl);
      assert.equal(r.verdict, 'INCONCLUSIVE', why(r));
      assert.ok(r.inconclusive.some((x) => /SUPPLY_HEIGHT_UNAVAILABLE.*not a currency map/.test(x.reason)), why(r));
    });
  }

  test('REQ-VFIX3-001 an amount that is not a string is INCONCLUSIVE, never 0', async () => {
    const r = await runReal(recorded(gateway((g) => ({ ...g, obligations: { TVV: 5000000 } }))).fetchImpl);
    assert.equal(r.verdict, 'INCONCLUSIVE', why(r));
    assert.ok(r.inconclusive.some((x) => /SUPPLY_HEIGHT_UNAVAILABLE.*not an amount string/.test(x.reason)), why(r));
  });

  test('REQ-VFIX3-001 a present obligation is counted: 6 million TVV issued against the 9 Dec reserve is FAIL (control)', async () => {
    const r = await runReal(recorded(gateway((g) => ({ ...g, obligations: { TVV: '6000000' } }))).fetchImpl);
    assert.equal(r.verdict, 'FAIL', why(r));
    assert.ok(r.failures.some((f) => /RESERVE_SHORTFALL\[GBP\]/.test(f.reason)), why(r));
  });

  test('REQ-VFIX3-001 a map that lists only other currencies is 0 for this one (XRPL keys obligations by currency)', async () => {
    const r = await runReal(recorded(gateway((g) => ({ ...g, obligations: { USD: '6000000' } }))).fetchImpl);
    assert.equal(r.verdict, 'PASS', why(r));
  });
});

describe('REQ-VFIX3-002 one window between the reserve and the supply (review H finding 9)', () => {
  test('REQ-VFIX3-002 the window comes from verifierPolicy.json reserveAtAnchor', () => {
    assert.equal(POLICY.reserveAtAnchor.maxSealBeforeCloseHours, 24);
    assert.equal(POLICY.reserveAtAnchor.maxSealAfterCloseSeconds, 120);
  });

  test('REQ-VFIX3-002 the real 9 Dec seal (signed 67 s before the anchor closed) is inside the window and PASSes', async () => {
    const r = await runReal(recorded().fetchImpl);
    assert.equal(r.verdict, 'PASS', why(r));
  });

  test('REQ-VFIX3-002 review H scenario: anchor 47 h after the witness date, seal 23 h before it (70 h from the supply) is INCONCLUSIVE', async () => {
    const w = makeWorld({ asOfDate: '2026-12-09', closeIso: '2026-12-10T23:00:00Z', sealSpecs: [seal('2026-12-08T01:00:00.000Z')] });
    const r = await runWorld(w);
    assert.equal(r.verdict, 'INCONCLUSIVE', why(r));
    assert.ok(r.inconclusive.some((x) => /RESERVE_SEAL_OUTSIDE_ANCHOR_WINDOW/.test(x.reason)), why(r));
  });

  test('REQ-VFIX3-002 a seal signed 24 h 1 min before the anchor closed is INCONCLUSIVE although it is within 48 h of the witness date', async () => {
    const w = makeWorld({ closeIso: CLOSE, sealSpecs: [seal(iso(CLOSE_MS - 24 * HOUR - 60000))] });
    const r = await runWorld(w);
    assert.equal(r.verdict, 'INCONCLUSIVE', why(r));
    assert.ok(r.inconclusive.some((x) => /RESERVE_SEAL_OUTSIDE_ANCHOR_WINDOW.*hours before the anchor closed/.test(x.reason)), why(r));
  });

  test('REQ-VFIX3-002 a seal signed 23 h 59 min before the anchor closed is inside the window (boundary control)', async () => {
    const w = makeWorld({ closeIso: CLOSE, sealSpecs: [seal(iso(CLOSE_MS - 24 * HOUR + 60000))] });
    const r = await runWorld(w);
    assert.equal(r.verdict, 'PASS', why(r));
  });

  test('REQ-VFIX3-002 a seal signed 3 min after the anchor closed is INCONCLUSIVE (an anchored witness cannot hold it)', async () => {
    const w = makeWorld({ closeIso: CLOSE, sealSpecs: [seal(iso(CLOSE_MS + 180000))] });
    const r = await runWorld(w);
    assert.equal(r.verdict, 'INCONCLUSIVE', why(r));
    assert.ok(r.inconclusive.some((x) => /RESERVE_SEAL_OUTSIDE_ANCHOR_WINDOW.*after the anchor/.test(x.reason)), why(r));
  });

  test('REQ-VFIX3-002 a seal signed 60 s after the close, inside the close time rounding allowance, PASSes', async () => {
    const w = makeWorld({ closeIso: CLOSE, sealSpecs: [seal(iso(CLOSE_MS + 60000))] });
    const r = await runWorld(w);
    assert.equal(r.verdict, 'PASS', why(r));
  });

  test('REQ-VFIX3-002 one stale seal among fresh ones makes the cell INCONCLUSIVE, it is never silently dropped', async () => {
    const w = makeWorld({ closeIso: CLOSE, sealSpecs: [seal('2026-12-09T22:00:00.000Z'), seal(iso(CLOSE_MS - 30 * HOUR), { payload: { provider: 'bank-b', currency: 'GBP', availableBalance: '1.00' } })] });
    const r = await runWorld(w);
    assert.equal(r.verdict, 'INCONCLUSIVE', why(r));
  });

  test('REQ-VFIX3-002 a witness dated the day after its anchor closed is INCONCLUSIVE (one sided date window)', async () => {
    const w = makeWorld({ asOfDate: '2026-12-10', closeIso: CLOSE, sealSpecs: [seal('2026-12-09T22:00:00.000Z')] });
    const r = await runWorld(w);
    assert.equal(r.verdict, 'INCONCLUSIVE', why(r));
    assert.ok(r.inconclusive.some((x) => /^ANCHOR_ASOF_OUT_OF_WINDOW.*before that day began/.test(x.reason)), why(r));
    assert.equal(r.stages.freshness.ok, null);
  });

  test('REQ-VFIX3-002 the real anchor with its close time removed refuses the seal as well as the date', async () => {
    const r = await runReal(recorded(txEdit((t) => ({ ...t, date: undefined }))).fetchImpl);
    assert.equal(r.verdict, 'INCONCLUSIVE', why(r));
    assert.ok(r.inconclusive.some((x) => /RESERVE_SEAL_OUTSIDE_ANCHOR_WINDOW.*no close time/.test(x.reason)), why(r));
  });

  test('REQ-VFIX3-002 the real 9 Dec witness anchored 25 h after its seal is INCONCLUSIVE', async () => {
    const lateS = Math.floor((Date.parse('2026-12-09T23:04:04.525Z') + 25 * HOUR) / 1000);
    const r = await runReal(recorded(txEdit((t) => ({ ...t, date: lateS - RIPPLE_EPOCH_OFFSET_S }))).fetchImpl);
    assert.equal(r.verdict, 'INCONCLUSIVE', why(r));
    assert.ok(r.inconclusive.some((x) => /RESERVE_SEAL_OUTSIDE_ANCHOR_WINDOW/.test(x.reason)), why(r));
  });
});

describe('REQ-VFIX3-004 a balance seal must name its endpoint (review H finding 11)', () => {
  test('REQ-VFIX3-004 a genuinely signed balance seal whose signed bytes carry no endpoint is refused, never summed', async () => {
    const w = makeWorld({ closeIso: CLOSE, sealSpecs: [seal('2026-12-09T22:00:00.000Z', { dropSigned: ['endpoint'] })] });
    const r = await runWorld(w);
    assert.notEqual(r.verdict, 'PASS', why(r));
    assert.ok(r.failures.some((f) => /endpoint 'undefined' is not the expected balance endpoint/.test(f.reason)), why(r));
  });

  test('REQ-VFIX3-004 the same seal with its endpoint signed PASSes (control)', async () => {
    const w = makeWorld({ closeIso: CLOSE, sealSpecs: [seal('2026-12-09T22:00:00.000Z')] });
    const r = await runWorld(w);
    assert.equal(r.verdict, 'PASS', why(r));
  });
});
