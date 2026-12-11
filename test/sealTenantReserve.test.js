// REQ-VFIX2-004 (finding B5): every seal's SIGNED tenantId must be the tenant being verified. The unsigned witness
//   tenantId alone does not bind a seal: one bank signing key can serve several deployments.
// REQ-VFIX2-005 (finding B3): a currency cell with no matched balance seal is never PASS. With supply above zero it
//   FAILs (shortfall); with zero supply it is INCONCLUSIVE (NO_RESERVE_EVIDENCE): nothing was verified.
// REQ-VFIX2-006 (finding B6): only the reserve accounts pinned for the tenant in src/tenants.json are summed. A
//   tenant with no pinned account for a cell is INCONCLUSIVE; the loader refuses a malformed pin list.
// D-NEW-VERIFIERFIX2.
import { test, describe, afterEach } from 'node:test';
import assert from 'node:assert/strict';

import { verify } from '../src/index.js';
import { lookupTenant, _setForTests, _resetForTests } from '../src/tenantRegistry.js';
import { makeWorld, registryFor, TENANT, TX_HASH } from './support/world.js';

const run = (w, over = {}) => {
  _setForTests(registryFor(w, over));
  return verify({ txHash: TX_HASH, tenantId: TENANT, network: 'testnet', ethRpcUrl: 'https://eth.example', fetchImpl: w.fetchImpl });
};
const gbp = (provider, availableBalance, extra = {}) => ({ payload: { provider, currency: 'GBP', availableBalance, ...extra } });

afterEach(() => _resetForTests());

describe('REQ-VFIX2-004 the signed tenant in every seal is checked (B5)', () => {
  test('REQ-VFIX2-004 a seal signed for another tenant FAILs although the witness names this tenant', async () => {
    const w = makeWorld({ sealSpecs: [gbp('bank-a', '1000.00'), { ...gbp('bank-b', '9000.00'), tenantId: 'other-tenant' }] });
    const r = await run(w);
    assert.equal(r.verdict, 'FAIL', JSON.stringify({ f: r.failures, i: r.inconclusive }));
    assert.ok(r.failures.some((f) => /^SEAL_TENANT_MISMATCH/.test(f.reason) && /other-tenant/.test(f.reason)), JSON.stringify(r.failures));
    assert.equal(r.stages.sealTenant.ok, false);
  });

  test('REQ-VFIX2-004 a seal for another tenant FAILs even when it is the only seal and would back the supply', async () => {
    const w = makeWorld({ sealSpecs: [{ ...gbp('bank-a', '1000000.00'), tenantId: 'other-tenant' }] });
    const r = await run(w);
    assert.equal(r.verdict, 'FAIL');
    assert.ok(r.failures.some((f) => /^SEAL_TENANT_MISMATCH/.test(f.reason)));
  });

  test('REQ-VFIX2-004 every seal naming this tenant passes the check (control)', async () => {
    const r = await run(makeWorld({ sealSpecs: [gbp('bank-a', '1000.00')] }));
    assert.equal(r.verdict, 'PASS', JSON.stringify({ f: r.failures, i: r.inconclusive }));
    assert.deepEqual(r.stages.sealTenant, { ok: true, expected: TENANT, sealsChecked: 1 });
  });
});

describe('REQ-VFIX2-005 a cell with no matched reserve seal is never PASS (B3)', () => {
  test('REQ-VFIX2-005 zero supply and no GBP seal is INCONCLUSIVE, not PASS', async () => {
    const w = makeWorld({ sealSpecs: [{ payload: { provider: 'bank-a', currency: 'EUR', availableBalance: '5.00' } }], xrplObligations: {}, ethSupplyMinor: 0n });
    const r = await run(w);
    assert.equal(r.verdict, 'INCONCLUSIVE', JSON.stringify({ f: r.failures, i: r.inconclusive }));
    assert.ok(r.inconclusive.some((x) => /^NO_RESERVE_EVIDENCE\[GBP\]/.test(x.reason)), JSON.stringify(r.inconclusive));
  });

  test('REQ-VFIX2-005 supply above zero and no GBP seal is FAIL (shortfall), with the missing evidence named', async () => {
    const w = makeWorld({ sealSpecs: [{ payload: { provider: 'bank-a', currency: 'EUR', availableBalance: '5.00' } }] });
    const r = await run(w);
    assert.equal(r.verdict, 'FAIL');
    assert.ok(r.failures.some((f) => /RESERVE_SHORTFALL\[GBP\]/.test(f.reason)));
    assert.ok(r.inconclusive.some((x) => /^NO_RESERVE_EVIDENCE\[GBP\]/.test(x.reason)));
  });

  test('REQ-VFIX2-005 a zero GBP balance that WAS sealed, against zero supply, PASSes: evidence existed', async () => {
    const w = makeWorld({ sealSpecs: [gbp('bank-a', '0.00')], xrplObligations: {}, ethSupplyMinor: 0n });
    const r = await run(w);
    assert.equal(r.verdict, 'PASS', JSON.stringify({ f: r.failures, i: r.inconclusive }));
  });
});

describe('REQ-VFIX2-006 only pinned reserve accounts are summed (B6)', () => {
  test('REQ-VFIX2-006 an unpinned GBP account read that day does not count toward the reserve', async () => {
    const w = makeWorld({ sealSpecs: [gbp('bank-a', '600.00'), gbp('bank-b', '500.00')] });
    const r = await run(w);
    assert.equal(r.verdict, 'FAIL', JSON.stringify({ f: r.failures, i: r.inconclusive }));
    const cell = r.stages.supply.cells[0];
    assert.equal(cell.reservesMinorUnits, String(600n * 10n ** 18n));
    assert.equal(cell.reserveSealCount, 1);
    assert.equal(cell.unpinnedSealCount, 1);
  });

  test('REQ-VFIX2-006 pinned accounts by bankAccountId: only the pinned account at one provider counts', async () => {
    const w = makeWorld({
      sealSpecs: [gbp('bank-a', '950.00', { bankAccountId: 'acc-reserve' }), gbp('bank-a', '900.00', { bankAccountId: 'acc-operating' })],
      reserveAccounts: [{ label: 'reserve', currency: 'GBP', provider: 'bank-a', bankAccountId: 'acc-reserve' }],
    });
    const r = await run(w);
    assert.equal(r.verdict, 'PASS', JSON.stringify({ f: r.failures, i: r.inconclusive }));
    assert.equal(r.stages.supply.cells[0].reservesMinorUnits, String(950n * 10n ** 18n));
  });

  test('REQ-VFIX2-006 a tenant with no pinned reserve account for the cell is INCONCLUSIVE', async () => {
    const w = makeWorld({ reserveAccounts: [] });
    const r = await run(w);
    assert.equal(r.verdict, 'INCONCLUSIVE', JSON.stringify({ f: r.failures, i: r.inconclusive }));
    assert.ok(r.inconclusive.some((x) => /RESERVE_ACCOUNTS_UNPINNED/.test(x.reason)), JSON.stringify(r.inconclusive));
  });

  test('REQ-VFIX2-006 a tenant entry with no reserveAccounts list at all is INCONCLUSIVE', async () => {
    const w = makeWorld();
    const r = await run(w, { reserveAccounts: undefined });
    assert.equal(r.verdict, 'INCONCLUSIVE');
    assert.ok(r.inconclusive.some((x) => /RESERVE_ACCOUNTS_UNPINNED/.test(x.reason)));
  });

  for (const [name, bad] of [
    ['a pin with no provider', [{ currency: 'GBP', bankAccountId: null }]],
    ['a pin with no currency', [{ provider: 'bank-a', bankAccountId: null }]],
    ['a pin with an empty account id', [{ currency: 'GBP', provider: 'bank-a', bankAccountId: '' }]],
    ['the same account pinned twice', [{ currency: 'GBP', provider: 'bank-a', bankAccountId: null }, { currency: 'GBP', provider: 'bank-a', bankAccountId: null }]],
    ['a provider pinned both with and without an account id', [{ currency: 'GBP', provider: 'bank-a', bankAccountId: null }, { currency: 'GBP', provider: 'bank-a', bankAccountId: 'x' }]],
    ['a list that is not an array', { GBP: 'bank-a' }],
    ['a pin with an unknown field', [{ currency: 'GBP', provider: 'bank-a', bankAccountId: null, wildcard: true }]],
  ]) {
    test(`REQ-VFIX2-006 the loader refuses ${name}`, () => {
      const w = makeWorld();
      assert.throws(() => _setForTests(registryFor(w, { reserveAccounts: bad })), /reserveAccounts/);
    });
  }

  test('REQ-VFIX2-006 the shipped tvvin-sandbox entry pins exactly the account its real seals come from', () => {
    const t = lookupTenant('tvvin-sandbox');
    assert.deepEqual(t.reserveAccounts.map(({ currency, provider, bankAccountId }) => ({ currency, provider, bankAccountId })), [
      { currency: 'GBP', provider: 'starling-sandbox', bankAccountId: null },
    ]);
  });
});
