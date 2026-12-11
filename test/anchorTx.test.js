// REQ-VFIX2-007 (finding B4, D-NEW-VERIFIERFIX2): the anchor transaction must come from a validated ledger, must have
// succeeded (meta.TransactionResult tesSUCCESS), and must be the transaction asked for (hash equal). A node that says
// the transaction is not validated gives INCONCLUSIVE; a failed or different transaction is FAIL.
import { test, describe, afterEach } from 'node:test';
import assert from 'node:assert/strict';

import { verify } from '../src/index.js';
import { _resetForTests } from '../src/tenantRegistry.js';
import { REAL, ETH_RPC, recorded, txEdit } from './support/recorded.js';

const runReal = (edit) => verify({ txHash: REAL.txHashes[0], tenantId: 'tvvin-sandbox', network: 'testnet', ethRpcUrl: ETH_RPC, fetchImpl: recorded(edit).fetchImpl });

afterEach(() => _resetForTests());

describe('REQ-VFIX2-007 the anchor transaction is validated, succeeded and is the one asked for (B4)', () => {
  test('REQ-VFIX2-007 the real anchor is validated tesSUCCESS and PASSes', async () => {
    const r = await runReal();
    assert.equal(r.verdict, 'PASS', JSON.stringify({ f: r.failures, i: r.inconclusive }));
    assert.equal(r.stages.xrpl.validated, true);
    assert.equal(r.stages.xrpl.transactionResult, 'tesSUCCESS');
  });

  for (const [name, change] of [
    ['validated: false', (t) => ({ ...t, validated: false })],
    ['no validated field', (t) => ({ ...t, validated: undefined })],
  ]) {
    test(`REQ-VFIX2-007 a transaction with ${name} is INCONCLUSIVE, never PASS`, async () => {
      const r = await runReal(txEdit(change));
      assert.equal(r.verdict, 'INCONCLUSIVE', JSON.stringify(r.failures));
      assert.ok(r.inconclusive.some((x) => /^XRPL_TX_NOT_VALIDATED/.test(x.reason)), JSON.stringify(r.inconclusive));
    });
  }

  for (const [name, change] of [
    ['result tecNO_PERMISSION', (t) => ({ ...t, meta: { ...t.meta, TransactionResult: 'tecNO_PERMISSION' } })],
    ['no meta', (t) => ({ ...t, meta: undefined })],
  ]) {
    test(`REQ-VFIX2-007 a validated transaction with ${name} is FAIL`, async () => {
      const r = await runReal(txEdit(change));
      assert.equal(r.verdict, 'FAIL');
      assert.ok(r.failures.some((f) => /^XRPL_TX_NOT_SUCCESS/.test(f.reason)), JSON.stringify(r.failures));
    });
  }

  test('REQ-VFIX2-007 an answer for another transaction hash is FAIL', async () => {
    const r = await runReal(txEdit((t) => ({ ...t, hash: REAL.txHashes[1] })));
    assert.equal(r.verdict, 'FAIL');
    assert.ok(r.failures.some((f) => /^XRPL_TX_HASH_MISMATCH/.test(f.reason)), JSON.stringify(r.failures));
  });

  test('REQ-VFIX2-007 the hash comparison ignores hex letter case only', async () => {
    const r = await runReal(txEdit((t) => ({ ...t, hash: t.hash.toLowerCase() })));
    assert.equal(r.verdict, 'PASS', JSON.stringify({ f: r.failures, i: r.inconclusive }));
  });
});
