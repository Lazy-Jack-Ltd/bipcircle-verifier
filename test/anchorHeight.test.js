// REQ-VFIX2-003 (finding B1, D-NEW-VERIFIERFIX2): the on-chain supply is read AT THE ANCHOR, never at the node's
// current ledger or block. XRPL obligations are read at the attestation transaction's own ledger index; an ERC-20
// totalSupply() is read at the last Ethereum block whose timestamp is at or before the anchor's close time. A node
// that cannot serve that height, or answers for another height, makes the cell INCONCLUSIVE, never PASS.
import { test, describe, afterEach } from 'node:test';
import assert from 'node:assert/strict';

import { verify } from '../src/index.js';
import { renderHuman } from '../src/report.js';
import { findEthBlockAtOrBefore } from '../src/supply/ethBlockAtTime.js';
import { _setForTests, _resetForTests } from '../src/tenantRegistry.js';
import { REAL, ETH_RPC, recorded } from './support/recorded.js';
import { makeWorld, registryFor, TENANT, TX_HASH, ethBlockTime, ETH_GENESIS_S, ETH_SLOT_S } from './support/world.js';

const XRPL_RPC = 'https://s.altnet.rippletest.net:51234/';
const ANCHORS = [
  { txHash: REAL.txHashes[0], ledgerIndex: 358903, closeS: 850172711 + 946684800 },
  { txHash: REAL.txHashes[1], ledgerIndex: 358905, closeS: 850172720 + 946684800 },
];
const runReal = (txHash, fetchImpl) => verify({ txHash, tenantId: 'tvvin-sandbox', network: 'testnet', ethRpcUrl: ETH_RPC, fetchImpl });
const blockNumberOf = (tag) => Number.parseInt(tag, 16);

afterEach(() => _resetForTests());

describe('REQ-VFIX2-003 the real 9 December anchors: supply read at the anchor height (B1)', () => {
  for (const a of ANCHORS) {
    test(`REQ-VFIX2-003 ${a.txHash.slice(0, 8)} reads XRPL obligations at ledger ${a.ledgerIndex}, never 'validated'`, async () => {
      const w = recorded();
      const r = await runReal(a.txHash, w.fetchImpl);
      const gw = w.requests.filter((q) => q.method === 'gateway_balances');
      assert.equal(gw.length, 1);
      assert.deepEqual(gw[0].params, [{ account: 'rD1ggC6jCbHD8cK9YFs3rCmQNE8abABt34', ledger_index: a.ledgerIndex }]);
      assert.equal(r.stages.supply.atHeight.xrplLedgerIndex, a.ledgerIndex);
      assert.equal(r.verdict, 'PASS', JSON.stringify({ f: r.failures, i: r.inconclusive }));
    });

    test(`REQ-VFIX2-003 ${a.txHash.slice(0, 8)} reads totalSupply() at the last block at or before the close time`, async () => {
      const w = recorded();
      const r = await runReal(a.txHash, w.fetchImpl);
      const call = w.requests.find((q) => q.method === 'eth_call');
      assert.ok(call, 'no eth_call made');
      const tag = call.params[1];
      assert.notEqual(tag, 'latest');
      const n = blockNumberOf(tag);
      const timeOf = (k) => Number.parseInt(JSON.parse(REAL.answers[`${ETH_RPC} eth_getBlockByNumber ${JSON.stringify([`0x${k.toString(16)}`, false])}`]).result.timestamp, 16);
      assert.ok(timeOf(n) <= a.closeS, `block ${n} is after the close`);
      assert.ok(timeOf(n + 1) > a.closeS, `block ${n + 1} is not after the close`);
      assert.equal(r.stages.supply.atHeight.ethBlock, n);
      assert.equal(r.stages.supply.atHeight.closeTime, new Date(a.closeS * 1000).toISOString());
    });

    test(`REQ-VFIX2-003 ${a.txHash.slice(0, 8)} the report names the heights the supply was read at`, async () => {
      const w = recorded();
      const r = await runReal(a.txHash, w.fetchImpl);
      const n = blockNumberOf(w.requests.find((q) => q.method === 'eth_call').params[1]);
      const close = new Date(a.closeS * 1000).toISOString();
      assert.ok(renderHuman(r, { network: 'testnet', txHash: a.txHash }).includes(`supply read at the anchor: XRPL ledger ${a.ledgerIndex}, Ethereum block ${n} (anchor closed ${close})`));
    });
  }

  test('REQ-VFIX2-003 an XRPL node that has not kept the anchor ledger makes the cell INCONCLUSIVE, never PASS', async () => {
    const w = recorded((method, body) => (method === 'gateway_balances' ? { result: { error: 'lgrNotFound', error_message: 'ledgerNotFound', status: 'error' } } : body));
    const r = await runReal(ANCHORS[0].txHash, w.fetchImpl);
    assert.equal(r.verdict, 'INCONCLUSIVE', JSON.stringify(r.failures));
    assert.ok(r.inconclusive.some((x) => /SUPPLY_HEIGHT_UNAVAILABLE/.test(x.reason)), JSON.stringify(r.inconclusive));
  });

  test('REQ-VFIX2-003 an XRPL answer for another ledger than the one asked is INCONCLUSIVE, never PASS', async () => {
    const w = recorded((method, body) => (method === 'gateway_balances' ? { result: { ...body.result, ledger_index: 376269 } } : body));
    const r = await runReal(ANCHORS[0].txHash, w.fetchImpl);
    assert.equal(r.verdict, 'INCONCLUSIVE', JSON.stringify(r.failures));
    assert.ok(r.inconclusive.some((x) => /SUPPLY_HEIGHT_UNAVAILABLE/.test(x.reason)));
  });

  test('REQ-VFIX2-003 an XRPL answer that is not from a validated ledger is INCONCLUSIVE, never PASS', async () => {
    const w = recorded((method, body) => (method === 'gateway_balances' ? { result: { ...body.result, validated: false } } : body));
    const r = await runReal(ANCHORS[0].txHash, w.fetchImpl);
    assert.equal(r.verdict, 'INCONCLUSIVE', JSON.stringify(r.failures));
  });

  test('REQ-VFIX2-003 an Ethereum node without the historic state makes the cell INCONCLUSIVE, never PASS', async () => {
    const w = recorded((method, body) => (method === 'eth_call' ? { jsonrpc: '2.0', id: 1, error: { code: -32000, message: 'missing trie node 4c2f (path ) state 0x4c2f is not available' } } : body));
    const r = await runReal(ANCHORS[0].txHash, w.fetchImpl);
    assert.equal(r.verdict, 'INCONCLUSIVE', JSON.stringify(r.failures));
    assert.ok(r.inconclusive.some((x) => /SUPPLY_HEIGHT_UNAVAILABLE/.test(x.reason)), JSON.stringify(r.inconclusive));
  });

  test('REQ-VFIX2-003 a supply above the reserve AT the anchor block is FAIL even though the recorded current supply is lower', async () => {
    const w = recorded((method, body) => (method === 'eth_call' ? { ...body, result: `0x${(10n ** 26n).toString(16).padStart(64, '0')}` } : body));
    const r = await runReal(ANCHORS[0].txHash, w.fetchImpl);
    assert.equal(r.verdict, 'FAIL');
    assert.ok(r.failures.some((f) => /RESERVE_SHORTFALL\[GBP\]/.test(f.reason)));
  });
});

describe('REQ-VFIX2-003 synthetic worlds: the height comes from the anchor, never from the node head', () => {
  test('REQ-VFIX2-003 XRPL obligations are asked at the transaction ledger index', async () => {
    const w = makeWorld({ ledgerIndex: 4242 });
    _setForTests(registryFor(w));
    const r = await verify({ txHash: TX_HASH, tenantId: TENANT, network: 'testnet', ethRpcUrl: 'https://eth.example', fetchImpl: w.fetchImpl });
    assert.equal(r.verdict, 'PASS', JSON.stringify({ f: r.failures, i: r.inconclusive }));
    assert.equal(w.requests.find((q) => q.method === 'gateway_balances').params[0].ledger_index, 4242);
  });

  test('REQ-VFIX2-003 a transaction with no ledger index cannot be read at height: INCONCLUSIVE', async () => {
    const w = makeWorld({ txEdit: (t) => ({ ...t, ledger_index: undefined }) });
    _setForTests(registryFor(w));
    const r = await verify({ txHash: TX_HASH, tenantId: TENANT, network: 'testnet', ethRpcUrl: 'https://eth.example', fetchImpl: w.fetchImpl });
    assert.equal(r.verdict, 'INCONCLUSIVE', JSON.stringify(r.failures));
    assert.ok(r.inconclusive.some((x) => /SUPPLY_HEIGHT_UNAVAILABLE/.test(x.reason)));
  });
});

describe('REQ-VFIX2-003 findEthBlockAtOrBefore: the last block whose timestamp is at or before a time', () => {
  const chain = ({ head, missed = new Set(), lie = () => null }) => {
    const asked = [];
    const fetchImpl = async (_url, opts) => {
      const body = JSON.parse(opts.body);
      asked.push(body.params[0]);
      const n = body.params[0] === 'latest' ? head : Number.parseInt(body.params[0], 16);
      const lied = lie(n);
      const result = lied !== null ? lied : (n > head ? null : { number: `0x${n.toString(16)}`, timestamp: `0x${ethBlockTime(n, missed).toString(16)}` });
      return { ok: true, status: 200, json: async () => ({ jsonrpc: '2.0', id: 1, result }) };
    };
    return { fetchImpl, asked };
  };
  const find = (c, targetS, maxSteps = 64) => findEthBlockAtOrBefore({ rpcUrl: 'https://eth.example', targetS, fetchImpl: c.fetchImpl, maxSteps });

  test('REQ-VFIX2-003 a time between two blocks gives the earlier block', async () => {
    const c = chain({ head: 2_000_000 });
    assert.equal(await find(c, ETH_GENESIS_S + 1_234_567 * ETH_SLOT_S + 5), 1_234_567);
  });

  test('REQ-VFIX2-003 a time equal to a block timestamp gives that block', async () => {
    const c = chain({ head: 2_000_000 });
    assert.equal(await find(c, ETH_GENESIS_S + 777 * ETH_SLOT_S), 777);
  });

  test('REQ-VFIX2-003 missed slots around the time still give the last block at or before it', async () => {
    const missed = new Set([1001, 1002, 1003, 1004]);
    const c = chain({ head: 5000, missed });
    const target = ETH_GENESIS_S + 1003 * ETH_SLOT_S;
    const n = await find(c, target);
    assert.ok(ethBlockTime(n, missed) <= target && ethBlockTime(n + 1, missed) > target);
  });

  test('REQ-VFIX2-003 a node whose head is older than the anchor cannot serve it', async () => {
    const c = chain({ head: 100 });
    await assert.rejects(find(c, ETH_GENESIS_S + 101 * ETH_SLOT_S), { code: 'SUPPLY_HEIGHT_UNAVAILABLE' });
  });

  test('REQ-VFIX2-003 a time before the first block cannot be served', async () => {
    const c = chain({ head: 100 });
    await assert.rejects(find(c, ETH_GENESIS_S - 1), { code: 'SUPPLY_HEIGHT_UNAVAILABLE' });
  });

  test('REQ-VFIX2-003 a node that answers a block with another number is refused', async () => {
    const c = chain({ head: 2_000_000, lie: (n) => (n !== 2_000_000 && n !== 0 ? { number: '0x1', timestamp: '0x1' } : null) });
    await assert.rejects(find(c, ETH_GENESIS_S + 500 * ETH_SLOT_S), { code: 'SUPPLY_HEIGHT_UNAVAILABLE', message: /not the block asked for/ });
    assert.equal(c.asked.length, 3, 'the first wrong answer must stop the search');
  });

  test('REQ-VFIX2-003 the search stops at its step limit instead of guessing', async () => {
    const c = chain({ head: 2_000_000 });
    await assert.rejects(find(c, ETH_GENESIS_S + 1_234_567 * ETH_SLOT_S + 5, 1), { code: 'SUPPLY_HEIGHT_UNAVAILABLE' });
  });
});
