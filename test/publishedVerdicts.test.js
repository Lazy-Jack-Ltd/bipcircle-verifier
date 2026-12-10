// The issuer's status words against the REAL public anchors of 9 December 2026 (RESERVEFIX, D-NEW-RESERVEFIX; D-183, D-694).
// The fixture holds the public answers verify() read that day: the XRPL testnet transaction, the witness file, the bank service key list
// and the two supply reads. Only a test that says so changes one of them, to ask what the verifier says then.
import { test, describe, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { verify } from '../src/index.js';
import { renderHuman } from '../src/report.js';
import { lookupTenant, _setForTests, _resetForTests } from '../src/tenantRegistry.js';

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), 'utf8'));
const REAL = read('./fixtures/realAnchors20261209.json');
const CROSS = read('./fixtures/verdictWordsCross.json');
const WORDS = read('../src/publishedVerdicts.json');
const PER_COIN = REAL.txHashes[0];
const RESERVES_MINOR_18 = 649492238n * 10n ** 16n; // 6,494,922.38 as the sealed balance, at the token's 18 decimals

/** Answers from the recording only; `edit(method, body)` may change one parsed answer. No socket is opened. */
function recorded(edit = (method, body) => body) {
  return async (url, opts) => {
    const asked = opts?.body ? JSON.parse(opts.body) : null;
    const key = asked ? `${url} ${asked.method} ${JSON.stringify(asked.params)}` : String(url);
    const text = REAL.answers[key];
    if (text === undefined) throw new Error(`not recorded: ${key}`);
    const body = asked ? JSON.stringify(edit(asked.method, JSON.parse(text))) : text;
    const bytes = Buffer.from(body, 'utf8');
    return { ok: true, status: 200, json: async () => JSON.parse(body), text: async () => body, arrayBuffer: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) };
  };
}

const run = (over = {}) => verify({ txHash: PER_COIN, tenantId: 'tvvin-sandbox', network: 'testnet', ethRpcUrl: 'https://ethereum-sepolia-rpc.publicnode.com', fetchImpl: recorded(), ...over });

const hex = (s) => Buffer.from(s, 'utf8').toString('hex').toUpperCase();
/** The same transaction with another status word in Memo 1. */
const withWord = (word) => (method, body) => {
  if (method !== 'tx') return body;
  const memo = body.result.Memos.find((m) => Buffer.from(m.Memo.MemoType, 'hex').toString() === 'treasury-attestation-v1');
  memo.Memo.MemoData = hex(Buffer.from(memo.Memo.MemoData, 'hex').toString().replace('|over_reserved|', `|${word}|`));
  return body;
};
/** The Ethereum coin in issue is `minor18` (18 decimals). */
const supplyIs = (minor18) => (method, body) => (method === 'eth_call' ? { ...body, result: `0x${minor18.toString(16).padStart(64, '0')}` } : body);

afterEach(() => _resetForTests());

describe('REQ-RSVFIX-001 the real over reserved anchors of 9 December verify PASS with the surplus stated (D-694)', () => {
  for (const txHash of REAL.txHashes) {
    test(`REQ-RSVFIX-001 ${txHash.slice(0, 8)} is PASS and says by how much`, async () => {
      const r = await run({ txHash });
      assert.equal(r.verdict, 'PASS', JSON.stringify({ f: r.failures, i: r.inconclusive }));
      assert.deepEqual(r.notes.map((n) => [n.code, n.currency, n.surplusMinorUnits]), [['OVER_RESERVED', 'GBP', (546057138n * 10n ** 16n).toString()]]);
      assert.match(renderHuman(r, { network: 'testnet', txHash }), /OVER RESERVED by £5,460,571\.38/);
    });
  }

  test('REQ-RSVFIX-001 a surplus word over a shortfall inside a declared tolerance is FAIL, never PASS', async () => {
    const entry = lookupTenant('tvvin-sandbox');
    _setForTests({ tenants: [{ ...entry, bankServices: entry.bankServices.map(({ label, bankServiceUrl, kidRegex }) => ({ label, bankServiceUrl, kidPattern: kidRegex.source })), tokens: entry.tokens.map((t) => ({ ...t, toleranceMinorUnits: String(10n ** BigInt(t.decimals)) })) }] });
    const r = await run({ fetchImpl: recorded(supplyIs(RESERVES_MINOR_18 + 1n)) });
    assert.equal(r.verdict, 'FAIL');
    assert.ok(r.failures.some((f) => /^PUBLISHED_SURPLUS_NOT_SEEN/.test(f.reason)), JSON.stringify(r.failures));
  });

  test('REQ-RSVFIX-001 a surplus word is not confirmed when the supply comparison did not run', async () => {
    const r = await run({ skipOnChainSupply: true });
    assert.equal(r.verdict, 'INCONCLUSIVE');
    assert.ok(r.inconclusive.some((f) => /^PUBLISHED_SURPLUS_UNCONFIRMED/.test(f.reason)), JSON.stringify(r.inconclusive));
    assert.deepEqual(r.notes, []);
  });
});

describe('REQ-RSVFIX-002 the verifier and the producer agree on every status word (D-NEW-RESERVEFIX)', () => {
  test('REQ-RSVFIX-002 the verifier classes exactly the words of the shared file', () => {
    assert.deepEqual(Object.keys(WORDS).filter((w) => !w.startsWith('_')).sort(), Object.keys(CROSS.words).sort());
  });

  for (const [word, expected] of Object.entries(CROSS.words)) {
    test(`REQ-RSVFIX-002 a fully backed cell published as ${word} is ${expected.verifier}`, async () => {
      const r = await run({ fetchImpl: recorded(withWord(word)) });
      assert.equal(r.stages.record.verdict, word);
      assert.equal(r.verdict, expected.verifier, JSON.stringify({ f: r.failures, i: r.inconclusive }));
    });
  }

  test('REQ-RSVFIX-002 a word neither side lists is INCONCLUSIVE', async () => {
    const r = await run({ fetchImpl: recorded(withWord('quite_balanced')) });
    assert.equal(r.verdict, 'INCONCLUSIVE');
  });
});
