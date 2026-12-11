// REQ-VFIX3-003 (D-NEW-VERIFIERFIX3, Grok review H finding 10): the public page docs/index.html shows live supply
// figures only. It never paints a supply row as a pass (no "ok" class, so no green tick), never calls the figures a
// treasury or a reserve, and reads XRPL obligations by the verifier's rule (REQ-VFIX3-001): absent is 0, anything
// unclear is an unreadable row, never 0. The page's own script runs here in a VM against a stand-in DOM and fetch;
// pressing the button is the real click handler.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const HTML = readFileSync(new URL('../docs/index.html', import.meta.url), 'utf8');
const SCRIPT = HTML.slice(HTML.lastIndexOf('<script>') + '<script>'.length, HTML.lastIndexOf('</script>'));
const ISSUER = 'rD1ggC6jCbHD8cK9YFs3rCmQNE8abABt34';

function element() {
  return { children: [], className: '', textContent: '', innerHTML: '', value: '', disabled: false, appendChild(c) { this.children.push(c); if (!this.value && c.value) this.value = c.value; return c; } };
}

/** Runs the page with `gatewayResult` as the gateway_balances answer; returns the rows and the balance line. */
async function pressRun(gatewayResult) {
  const els = new Map();
  const document = { getElementById: (id) => { if (!els.has(id)) els.set(id, element()); return els.get(id); }, createElement: () => element() };
  const answer = (method) => {
    if (method === 'account_tx') return { result: { status: 'success', transactions: [{ tx: { hash: 'AB'.repeat(32) } }] } };
    if (method === 'gateway_balances') return { result: { status: 'success', ...gatewayResult } };
    return { jsonrpc: '2.0', id: 1, result: `0x${(1034351n * 10n ** 18n).toString(16)}` };
  };
  const fetch = async (_url, opts) => ({ json: async () => answer(JSON.parse(opts.body).method) });
  vm.runInNewContext(SCRIPT, { document, fetch, BigInt, Object, Array, JSON, String, Error });
  await document.getElementById('run').onclick();
  const rows = document.getElementById('stages').children.map((c) => ({ cls: c.className, text: c.textContent }));
  return { rows, balance: document.getElementById('balance').textContent };
}

describe('REQ-VFIX3-003 the public page shows figures, never a verdict', () => {
  test('REQ-VFIX3-003 no row the page writes carries the ok class (no green tick on a supply figure)', async () => {
    const { rows } = await pressRun({ account: ISSUER, obligations: { TVV: '2191947.52' } });
    assert.ok(rows.length >= 3, JSON.stringify(rows));
    assert.ok(rows.every((r) => !r.cls.split(' ').includes('ok')), JSON.stringify(rows));
    assert.ok(rows.some((r) => r.cls === 'stage figure' && r.text.includes('2,191,947.52 TVV')), JSON.stringify(rows));
  });

  test('REQ-VFIX3-003 the summary line says live issued supply, not a reserve verdict, and never treasury', async () => {
    const { balance } = await pressRun({ account: ISSUER });
    assert.match(balance, /^Live issued supply, not a reserve verdict: /);
    assert.doesNotMatch(balance, /treasury/i);
  });

  test('REQ-VFIX3-003 the page copy points at the command line verifier for a verdict and calls nothing a treasury balance', () => {
    assert.match(HTML, /only the command line verifier below says PASS, FAIL or INCONCLUSIVE/);
    assert.match(HTML, /bipcircle-verify --xrpl-tx/);
    assert.doesNotMatch(HTML, /On-chain treasury|treasury balance|Read the treasury/);
  });

  test('REQ-VFIX3-003 an answer with no obligations map is 0 issued (XRPL omits it when empty)', async () => {
    const { rows } = await pressRun({ account: ISSUER });
    assert.ok(rows.some((r) => r.cls === 'stage figure' && /issued now.*: 0 TVV$/.test(r.text)), JSON.stringify(rows));
  });

  for (const [label, gb] of [
    ['an answer about another account', { account: 'rOther', obligations: { TVV: '5' } }],
    ['obligations that is not a map', { account: ISSUER, obligations: '5' }],
    ['an amount that is not a string', { account: ISSUER, obligations: { TVV: 5 } }],
  ]) {
    test(`REQ-VFIX3-003 ${label} is an unreadable row, never a figure of 0`, async () => {
      const { rows, balance } = await pressRun(gb);
      assert.ok(rows.some((r) => r.cls === 'stage fail' && /TVV-XRPL-Testnet on-chain read/.test(r.text)), JSON.stringify(rows));
      assert.ok(!rows.some((r) => /issued now/.test(r.text)), JSON.stringify(rows));
      assert.doesNotMatch(balance, /TVV-XRPL-Testnet/);
    });
  }
});
