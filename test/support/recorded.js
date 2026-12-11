// Answers from the real recording of the 9 December 2026 anchors only (test/fixtures/realAnchors20261209.json).
// `edit(method, body)` may change one parsed answer, so a test can ask what the verifier says if the world had
// answered differently. A question that was never recorded throws: nothing is invented and no socket is opened.
// `requests` lists every JSON-RPC question asked, in order.
import { readFileSync } from 'node:fs';

export const REAL = JSON.parse(readFileSync(new URL('../fixtures/realAnchors20261209.json', import.meta.url), 'utf8'));
export const ETH_RPC = 'https://ethereum-sepolia-rpc.publicnode.com';

export function recorded(edit = (method, body) => body) {
  const requests = [];
  const fetchImpl = async (url, opts) => {
    const asked = opts?.body ? JSON.parse(opts.body) : null;
    if (asked) requests.push({ url: String(url), ...asked });
    const key = asked ? `${url} ${asked.method} ${JSON.stringify(asked.params)}` : String(url);
    const text = REAL.answers[key];
    if (text === undefined) throw new Error(`not recorded: ${key}`);
    const body = asked ? JSON.stringify(edit(asked.method, JSON.parse(text), asked)) : text;
    const bytes = Buffer.from(body, 'utf8');
    return {
      ok: true,
      status: 200,
      json: async () => JSON.parse(body),
      text: async () => body,
      arrayBuffer: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength),
    };
  };
  return { fetchImpl, requests };
}

/** The same anchor transaction with fields of its `result` changed. */
export const txEdit = (change) => (method, body) => (method === 'tx' ? { ...body, result: change({ ...body.result }) } : body);
