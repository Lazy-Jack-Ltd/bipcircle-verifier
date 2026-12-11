/**
 * xrpl.js — fetch + parse a treasury attestation transaction from
 * the XRPL via public JSON-RPC. No SDK dependency — uses native fetch
 * + the standard `tx` command.
 *
 * MemoType / MemoData fields come back as uppercase hex. We decode
 * Memo 5 (`reserve-verifier-v1`) and Memo 1 (`treasury-attestation-v1`)
 * for the verifier's needs.
 */

'use strict';

const DEFAULT_RPC_URLS = {
  mainnet: 'https://s1.ripple.com:51234/',
  testnet: 'https://s.altnet.rippletest.net:51234/',
};

// Self-audit (v0.1.1): every external fetch needs a timeout. A slow or
// hung RPC endpoint must not block the verifier indefinitely. 15s is
// generous for a single XRPL tx lookup; --rpc-timeout flag can override.
const DEFAULT_FETCH_TIMEOUT_MS = 15000;

const MEMO_TYPE_VERIFIER = 'reserve-verifier-v1';
const MEMO_TYPE_CANONICAL = 'treasury-attestation-v1';

function hexToUtf8(hex) {
  return Buffer.from(hex, 'hex').toString('utf8');
}

/**
 * Fetches a transaction and extracts the verifier-protocol memo.
 *
 * @param {Object} args
 * @param {string} args.txHash      — XRPL transaction hash (64 hex chars)
 * @param {string} [args.network]   — "mainnet" | "testnet" (default mainnet)
 * @param {string} [args.rpcUrl]    — override RPC URL
 * @param {Function} [args.fetchImpl] — injection for tests
 * @returns {Promise<{ verifierMemo: Object, canonicalRecord: string,
 *                     ledgerIndex: number, account: string }>}
 */
export async function fetchAttestationTx({ txHash, network = 'mainnet', rpcUrl, fetchImpl = fetch, timeoutMs = DEFAULT_FETCH_TIMEOUT_MS }) {
  if (typeof txHash !== 'string' || !/^[0-9a-fA-F]{64}$/.test(txHash)) {
    throw new Error(`fetchAttestationTx: txHash must be 64 hex chars, got '${txHash}'`);
  }
  const url = rpcUrl || DEFAULT_RPC_URLS[network];
  if (!url) {
    throw new Error(`fetchAttestationTx: unknown network '${network}' — pass --rpc-url explicitly`);
  }
  const res = await fetchImpl(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      method: 'tx',
      params: [{ transaction: txHash, binary: false }],
    }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) {
    throw new Error(`fetchAttestationTx: XRPL RPC HTTP ${res.status} from ${url}`);
  }
  const body = await res.json();
  if (!body.result || body.result.status === 'error') {
    throw new Error(`fetchAttestationTx: XRPL RPC error: ${body.result?.error_message || body.result?.error || 'unknown'}`);
  }
  checkAnchorOutcome(body.result, txHash);
  const { verifierMemo, canonicalRecord } = readMemos(body.result, txHash);
  return {
    verifierMemo,
    canonicalRecord,
    ledgerIndex: body.result.ledger_index,
    account: body.result.Account,
    validated: body.result.validated,
    transactionResult: body.result.meta.TransactionResult,
    closeTimeMs: closeTimeMsOf(body.result.date),
  };
}

/** Memo 5 (required, JSON) and Memo 1 (optional) of the transaction. Moved out of fetchAttestationTx unchanged. */
function readMemos(tx, txHash) {
  const memos = (tx.Memos || []).map((m) => ({
    type: m.Memo?.MemoType ? hexToUtf8(m.Memo.MemoType) : '',
    data: m.Memo?.MemoData ? hexToUtf8(m.Memo.MemoData) : '',
  }));
  const verifierMemoStr = memos.find((m) => m.type === MEMO_TYPE_VERIFIER)?.data;
  if (!verifierMemoStr) {
    throw new Error(`fetchAttestationTx: tx ${txHash} has no '${MEMO_TYPE_VERIFIER}' memo — not a v2 reserve attestation`);
  }
  let verifierMemo;
  try {
    verifierMemo = JSON.parse(verifierMemoStr);
  } catch (err) {
    throw new Error(`fetchAttestationTx: '${MEMO_TYPE_VERIFIER}' memo is not valid JSON: ${err.message}`);
  }
  const canonicalRecord = memos.find((m) => m.type === MEMO_TYPE_CANONICAL)?.data || null;
  return { verifierMemo, canonicalRecord };
}

function coded(code, message) {
  const err = new Error(`${code}: ${message}`);
  err.code = code;
  return err;
}

/**
 * VERIFIERFIX2 B4 (REQ-VFIX2-007): the anchor must be in a validated ledger, must be the transaction asked for, and
 * must have succeeded. A tx a node reports as not (yet) validated proves nothing either way, so it is
 * XRPL_TX_NOT_VALIDATED (INCONCLUSIVE in verify()); a validated tx that failed (any tec, or no result at all) or an
 * answer for another hash is evidence against this anchor (FAIL).
 */
function checkAnchorOutcome(tx, txHash) {
  if (tx.validated !== true) {
    throw coded('XRPL_TX_NOT_VALIDATED', `the node does not report tx ${txHash} as in a validated ledger (validated=${JSON.stringify(tx.validated)}). An unvalidated transaction can still change or vanish, so nothing it carries can be verified yet.`);
  }
  if (typeof tx.hash !== 'string' || tx.hash.toUpperCase() !== txHash.toUpperCase()) {
    throw coded('XRPL_TX_HASH_MISMATCH', `asked for tx ${txHash} but the node answered with tx ${JSON.stringify(tx.hash)}.`);
  }
  const outcome = tx.meta && typeof tx.meta === 'object' ? tx.meta.TransactionResult : undefined;
  if (outcome !== 'tesSUCCESS') {
    throw coded('XRPL_TX_NOT_SUCCESS', `tx ${txHash} is validated but its result is ${JSON.stringify(outcome)}, not tesSUCCESS. A failed transaction is not a published attestation.`);
  }
}

/** XRPL `date` is seconds since the Ripple epoch, 2000-01-01T00:00:00Z (a protocol constant, not policy). */
const RIPPLE_EPOCH_UNIX_S = 946684800;
function closeTimeMsOf(date) {
  return Number.isInteger(date) && date > 0 ? (date + RIPPLE_EPOCH_UNIX_S) * 1000 : null;
}
