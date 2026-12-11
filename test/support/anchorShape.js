// The parts of a real ledger answer that the older synthetic worlds left out (VERIFIERFIX2, D-1044).
// Since 0.8.2 the verifier refuses an anchor that is not validated, did not succeed or is another transaction (B4),
// judges the witness date against the anchor close time (B2), and reads supply at the anchor height (B1). A world
// that omits those fields no longer looks like a real anchor, so these helpers add them in the real shape:
//   anchoredTx      the `tx` result with hash, validated, meta.TransactionResult, date and ledger_index
//   xrplAtHeight    a gateway_balances answer for the account and ledger that were asked for, from a validated ledger
//                   (VERIFIERFIX3, REQ-VFIX3-001: the verifier now refuses an answer that does not name the issuer)
//   ethBlockAnswer  eth_getBlockByNumber on a chain of 12 second blocks around the anchor close time
export const RIPPLE_EPOCH_OFFSET_S = 946684800;
const SLOT_S = 12;
const BLOCKS_BEFORE_CLOSE = 1_000_000;
const BLOCKS_AFTER_CLOSE = 100;

/** The close time a world anchors at: 23:00 UTC on the witness date. */
export const closeTimeS = (asOfDate) => Date.parse(`${asOfDate}T23:00:00Z`) / 1000;

export function anchoredTx(result, { txHash, asOfDate }) {
  return {
    hash: txHash,
    ledger_index: 12345,
    date: closeTimeS(asOfDate) - RIPPLE_EPOCH_OFFSET_S,
    validated: true,
    meta: { TransactionResult: 'tesSUCCESS' },
    ...result,
  };
}

export function xrplAtHeight(body, obligations) {
  return { result: { account: body.params[0].account, obligations, ledger_index: body.params[0].ledger_index, validated: true, status: 'success' } };
}

export function ethBlockAnswer(body, asOfDate) {
  const genesisS = closeTimeS(asOfDate) - BLOCKS_BEFORE_CLOSE * SLOT_S;
  const head = BLOCKS_BEFORE_CLOSE + BLOCKS_AFTER_CLOSE;
  const tag = body.params[0];
  const n = tag === 'latest' ? head : Number.parseInt(tag, 16);
  if (n > head) return { jsonrpc: '2.0', id: 1, result: null };
  return { jsonrpc: '2.0', id: 1, result: { number: `0x${n.toString(16)}`, timestamp: `0x${(genesisS + n * SLOT_S).toString(16)}` } };
}
