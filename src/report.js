/**
 * report.js — human-readable rendering of a verify() result + the block-
 * explorer URL builders. Pure functions (no I/O) so the output is unit-
 * testable and reusable by the CLI.
 *
 * v0.3.0 — surfaces the TREASURY BALANCE (formatted, with currency) and
 * clickable XRPL ACCOUNT links (not just the attestation transaction), so a
 * reviewer can click straight through to the issuer account whose on-ledger
 * obligations ARE the issued balance. Previously the CLI emitted only a link
 * to the attestation tx and the reserve/supply figures in raw minor units.
 *
 * v0.6.0 — surfaces the ATTESTATION RECORD (Memo 1): which cell the tx
 * attests, the verdict the issuer published, and the issuer's claimed
 * figures — clearly labelled as claims, because the reserve comparison uses
 * ONLY the independently re-derived figures. A 'null' claim renders as "not
 * committed" (v1 records never anchored the reserve or the drift; null is a
 * different claim from zero). The VERDICT line names the verified cell.
 */

// Hosted browser verifier (GitHub Pages) — reads the live on-chain treasury balance + links to the
// XRP Ledger. Shareable URL for a regulator/holder who doesn't want to run the CLI.
export const WEB_VERIFIER_URL = 'https://lazy-jack-ltd.github.io/bipcircle-verifier/';

// Official XRPL Foundation explorers (no third-party trust required).
const XRPL_HOST = { mainnet: 'livenet.xrpl.org', testnet: 'testnet.xrpl.org' };
const CURRENCY_SYMBOL = { GBP: '£', USD: '$', EUR: '€', JPY: '¥' };

export function explorerTxUrl(txHash, network = 'mainnet') {
  return `https://${XRPL_HOST[network] || XRPL_HOST.mainnet}/transactions/${txHash}`;
}

export function explorerAccountUrl(address, network = 'mainnet') {
  return `https://${XRPL_HOST[network] || XRPL_HOST.mainnet}/accounts/${address}`;
}

/** Best-effort Etherscan token link (host inferred from the token label, e.g. "…-Sepolia"). */
export function ethTokenUrl(contract, label = '') {
  const host = /sepolia/i.test(label) ? 'sepolia.etherscan.io' : 'etherscan.io';
  return `https://${host}/token/${contract}`;
}

/**
 * Format a minor-units integer (string/bigint) to a human balance with the
 * token's decimals + currency. Fiat currencies render with their symbol and
 * at least 2 dp (e.g. "£1,000.00"); on-ledger tickers render as "5 TVV".
 */
export function formatMinor(minorStr, decimals = 0, currency = '') {
  let s = String(minorStr ?? '0');
  const neg = s.startsWith('-');
  if (neg) s = s.slice(1);
  if (!/^\d+$/.test(s)) return `${minorStr}${currency ? ` ${currency}` : ''}`; // non-integer: show as-is
  const d = Number(decimals) || 0;
  let whole;
  let frac;
  if (d === 0) { whole = s; frac = ''; } else {
    s = s.padStart(d + 1, '0');
    whole = s.slice(0, -d);
    frac = s.slice(-d).replace(/0+$/, '');
  }
  whole = whole.replace(/\B(?=(\d{3})+(?!\d))/g, ','); // thousands separators
  const sym = CURRENCY_SYMBOL[currency];
  if (sym) frac = (frac || '').padEnd(2, '0'); // fiat: always ≥ 2dp
  const num = frac ? `${whole}.${frac}` : whole;
  const body = sym ? `${sym}${num}` : (currency ? `${num} ${currency}` : num);
  return neg ? `-${body}` : body;
}

/** Render a verify() result as the CLI's human-readable report. */
/** VERIFIERFIX2 B1: where the supply was read, so a reader can re-run the same reads at the same heights. */
function describeHeight(h) {
  const parts = [];
  if (h.xrplLedgerIndex != null) parts.push(`XRPL ledger ${h.xrplLedgerIndex}`);
  if (h.ethBlock != null) parts.push(`Ethereum block ${h.ethBlock}`);
  return `${parts.join(', ') || 'no height'} (anchor closed ${h.closeTime || 'at an unknown time'})`;
}

export function renderHuman(result, { network = 'mainnet', txHash } = {}) {
  const L = [''];
  // v0.6.0 — when the check was scoped to the cell the transaction's own
  // record names, the verdict speaks for THAT cell alone and says so.
  const verifiedCell = result.stages?.supply?.verifiedCell;
  L.push(`VERDICT: ${result.verdict}${verifiedCell ? ` — ${verifiedCell} cell (scoped to the cell this transaction attests)` : ''}`);

  // v0.7.0 — when the issuer's OWN anchored record declares a drift verdict,
  // say so on the headline. This is the loudest thing a reserve attestation
  // can carry: the producer detected a discrepancy and published it. A reader
  // skimming for "FAIL" must not have to infer whether the tool broke or the
  // reserve did, so the cause is named next to the verdict rather than only
  // in the FAILURES list further down.
  const drift = (result.failures || []).find((f) => /^PUBLISHED_VERDICT_DRIFT/.test(f.reason || ''));
  if (drift) {
    const pv = result.stages?.record?.verdict;
    L.push(`  ↳ the issuer's own anchored record declares '${pv}' — this transaction is evidence of a DETECTED RESERVE DISCREPANCY, not of backing.`);
    L.push('    (that is a published attestation of drift, not a verifier malfunction)');
  }

  // A disclosed surplus is said next to the verdict, so a PASS is never read as "the figures matched exactly".
  for (const n of result.notes || []) {
    L.push(`  ↳ OVER RESERVED by ${formatMinor(n.surplusMinorUnits, n.decimals, n.currency)} (disclosed by the issuer; the cell is fully backed)`);
  }

  // v0.6.0 — the published attestation record (Memo 1). These are the
  // ISSUER'S CLAIMS, shown for transparency; the TREASURY block below is
  // independently re-derived from the signed seals + the chain and is the
  // only thing the verdict's reserve comparison uses.
  const rec = result.stages?.record;
  if (rec && rec.present && rec.ok) {
    L.push('');
    L.push(`  ATTESTATION RECORD (Memo 1, ${rec.version}${rec.reportClass === 'combined' ? ', combined cross-chain row — verified as the whole cell' : ''}):`);
    L.push(`    cell / currency:    ${rec.currency}   asOfDate: ${rec.asOfDate}`);
    L.push(`    published verdict:  ${rec.verdict}`);
    const claim = (v) => (v === null
      ? `not committed${rec.version === 'v1' ? ' (v1 record — never anchored; null is NOT zero)' : ''}`
      : `${v} ${rec.currency} (issuer's claim, as of ${rec.asOfDate} — not used in the reserve comparison)`);
    L.push(`    claimed on-chain:   ${claim(rec.claimed.onChain)}`);
    L.push(`    claimed ledger:     ${claim(rec.claimed.ledger)}`);
    L.push(`    claimed bank:       ${claim(rec.claimed.bank)}`);
    L.push(`    claimed delta:      ${rec.claimed.delta === null ? 'not committed' : rec.claimed.delta}`);
  } else if (rec && rec.present && !rec.ok) {
    L.push(`  attestation record (Memo 1): NOT USABLE (${rec.error}) — see NOT VERIFIED below`);
  } else if (rec && !rec.present) {
    L.push('  attestation record (Memo 1): MISSING — verdict cannot be bound to a cell');
  }

  const w = result.stages?.witness;
  if (w) {
    L.push(`  asOfDate: ${w.asOfDate}`);
    L.push(`  tenantId: ${w.tenantId}`);
    L.push(`  sealCount: ${w.sealCount}`);
  }
  const sig = result.stages?.signatures;
  if (sig) L.push(`  signatures: ${sig.sealsVerified}/${sig.sealsTotal} OK`);
  if (sig && sig.pq && (sig.pq.verified + sig.pq.unchecked + sig.pq.failed) > 0) {
    L.push(`  post quantum (ML-DSA-65): ${sig.pq.verified} verified, ${sig.pq.unchecked} present but not checked on this Node (needs Node 24.7+), ${sig.pq.failed} failed`);
  }
  const mk = result.stages?.merkle;
  if (mk) L.push(`  merkle root: ${mk.ok ? 'OK' : 'MISMATCH'}`);

  const s = result.stages?.supply;
  if (s && !s.skipped && Array.isArray(s.cells)) {
    // v0.5.0 — per-currency-cell verification. Each cell is legally
    // segregated, so figures are NEVER totalled across cells: a cross-cell
    // total is exactly the netting this verifier exists to refuse.
    L.push('');
    L.push(`  TREASURY — bank reserves vs on-chain supply, per currency cell (${s.cellCount} cell${s.cellCount === 1 ? '' : 's'}, ${s.tokenCount} token${s.tokenCount === 1 ? '' : 's'}):`);
    if (s.atHeight) L.push(`    supply read at the anchor: ${describeHeight(s.atHeight)}`);
    for (const c of s.cells) {
      const dec = c.decimals ?? 0;
      const cur = c.currency || '';
      const accounts = c.reserveAccountCount ?? 0;
      L.push(`    [${cur}] cell:`);
      L.push(`      bank reserves:    ${formatMinor(c.reservesMinorUnits, dec, cur)}  (${accounts} bank account${accounts === 1 ? '' : 's'})`);
      L.push(`      on-chain supply:  ${formatMinor(c.onChainSupplyMinorUnits, dec, cur)}`);
      L.push(`      result:           ${c.ok ? '✓ fully backed (reserves ≥ supply)' : `✗ SHORTFALL ${formatMinor(c.shortfallMinorUnits, dec, cur)}`}`);
      for (const t of (c.perToken || [])) {
        L.push(`        └ [${t.chain}] ${t.label}: ${formatMinor(t.supplyMinor, t.decimals ?? 0, t.currency || '')}`);
      }
    }
  } else if (s?.skipped) {
    L.push(`  treasury balance: NOT VERIFIED (${s.reason || 'on-chain supply check skipped'})`);
  }

  if (result.failures?.length) {
    L.push('');
    L.push('FAILURES:');
    for (const f of result.failures) L.push(`  [${f.stage}] ${f.reason}`);
  }
  if (result.inconclusive?.length) {
    L.push('');
    L.push('NOT VERIFIED (verdict cannot be PASS):');
    for (const f of result.inconclusive) L.push(`  [${f.stage}] ${f.reason}`);
  }

  // On-ledger links — always the attestation tx + account; per-token issuer/contract when known.
  const tx = txHash || result.stages?.xrpl?.txHash;
  const acct = result.stages?.xrpl?.account;
  L.push('');
  L.push('VIEW ON-LEDGER:');
  if (tx) L.push(`  attestation tx:        ${explorerTxUrl(tx, network)}`);
  if (acct) L.push(`  attestation account:   ${explorerAccountUrl(acct, network)}`);
  const linkTokens = (result.stages?.supply?.cells || []).flatMap((c) => c.perToken || []);
  for (const t of linkTokens) {
    if (t.chain === 'xrpl' && t.issuer) {
      L.push(`  ${t.label} issuer (balance): ${explorerAccountUrl(t.issuer, network)}`);
    } else if (t.chain === 'ethereum' && t.contract) {
      L.push(`  ${t.label} token:        ${ethTokenUrl(t.contract, t.label)}`);
    }
  }
  L.push(`  web verifier:          ${WEB_VERIFIER_URL}`);

  return `${L.join('\n')}\n`;
}
