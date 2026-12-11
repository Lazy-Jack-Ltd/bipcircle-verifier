/**
 * supplyStage.js — stage 6 of verify(): the on-chain supply against the signed bank reserve, PER CURRENCY CELL
 * (v0.5.0), SCOPED to the cell the transaction's own record names (v0.6.0). Moved out of index.js unchanged in
 * behaviour by VERIFIERFIX2 (D-1044), which then added:
 *   - B1 (REQ-VFIX2-003): every supply is read AT THE ANCHOR. XRPL obligations at the attestation transaction's
 *     ledger index, ERC-20 totalSupply() at the last Ethereum block at or before the anchor's close time. A node
 *     that cannot answer at that height makes the cell INCONCLUSIVE.
 *   - B3 (REQ-VFIX2-005): a cell with no matched balance seal is never PASS (NO_RESERVE_EVIDENCE).
 *   - B6 (REQ-VFIX2-006): only the tenant's pinned reserve accounts are summed; no pin for a cell is INCONCLUSIVE.
 * VERIFIERFIX3 (D-NEW-VERIFIERFIX3) added REQ-VFIX3-002: every summed seal's signed time is judged against the anchor
 * close time itself (sealAnchorWindow.js), so reserve and supply are at most one configured window apart.
 *
 * The issuer is a protected cell company. Each cell holds ONE fiat currency and is legally segregated: cell A's
 * surplus can never cover cell B's shortfall. Tokens are grouped by cell currency (resolveCellCurrency) and a cell is
 * verified against ONLY its own currency's bank reserves.
 *
 * The verdict can never become PASS through absence:
 *   - --skip-onchain              → INCONCLUSIVE
 *   - zero tokens configured      → INCONCLUSIVE (registry gap ≠ verified)
 *   - unsafe-override mode        → INCONCLUSIVE (no pinned token config)
 *   - unresolvable cell currency  → INCONCLUSIVE (token can't vanish silently)
 *   - named cell not in registry  → INCONCLUSIVE (can't verify the named claim)
 *   - no pinned reserve account   → INCONCLUSIVE
 *   - supply height not served    → INCONCLUSIVE
 *   - no matched reserve seal     → INCONCLUSIVE (and FAIL when supply is above zero)
 *   - seal outside anchor window  → INCONCLUSIVE (RESERVE_SEAL_OUTSIDE_ANCHOR_WINDOW)
 * A genuine reserve shortfall in a VERIFIED cell → FAIL.
 */

'use strict';

import { bindRecordToCell, resolveCellCurrency } from '../attestationRecord.js';
import { POLICY } from '../config/policy.js';
import {
  getEthereumErc20TotalSupply,
  getXrplIssuedSupply,
  sumBankReservesDetailed,
  compareReservesVsSupply,
  decimalStringToMinorUnits,
} from '../onchain.js';
import { findEthBlockAtOrBefore } from './ethBlockAtTime.js';
import { RESERVE_SEAL_OUTSIDE_ANCHOR_WINDOW } from '../seals/sealAnchorWindow.js';

const DEFAULT_XRPL_RPC = { mainnet: 'https://s1.ripple.com:51234/', other: 'https://s.altnet.rippletest.net:51234/' };

/**
 * A check that could not be PERFORMED because of how this verifier was configured or invoked — a missing
 * --eth-rpc-url, a registry precision that cannot represent the ledger's value, no pinned reserve account. Distinct
 * from a check that RAN and failed: the former is INCONCLUSIVE, the latter FAIL.
 */
class CellConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = 'CellConfigError';
  }
}

const tokenLabel = (tok) => tok.label || `${tok.currency}-${tok.chain}`;

/** Group tokens into currency cells; a token with no resolvable cell currency is INCONCLUSIVE, never dropped. */
function groupCells(result, tokens) {
  const cellsByCurrency = new Map();
  for (const tok of tokens) {
    const cellCurrency = resolveCellCurrency(tok);
    if (!cellCurrency) {
      result.inconclusive.push({
        stage: 'supply',
        reason: `CELL_CURRENCY_UNRESOLVED: token '${tokenLabel(tok)}' has no reserveCurrency (and no legacy fiat fallback), so its liability could not be assigned to a currency cell and was NOT verified.`,
      });
      continue;
    }
    if (!cellsByCurrency.has(cellCurrency)) cellsByCurrency.set(cellCurrency, []);
    cellsByCurrency.get(cellCurrency).push(tok);
  }
  return cellsByCurrency;
}

/** v0.6.0 — bind the record to the cell it names; returns the cell key to scope to, or null for every cell. */
function scopeToRecordCell(result, record, tokens, cellsByCurrency) {
  if (!record) return null;
  const bind = bindRecordToCell(record, tokens);
  if (bind.ok) {
    const cellKey = [...cellsByCurrency.keys()].find((k) => k.toUpperCase() === bind.cellCurrency.toUpperCase());
    if (cellKey !== undefined) return cellKey;
    result.inconclusive.push({
      stage: 'supply',
      reason: `NAMED_CELL_NOT_IN_REGISTRY: the transaction attests the ${bind.cellCurrency} cell, but this verifier's pinned registry holds no tokens for that cell — the named claim cannot be verified. Upgrade @lazyjackorg/bipcircle-verifier. Every registry cell was checked instead; the verdict cannot be PASS.`,
    });
  } else if (bind.code === 'CELL_BINDING_MISMATCH') {
    // Producer record and pinned registry disagree about a legally segregated boundary — loud FAIL.
    result.failures.push({ stage: 'supply', reason: `CELL_BINDING_MISMATCH: ${bind.reason}` });
  } else if (bind.code !== 'CELL_CURRENCY_UNRESOLVED') {
    // CELL_CURRENCY_UNRESOLVED is already flagged per token by groupCells.
    result.inconclusive.push({ stage: 'supply', reason: `${bind.code}: ${bind.reason} — every registry cell was checked instead; the verdict cannot be PASS.` });
  }
  return null;
}

/** The anchor heights, resolved once per run. The Ethereum block is looked up only when an EVM token is read. */
function anchorHeights({ anchor, ethRpcUrl, fetchImpl }) {
  const closeS = Number.isFinite(anchor.closeTimeMs) ? Math.floor(anchor.closeTimeMs / 1000) : NaN;
  const heights = { closeTime: Number.isFinite(closeS) ? new Date(closeS * 1000).toISOString() : null, xrplLedgerIndex: anchor.ledgerIndex ?? null, ethBlock: null };
  // REQ-VFIX3-002: the close time every summed seal is judged against; NaN (no close time) refuses every seal.
  heights.closeTimeMs = Number.isFinite(anchor.closeTimeMs) ? anchor.closeTimeMs : NaN;
  let ethBlock = null;
  heights.ethBlockTag = async () => {
    if (!ethBlock) ethBlock = findEthBlockAtOrBefore({ rpcUrl: ethRpcUrl, targetS: closeS, fetchImpl, maxSteps: POLICY.ethBlockSearch.maxSteps });
    heights.ethBlock = await ethBlock;
    return `0x${heights.ethBlock.toString(16)}`;
  };
  return heights;
}

async function readEthSupply(tok, cellCurrency, ctx) {
  if (!ctx.ethRpcUrl) {
    throw new CellConfigError(
      `ETH_RPC_URL_NOT_SUPPLIED: token '${tok.label || tok.contract}' is on an EVM chain, so reading its `
      + `totalSupply() needs an Ethereum JSON-RPC endpoint and none was given. Re-run with `
      + `--eth-rpc-url <url>. The ${cellCurrency} cell was NOT verified.`,
    );
  }
  const blockTag = await ctx.heights.ethBlockTag();
  return getEthereumErc20TotalSupply({ rpcUrl: ctx.ethRpcUrl, contractAddress: tok.contract, blockTag, fetchImpl: ctx.fetchImpl });
}

async function readXrplSupply(tok, cellCurrency, ctx) {
  const xrplRpc = ctx.rpcUrl || (ctx.network === 'mainnet' ? DEFAULT_XRPL_RPC.mainnet : DEFAULT_XRPL_RPC.other);
  const supplyStr = await getXrplIssuedSupply({
    rpcUrl: xrplRpc, issuerAddress: tok.issuer, currencyCode: tok.currency, ledgerIndex: ctx.heights.xrplLedgerIndex, fetchImpl: ctx.fetchImpl,
  });
  // An XRPL issued currency has no on-ledger decimals field: the registry pins the precision. More fractional
  // digits than the pin allows is a registry defect, not evidence that the reserve is short.
  try {
    return decimalStringToMinorUnits(supplyStr, tok.decimals);
  } catch (convErr) {
    throw new CellConfigError(
      `XRPL_SUPPLY_PRECISION_UNPINNED: the ledger reports ${tok.currency} obligations of '${supplyStr}' for `
      + `issuer ${tok.issuer}, which carries more fractional precision than the registry's pinned `
      + `decimals=${tok.decimals} for token '${tok.label || tok.currency}'. The supply could not be converted `
      + `exactly, so the ${cellCurrency} cell was NOT verified. Raise decimals for this token in `
      + `src/tenants.json and cut a release. (${convErr.message})`,
    );
  }
}

async function readCellSupply(cellCurrency, cellTokens, cellDecimals, ctx) {
  const perToken = [];
  let cellSupplyMinor = 0n;
  for (const tok of cellTokens) {
    let supplyMinor;
    if (tok.chain === 'ethereum') supplyMinor = await readEthSupply(tok, cellCurrency, ctx);
    else if (tok.chain === 'xrpl') supplyMinor = await readXrplSupply(tok, cellCurrency, ctx);
    else throw new Error(`unknown chain '${tok.chain}' in tenant registry`);
    // Rebase to the cell decimals — exponent is provably >= 0.
    const rebased = tok.decimals === cellDecimals ? supplyMinor : supplyMinor * (10n ** BigInt(cellDecimals - tok.decimals));
    perToken.push({
      label: tokenLabel(tok),
      chain: tok.chain,
      currency: tok.currency,
      cellCurrency,
      decimals: tok.decimals,
      issuer: tok.issuer ?? null,     // XRPL issuer account (its obligations = the on-ledger balance)
      contract: tok.contract ?? null, // ETH token contract
      supplyMinor: supplyMinor.toString(),
      rebasedToCellMinor: rebased.toString(),
    });
    cellSupplyMinor += rebased;
  }
  return { perToken, cellSupplyMinor };
}

/** Tolerance is a CELL property; per-token values are rebased and the STRICTEST (smallest) wins. */
function cellTolerance(cellTokens, cellDecimals) {
  const declared = cellTokens
    .filter((t) => t.toleranceMinorUnits !== undefined && t.toleranceMinorUnits !== null)
    .map((t) => BigInt(t.toleranceMinorUnits) * (10n ** BigInt(cellDecimals - t.decimals)));
  return declared.length > 0 ? declared.reduce((a, b) => (b < a ? b : a)) : 0n;
}

/** B6: the pinned reserve accounts for one cell; none is a registry gap, so the cell cannot be verified. */
function pinsForCell(reserveAccounts, cellCurrency) {
  const pins = (reserveAccounts || []).filter((p) => p.currency === cellCurrency);
  if (pins.length === 0) {
    throw new CellConfigError(`RESERVE_ACCOUNTS_UNPINNED: this verifier's registry pins no ${cellCurrency} reserve account for the tenant, so no balance seal can be counted as the ${cellCurrency} cell's reserve. The ${cellCurrency} cell was NOT verified. Pin the reserve accounts in src/tenants.json and cut a release.`);
  }
  return pins;
}

async function verifyCell(result, cellCurrency, cellTokens, ctx) {
  const badDecimals = cellTokens.find((t) => !Number.isInteger(t.decimals) || t.decimals < 0 || t.decimals > 18);
  if (badDecimals) {
    result.inconclusive.push({
      stage: 'supply',
      reason: `CELL_CONFIG_INVALID[${cellCurrency}]: token '${badDecimals.label || badDecimals.contract || badDecimals.issuer}' has invalid decimals (${JSON.stringify(badDecimals.decimals)}); the ${cellCurrency} cell was NOT verified.`,
    });
    return null;
  }
  // Cell decimals = the max across the cell's tokens, so every rebase multiplies UP.
  const cellDecimals = Math.max(...cellTokens.map((t) => t.decimals));
  const reserves = sumBankReservesDetailed(ctx.witness.seals, cellDecimals, cellCurrency, {
    asOfDate: ctx.witness.asOfDate,
    maxSealAgeHours: POLICY.sealFreshness.maxSealAgeHours,
    expectedEndpoint: POLICY.sealFreshness.balanceEndpoint,
    reserveAccounts: pinsForCell(ctx.reserveAccounts, cellCurrency),
    anchorCloseTimeMs: ctx.heights.closeTimeMs,
  });
  const { perToken, cellSupplyMinor } = await readCellSupply(cellCurrency, cellTokens, cellDecimals, ctx);
  const tolerance = cellTolerance(cellTokens, cellDecimals);
  const cmp = compareReservesVsSupply({ reservesMinorUnits: reserves.totalMinorUnits, onChainSupplyMinorUnits: cellSupplyMinor, toleranceMinorUnits: tolerance });
  reportCellOutcome(result, cellCurrency, cellDecimals, cmp, reserves);
  return {
    currency: cellCurrency, decimals: cellDecimals, ok: cmp.ok, ...cmp,
    toleranceMinorUnits: tolerance.toString(),
    reserveAccountCount: reserves.accountCount, reserveSealCount: reserves.matchedSealCount, unpinnedSealCount: reserves.unpinnedSealCount,
    perToken,
  };
}

/** A shortfall is FAIL; a cell with no seal from a pinned account is also INCONCLUSIVE (B3). */
function reportCellOutcome(result, cellCurrency, cellDecimals, cmp, reserves) {
  if (!cmp.ok) {
    const noEvidence = reserves.accountCount === 0
      ? ' No balance seal for this currency appears in the witness — either a genuine zero reserve or missing evidence; both must FAIL.'
      : '';
    result.failures.push({
      stage: 'supply',
      reason: `RESERVE_SHORTFALL[${cellCurrency}]: reserves=${cmp.reservesMinorUnits} < on-chain supply=${cmp.onChainSupplyMinorUnits} for the ${cellCurrency} cell (shortfall=${cmp.shortfallMinorUnits} minor units at ${cellDecimals}dp). Cells are legally segregated — no other currency's surplus can cover this.${noEvidence}`,
    });
  }
  if (reserves.matchedSealCount === 0) {
    result.inconclusive.push({
      stage: 'supply',
      reason: `NO_RESERVE_EVIDENCE[${cellCurrency}]: the witness holds no balance seal from a pinned ${cellCurrency} reserve account (${reserves.unpinnedSealCount} from unpinned accounts). A reserve of zero built from no evidence is not a verified reserve, so the verdict cannot be PASS.`,
    });
  }
}

function cellError(result, cellCurrency, err) {
  // A CellConfigError, or a supply the node could not serve at the anchor height, means THIS TOOL could not perform
  // the check. That is not evidence about the reserve: INCONCLUSIVE, still never PASS, honestly attributed.
  if (err instanceof CellConfigError || err.code === 'SUPPLY_HEIGHT_UNAVAILABLE' || err.code === RESERVE_SEAL_OUTSIDE_ANCHOR_WINDOW) {
    result.inconclusive.push({ stage: 'supply', reason: `[cell ${cellCurrency}] ${err.message}` });
  } else {
    result.failures.push({ stage: 'supply', reason: `[cell ${cellCurrency}] ${err.message}` });
  }
}

function skipSupply(result, skipOnChainSupply) {
  if (skipOnChainSupply) {
    result.stages.supply = { ok: null, skipped: true, reason: 'skipped by flag (--skip-onchain)' };
    result.inconclusive.push({
      stage: 'supply',
      reason: 'SUPPLY_CHECK_SKIPPED: the on-chain supply vs bank-reserve comparison was skipped (--skip-onchain). Reserve backing was NOT verified, so the verdict cannot be PASS.',
    });
    return;
  }
  result.stages.supply = {
    ok: null,
    skipped: true,
    reason: result.mode === 'unsafe-override' ? 'unsafe-override mode has no pinned token config' : 'no tokens configured for this tenant in the pinned registry',
  };
  result.inconclusive.push({
    stage: 'supply',
    reason: 'SUPPLY_CHECK_NOT_RUN: no token configuration was available, so the reserve backing of the on-chain supply was NOT verified. A missing registry entry must not read as a verified reserve.',
  });
}

/**
 * Writes result.stages.supply and its failures / inconclusive entries.
 * `anchor` is { ledgerIndex, closeTimeMs } from the attestation transaction.
 */
export async function runSupplyStage({ result, trustRoots, record, witness, skipOnChainSupply, network, rpcUrl, ethRpcUrl, fetchImpl, anchor }) {
  if (skipOnChainSupply || trustRoots.tokens.length === 0) {
    skipSupply(result, skipOnChainSupply);
    return;
  }
  const cellsByCurrency = groupCells(result, trustRoots.tokens);
  const scopedCell = scopeToRecordCell(result, record, trustRoots.tokens, cellsByCurrency);
  const cellEntries = scopedCell !== null ? [[scopedCell, cellsByCurrency.get(scopedCell)]] : [...cellsByCurrency];
  const heights = anchorHeights({ anchor, ethRpcUrl, fetchImpl });
  const ctx = { witness, reserveAccounts: trustRoots.reserveAccounts, heights, network, rpcUrl, ethRpcUrl, fetchImpl };
  const cells = [];
  for (const [cellCurrency, cellTokens] of cellEntries) {
    try {
      const cell = await verifyCell(result, cellCurrency, cellTokens, ctx);
      if (cell) cells.push(cell);
    } catch (err) {
      cellError(result, cellCurrency, err);
    }
  }
  const anyCellFailed = result.failures.some((f) => f.stage === 'supply');
  const anyCellInconclusive = result.inconclusive.some((f) => f.stage === 'supply');
  result.stages.supply = {
    ok: anyCellFailed ? false : (anyCellInconclusive ? null : true),
    cellCount: cells.length,
    tokenCount: trustRoots.tokens.length,
    // non-null when the check was scoped to the cell the transaction's record names.
    verifiedCell: scopedCell,
    reportClass: record ? record.reportClass : null,
    atHeight: { closeTime: heights.closeTime, xrplLedgerIndex: heights.xrplLedgerIndex, ethBlock: heights.ethBlock },
    cells,
  };
}
