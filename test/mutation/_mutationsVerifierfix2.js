// Mutation register for VERIFIERFIX2 (D-1044). One row per guard: the edit that removes or ignores it,
// and the test that must then fail on an assertion (a crash, hang or syntax error is not a kill). Applied by hand,
// one at a time, with the file restored byte for byte after each run; the results are in VERIFIERFIX2-REPORT.md.
// `edits` are exact, unique text replacements in `file`.
export const MUTATIONS = [
  // REQ-VFIX2-007 (B4) anchor transaction outcome
  { id: 'VFIX2-M01', req: 'REQ-VFIX2-007', file: 'src/xrpl.js', edits: [['if (tx.validated !== true) {', 'if (false) {']], killedBy: 'REQ-VFIX2-007 a transaction with validated: false is INCONCLUSIVE, never PASS' },
  { id: 'VFIX2-M02', req: 'REQ-VFIX2-007', file: 'src/xrpl.js', edits: [["if (typeof tx.hash !== 'string' || tx.hash.toUpperCase() !== txHash.toUpperCase()) {", 'if (false) {']], killedBy: 'REQ-VFIX2-007 an answer for another transaction hash is FAIL' },
  { id: 'VFIX2-M03', req: 'REQ-VFIX2-007', file: 'src/xrpl.js', edits: [["if (outcome !== 'tesSUCCESS') {", 'if (false) {']], killedBy: 'REQ-VFIX2-007 a validated transaction with result tecNO_PERMISSION is FAIL' },
  { id: 'VFIX2-M04', req: 'REQ-VFIX2-007', file: 'src/xrpl.js', edits: [['  checkAnchorOutcome(body.result, txHash);', '  try { checkAnchorOutcome(body.result, txHash); } catch { /* called but ignored */ }']], killedBy: 'REQ-VFIX2-007 a transaction with no validated field is INCONCLUSIVE, never PASS' },
  { id: 'VFIX2-M05', req: 'REQ-VFIX2-007', file: 'src/index.js', edits: [["result.verdict = unvalidated ? 'INCONCLUSIVE' : 'FAIL';", "result.verdict = 'FAIL';"]], killedBy: 'REQ-VFIX2-007 a transaction with validated: false is INCONCLUSIVE, never PASS' },

  // REQ-VFIX2-003 (B1) supply at the anchor height
  { id: 'VFIX2-M06', req: 'REQ-VFIX2-003', file: 'src/onchain.js', edits: [['params: [{ account: issuerAddress, ledger_index: ledgerIndex }],', "params: [{ account: issuerAddress, ledger_index: 'validated' }],"]], killedBy: "REQ-VFIX2-003 43023429 reads XRPL obligations at ledger 358903, never 'validated'" },
  { id: 'VFIX2-M07', req: 'REQ-VFIX2-003', file: 'src/onchain.js', edits: [['if (body.result.ledger_index !== ledgerIndex || body.result.validated !== true) {', 'if (false) {']], killedBy: 'REQ-VFIX2-003 an XRPL answer for another ledger than the one asked is INCONCLUSIVE, never PASS' },
  { id: 'VFIX2-M08', req: 'REQ-VFIX2-003', file: 'src/onchain.js', edits: [['throw heightUnavailable(`the XRPL node could not read', 'throw new Error(`the XRPL node could not read']], killedBy: 'REQ-VFIX2-003 an XRPL node that has not kept the anchor ledger makes the cell INCONCLUSIVE, never PASS' },
  { id: 'VFIX2-M09', req: 'REQ-VFIX2-003', file: 'src/onchain.js', edits: [['        blockTag,\n      ],', "        'latest',\n      ],"]], killedBy: 'REQ-VFIX2-003 43023429 reads totalSupply() at the last block at or before the close time' },
  { id: 'VFIX2-M10', req: 'REQ-VFIX2-003', file: 'src/onchain.js', edits: [['throw heightUnavailable(`the Ethereum node could not read', 'throw new Error(`the Ethereum node could not read']], killedBy: 'REQ-VFIX2-003 an Ethereum node without the historic state makes the cell INCONCLUSIVE, never PASS' },
  { id: 'VFIX2-M11', req: 'REQ-VFIX2-003', file: 'src/onchain.js', edits: [['if (!Number.isInteger(ledgerIndex) || ledgerIndex <= 0) {', 'if (false) {']], killedBy: 'REQ-VFIX2-003 a transaction with no ledger index cannot be read at height: INCONCLUSIVE' },
  { id: 'VFIX2-M12', req: 'REQ-VFIX2-003', file: 'src/supply/supplyStage.js', edits: [["if (err instanceof CellConfigError || err.code === 'SUPPLY_HEIGHT_UNAVAILABLE' || err.code === RESERVE_SEAL_OUTSIDE_ANCHOR_WINDOW) {", 'if (err instanceof CellConfigError || err.code === RESERVE_SEAL_OUTSIDE_ANCHOR_WINDOW) {']], killedBy: 'REQ-VFIX2-003 an XRPL node that has not kept the anchor ledger makes the cell INCONCLUSIVE, never PASS' },
  { id: 'VFIX2-M13', req: 'REQ-VFIX2-003', file: 'src/supply/ethBlockAtTime.js', edits: [['if (probe.time <= targetS) lo = probe; else hi = probe;', 'if (probe.time < targetS) lo = probe; else hi = probe;']], killedBy: 'REQ-VFIX2-003 a time equal to a block timestamp gives that block' },
  { id: 'VFIX2-M14', req: 'REQ-VFIX2-003', file: 'src/supply/ethBlockAtTime.js', edits: [["(tag !== 'latest' && `0x${number.toString(16)}` !== tag)", 'false']], killedBy: 'REQ-VFIX2-003 a node that answers a block with another number is refused' },
  { id: 'VFIX2-M15', req: 'REQ-VFIX2-003', file: 'src/supply/ethBlockAtTime.js', edits: [['if (head.time < targetS) throw', 'if (false) throw']], killedBy: 'REQ-VFIX2-003 a node whose head is older than the anchor cannot serve it' },
  { id: 'VFIX2-M16', req: 'REQ-VFIX2-003', file: 'src/supply/ethBlockAtTime.js', edits: [['if (steps >= maxSteps) throw', 'if (false) throw']], killedBy: 'REQ-VFIX2-003 the search stops at its step limit instead of guessing' },
  { id: 'VFIX2-M17', req: 'REQ-VFIX2-003', file: 'src/supply/ethBlockAtTime.js', edits: [['if (first.time > targetS) throw', 'if (false) throw']], killedBy: 'REQ-VFIX2-003 a time before the first block cannot be served' },
  { id: 'VFIX2-M40', req: 'REQ-VFIX2-003', file: 'src/report.js', edits: [['    if (s.atHeight) L.push(`    supply read at the anchor: ${describeHeight(s.atHeight)}`);\n', '']], killedBy: 'REQ-VFIX2-003 43023429 the report names the heights the supply was read at' },

  // REQ-VFIX2-001 (B2) witness date against the anchor close time
  { id: 'VFIX2-M18', req: 'REQ-VFIX2-001', file: 'src/anchor/anchorFreshness.js', edits: [['const ok = Number.isFinite(asOfMs) && distanceHours >= 0 && distanceHours <= windowHours;', 'const ok = true;']], killedBy: 'REQ-VFIX2-001 the same witness anchored 48 h 6 min after its date is INCONCLUSIVE (replay of an old witness)' },
  { id: 'VFIX2-M19', req: 'REQ-VFIX2-001', file: 'src/index.js', edits: [['checkAnchorFreshness(result, {', 'checkAnchorFreshness({ stages: {}, inconclusive: [] }, {']], killedBy: 'REQ-VFIX2-001 the same witness anchored 48 h 6 min after its date is INCONCLUSIVE (replay of an old witness)' },
  { id: 'VFIX2-M20', req: 'REQ-VFIX2-001', file: 'src/anchor/anchorFreshness.js', edits: [['if (!Number.isFinite(closeTimeMs)) {', 'if (!Number.isFinite(closeTimeMs)) { return; }\n  if (false) {']], killedBy: 'REQ-VFIX2-001 a transaction with no close time cannot be judged fresh: INCONCLUSIVE' },
  { id: 'VFIX2-M21', req: 'REQ-VFIX2-001', file: 'src/anchor/anchorFreshness.js', edits: [['const windowHours = POLICY.anchorFreshness.maxAsOfDistanceHours;', 'const windowHours = 72;']], killedBy: 'REQ-VFIX2-001 the same witness anchored 48 h 6 min after its date is INCONCLUSIVE (replay of an old witness)' },

  // REQ-VFIX2-002 (B2) signed times only
  { id: 'VFIX2-M22', req: 'REQ-VFIX2-002', file: 'src/seals/balanceSealGate.js', edits: [['const sealTs = signedTimeOf(payload);', "const sealTs = String(payload.asOf || seal.signedAt || '');"]], killedBy: 'REQ-VFIX2-002 a stale signed time cannot be refreshed by a new unsigned envelope signedAt' },
  { id: 'VFIX2-M23', req: 'REQ-VFIX2-002', file: 'src/onchain.js', edits: [['const asOf = signedTimeOf(payload);', "const asOf = String(payload.asOf || seal.signedAt || '');"]], killedBy: 'REQ-VFIX2-002 the latest read of one account is chosen by its signed time, not the envelope' },

  // REQ-VFIX2-004 (B5) signed tenant in every seal
  { id: 'VFIX2-M24', req: 'REQ-VFIX2-004', file: 'src/seals/sealTenant.js', edits: [['if (signed !== expectedTenantId) wrong.push', 'if (false) wrong.push']], killedBy: 'REQ-VFIX2-004 a seal signed for another tenant FAILs although the witness names this tenant' },
  { id: 'VFIX2-M25', req: 'REQ-VFIX2-004', file: 'src/index.js', edits: [['checkSealTenants(result, witness.seals', 'checkSealTenants({ stages: {}, failures: [] }, witness.seals']], killedBy: 'REQ-VFIX2-004 a seal for another tenant FAILs even when it is the only seal and would back the supply' },

  // REQ-VFIX2-005 (B3) no reserve evidence
  { id: 'VFIX2-M26', req: 'REQ-VFIX2-005', file: 'src/supply/supplyStage.js', edits: [['if (reserves.matchedSealCount === 0) {', 'if (false) {']], killedBy: 'REQ-VFIX2-005 zero supply and no GBP seal is INCONCLUSIVE, not PASS' },

  // REQ-VFIX2-006 (B6) pinned reserve accounts
  { id: 'VFIX2-M27', req: 'REQ-VFIX2-006', file: 'src/onchain.js', edits: [['if (pinnedKeys && !pinnedKeys.has(key)) {', 'if (false) {']], killedBy: 'REQ-VFIX2-006 an unpinned GBP account read that day does not count toward the reserve' },
  { id: 'VFIX2-M28', req: 'REQ-VFIX2-006', file: 'src/supply/supplyStage.js', edits: [['reserveAccounts: pinsForCell(ctx.reserveAccounts, cellCurrency),', 'reserveAccounts: (pinsForCell(ctx.reserveAccounts, cellCurrency), undefined),']], killedBy: 'REQ-VFIX2-006 an unpinned GBP account read that day does not count toward the reserve' },
  { id: 'VFIX2-M29', req: 'REQ-VFIX2-006', file: 'src/supply/supplyStage.js', edits: [['if (pins.length === 0) {', 'if (false) {']], killedBy: 'REQ-VFIX2-006 a tenant with no pinned reserve account for the cell is INCONCLUSIVE' },
  { id: 'VFIX2-M30', req: 'REQ-VFIX2-006', file: 'src/index.js', edits: [['      reserveAccounts: t.reserveAccounts,', '      reserveAccounts: undefined,']], killedBy: 'REQ-VFIX2-006 pinned accounts by bankAccountId: only the pinned account at one provider counts' },
  { id: 'VFIX2-M31', req: 'REQ-VFIX2-006', file: 'src/tenantRegistry.js', edits: [["if (seen.has(key)) throw bad('pins the same account twice');", "if (false) throw bad('pins the same account twice');"]], killedBy: 'REQ-VFIX2-006 the loader refuses the same account pinned twice' },
  { id: 'VFIX2-M32', req: 'REQ-VFIX2-006', file: 'src/tenantRegistry.js', edits: [['Object.keys(p).some((k) => !PIN_KEYS.has(k))', 'false']], killedBy: 'REQ-VFIX2-006 the loader refuses a pin with an unknown field' },
  { id: 'VFIX2-M33', req: 'REQ-VFIX2-006', file: 'src/tenantRegistry.js', edits: [['if (shapeByProvider.has(group) && shapeByProvider.get(group) !== shape) throw', 'if (false) throw']], killedBy: 'REQ-VFIX2-006 the loader refuses a provider pinned both with and without an account id' },
  { id: 'VFIX2-M34', req: 'REQ-VFIX2-006', file: 'src/tenantRegistry.js', edits: [["if (p.bankAccountId !== null && (typeof p.bankAccountId !== 'string' || p.bankAccountId.length === 0)) throw", 'if (false) throw']], killedBy: 'REQ-VFIX2-006 the loader refuses a pin with an empty account id' },

  // REQ-VFIX2-008 policy config validated at load
  { id: 'VFIX2-M35', req: 'REQ-VFIX2-008', file: 'src/config/policy.js', edits: [["if (!(key in schema.properties)) fail(path, `has an unknown key '${key}'`);", '/* unknown keys allowed */']], killedBy: 'REQ-VFIX2-008 the process stops at load on an unknown top level key' },
  { id: 'VFIX2-M36', req: 'REQ-VFIX2-008', file: 'src/config/policy.js', edits: [['if (schema.maximum !== undefined && value > schema.maximum)', 'if (false)']], killedBy: 'REQ-VFIX2-008 the process stops at load on a window of a year' },
  { id: 'VFIX2-M37', req: 'REQ-VFIX2-008', file: 'src/config/policy.js', edits: [['if (FORBIDDEN_KEYS.has(key)) fail', 'if (false) fail'], ['if (/"(__proto__|constructor|prototype)"\\s*:/.test(text)) fail', 'if (false) fail']], killedBy: 'REQ-VFIX2-008 the process stops at load on a __proto__ key' },
  { id: 'VFIX2-M38', req: 'REQ-VFIX2-008', file: 'src/config/policy.js', edits: [["deepFreeze(validatePolicy(readJson('verifierPolicy.json'), readJson('verifierPolicy.schema.json')))", "deepFreeze(readJson('verifierPolicy.json'))"]], killedBy: 'REQ-VFIX2-008 the process stops at load on a zero window' },
  { id: 'VFIX2-M39', req: 'REQ-VFIX2-008', file: 'src/config/policy.js', edits: [["if (!Object.hasOwn(value, key)) fail(path, `is missing '${key}'`);", '/* missing keys allowed */']], killedBy: 'REQ-VFIX2-008 the process stops at load on a missing window' },
];
