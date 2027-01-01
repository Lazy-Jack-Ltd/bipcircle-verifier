# Changelog

All notable changes to `@lazyjackorg/bipcircle-verifier`.

> **Publishing state:** npm `latest` is **0.4.0** (0.7.0 was prepared but not published; 0.7.1 supersedes it). Versions **0.5.0** and **0.6.0**
> were developed, committed and tagged nowhere — they exist in git history but were
> never published, so no third party has ever run them. 0.7.0 is therefore the first
> release to carry the 0.5.0 and 0.6.0 work, and the notes for all three are below.

## [Unreleased] — to be released as 0.8.2 (not published)

- **Built, tested and released on Node 26.15.1** (`.nvmrc`, `config/nodeRuntime.json`). `engines` is unchanged (`>=20`).

- **Dual signature on a reserve attestation pack.** A pack with `signatureEnvelope` is checked in `src/attestationPack.js` and fails closed unless the envelope is `pq-dual-sign.v1`, the record is `reserve-attestation-pack`, both signatures verify over the same statement (classical `EC_SIGN_P256_SHA256` under the configured HSM key version, ML-DSA-65 under the composed `-pq` version, signature length checked with the seal verifier's one ML-DSA verify), and both public keys are present. A pack with no `signatureEnvelope` keeps the one digest signature check.

**Reserve and supply within one window (VERIFIERFIX3, D-1048).** From the hostile second review (Grok, review H findings 8 to 11).

- **One window (finding 9, REQ-VFIX3-002).** Every summed balance seal's signed time must lie between `reserveAtAnchor.maxSealBeforeCloseHours` (24) before and `reserveAtAnchor.maxSealAfterCloseSeconds` (120, XRPL close time rounding) after the anchor close time, where the supply is read; else `RESERVE_SEAL_OUTSIDE_ANCHOR_WINDOW` (INCONCLUSIVE). The witness `asOfDate` may no longer start after the anchor closed (`ANCHOR_ASOF_OUT_OF_WINDOW`). Before, two 48 hour windows let a reserve and the supply be about 96 hours apart and still PASS. New `src/seals/sealAnchorWindow.js`.
- **XRPL obligations answer (finding 8, REQ-VFIX3-001).** An absent `obligations` map is still 0, because that is what XRPL means by it ("Omitted if empty"); the real 9 December answers are such answers and `account_lines` at ledger 358903 shows the issuer had no trust lines. New: an answer about another account, an `obligations` that is not a map, or a non string amount is `SUPPLY_HEIGHT_UNAVAILABLE` (INCONCLUSIVE), never 0.
- **Endpoint must be signed (finding 11, REQ-VFIX3-004).** A balance seal whose signed bytes carry no `endpoint` is refused like a wrong one; before, the check ran only when the field was present. The seal checks moved to `src/seals/balanceSealGate.js`.
- **Public page (finding 10, REQ-VFIX3-003).** `docs/index.html` shows live supply as figures (no tick), says it is not a reserve verdict, no longer calls supply a treasury, and reads obligations by the same rule.

**The reserve is judged at the anchor (VERIFIERFIX2, D-1044).** Six findings of the 11 December independent check, each with a test that failed first on the real 9 December anchors or a fully shaped synthetic world.

- **Supply at the anchor height (B1, REQ-VFIX2-003).** XRPL obligations are read at the attestation transaction's own `ledger_index`, never `validated`; ERC-20 `totalSupply()` is read at the last Ethereum block whose timestamp is at or before the anchor's close time (`src/supply/ethBlockAtTime.js`, bounded by `ethBlockSearch.maxSteps`), never `latest`. A node that cannot serve that height, answers for another ledger, or answers from an unvalidated ledger gives `SUPPLY_HEIGHT_UNAVAILABLE` (INCONCLUSIVE). `--eth-rpc-url` must now hold the anchor block's state (an archive node for older anchors).
- **Witness date against the anchor close time (B2, REQ-VFIX2-001).** The witness `asOfDate` must be within `anchorFreshness.maxAsOfDistanceHours` (48) of the transaction's ledger close time, else `ANCHOR_ASOF_OUT_OF_WINDOW`; a transaction with no close time is `ANCHOR_CLOSE_TIME_MISSING`. Both INCONCLUSIVE.
- **Signed times only (B2, REQ-VFIX2-002).** Seal freshness and the latest-read choice use `asOf`, else `signedAt`, from inside the signed canonical bytes. The unsigned envelope `signedAt` is no longer read.
- **Signed tenant in every seal (B5, REQ-VFIX2-004).** Each seal's signed `tenantId` must equal the pinned `bipcircleTenantId`, else `SEAL_TENANT_MISMATCH` (FAIL). The unsigned witness `tenantId` is still checked as before.
- **No reserve evidence is never PASS (B3, REQ-VFIX2-005).** A cell with no balance seal from a pinned account adds `NO_RESERVE_EVIDENCE[<cell>]` (INCONCLUSIVE; still FAIL when the supply is above zero).
- **Pinned reserve accounts (B6, REQ-VFIX2-006).** `src/tenants.json` schema **v6**: `reserveAccounts[]` per tenant (`currency`, `provider`, `bankAccountId` or `null` for the provider's one unreferenced account). Only pinned accounts are summed; others are reported as `unpinnedSealCount`. A tenant with no pin for a cell is `RESERVE_ACCOUNTS_UNPINNED` (INCONCLUSIVE). The loader refuses unknown fields, duplicates and a provider pinned both with and without ids. `tvvin-sandbox` pins `starling-sandbox` GBP, the source of its real seals.
- **Validated, successful anchor (B4, REQ-VFIX2-007).** The transaction must be `validated: true` (else `XRPL_TX_NOT_VALIDATED`, INCONCLUSIVE), `meta.TransactionResult` `tesSUCCESS` (else `XRPL_TX_NOT_SUCCESS`, FAIL) and the hash asked for (else `XRPL_TX_HASH_MISMATCH`, FAIL).
- **Policy config (REQ-VFIX2-008).** `src/config/verifierPolicy.json` with a closed schema and a `.meta.json`, checked when the module loads; the literals 48 and `/v1/balance` left `index.js`.
- Stage 6 moved from `src/index.js` to `src/supply/supplyStage.js`; `index.js` fell from 645 to 380 lines and `test/registryIdentity.test.js` from 420 to 308 (its world moved to `test/support/`, a proven pure move). Both size pins are deleted and the ratchet constants lowered.
- `test/fixtures/realAnchors20261209.json` gains 31 real public answers recorded on 11 December (the at-height reads); its six earlier answers are byte for byte unchanged. New protocol notes: `PROTOCOL.md`.

**A disclosed reserve surplus (`over_reserved`) is now PASS with a note, not INCONCLUSIVE** (BIPCircle decisions D-183 and D-694, which 0.8.x did not implement).

- `over_reserved` PASSes only when this verifier's own figures show the named cell's signed reserves at or above its on-chain supply; the report says `OVER RESERVED by <amount>` under the verdict and the JSON result carries it in `notes[]`. Reserves below supply is FAIL (`PUBLISHED_SURPLUS_NOT_SEEN`), even inside a declared tolerance; a run that did not compare the cell is INCONCLUSIVE (`PUBLISHED_SURPLUS_UNCONFIRMED`).
- The status words and their classes are `src/publishedVerdicts.json`; `test/fixtures/verdictWordsCross.json` is the same file as in BIPCircle.
- First test against real artefacts: the two XRPL testnet anchors of 9 December 2026, their witness, key list and supply reads (`test/fixtures/realAnchors20261209.json`). Both are PASS.

**A second command, `bipcircle-verify-audit`: check a BIPCircle audit chain export or signed evidence pack offline.**

- New `src/audit/`: the published hash algorithm of every audit chain version (v0, v1, v2, v3; SHA-256 and SHA-3-256), the checks and the command line. Node 20 or later, no dependency, no network unless asked to fetch the published key over https, and the key is never taken from the file being checked.
- A rewritten, removed, reordered or tail removed entry, a forged head and a wrong key each fail with their own code. Rows the reader may not see are position and hashes only and still verify.
- The signed head carries a digest over every row, so rows standing before a hidden row cannot be rewritten and hashed again.
- A remediation marker that bridges a break is never accepted unless named with `--accept-marker`.
- New shared fixture `test/fixtures/auditChainCross.json`, made by BIPCircle's own writer and export builder.
- Nothing uncovered passes (AUDITEXPORT3, REQ-AUDEXP-016): a visible entry may carry only the fields its chain version hashes, so a rewritten `before`, `after`, `userEmail`, `userRole`, `ipAddress` or `walletDID` on a v0, v1 or v2 row is refused instead of passing; a hidden row is exactly `position`, `hidden`, `entryHash`, `previousHash` (an action name on it is refused); the file and its signed head carry nothing beside their parts. New codes `UNCOVERED_FIELD` and `UNKNOWN_SCHEMA_VERSION` (any `schemaVersion` but absent, `null`, 1, 2 or 3 fails closed). A row with no boolean `hidden` is `MALFORMED`.
- Which rows are hidden is bound, not only how many (REQ-AUDEXP-017): tests prove that moving the hidden mark to another row with the count kept, or sliding a hidden position, fails on the row digest.
- The key id is always pinned (REQ-AUDEXP-019): `--public-key` and `--fetch-public-key` now require `--key-id` (a usage error, exit 2, names the flag); with a key set, `--key-id` picks the key and the head must name it; a trusted key with no id matches no head. **Breaking for callers who passed a bare key without `--key-id`.**
- The shared fixture's v0, v1 and v2 rows now store the payload and identity those versions do not hash, as real rows do.

## [0.8.1] — 2026-12-07

**First release through npm staged publishing.** Same verifier as 0.8.0 (which was tagged but never published). The release workflow now stages the publish through the npm trusted publisher (GitHub OIDC, no stored npm token, provenance automatic); a maintainer approves each version on npmjs.com with 2FA before it becomes public. The trusted publisher is allowed stage publish only.

## [0.8.0] — 2026-12-06 (not published)

**Accepts the bank service v3 seal: ES256 plus a post quantum ML-DSA-65 signature, both required.**

- New witness `protocolVersion` **v4** (same RFC-6962 Merkle tree as v3). Every seal entry carries `signatures: [ES256, ML-DSA-65]`, each `{alg, kid, sig}` over the same `canonicalInput`. Both are required; an older verifier refuses v4 loudly (unsupported protocolVersion) instead of ignoring the second signature. `signatures` in a v1-v3 witness is refused.
- `src/keys.js`: reads `kty: "AKP"`, `alg: "ML-DSA-65"` key list entries (new `fetchKeySet`; `fetchJwks` still returns the P-256 map). Wrong length or other AKP algorithms are skipped like any unknown type; a kid repeated across entries is refused; every kid must match the pinned `kidPattern`.
- `src/sigverify.js`: the one signature helper. ML-DSA-65 is verified with `node:crypto` where it exists (Node 24.7+). On an older Node the PQ signature is reported as "present, not checked on this Node", ES256 and all structural checks still run, the human report says so, and the verdict is INCONCLUSIVE (never PASS) because a check did not run. A bad P-256 signature is still FAIL.
- `src/tenants.json`: both kidPatterns allow exactly the current key name and the `-pq` name (`tvvin-sandbox-signer(-pq)?`, `tvvin-signer(-pq)?`), anchored; any other key name still fails the whole key list.
- Each signature is bound to its kid: the ES256 entry must equal `publicKeyId` and `signature`; the ML-DSA kid must be a key the pinned deployment advertises.
- `src/canonical.js` (SEALSRC): `buildCanonicalInput` now applies the same `canonicalVersionFor` rule as the bank service and BIPCircle: a payload with an own `bankAccountId` (the C18B rule, which this verifier lacked) or `sourceConnectionId` is signed with `canonicalVersion: 2`; any other payload keeps its bytes. New `checkPaymentSealSource` rebuilds a payment payload (adding `sourceConnectionId` only when the request or anchor names one) and compares it with `seal.canonicalInput`. It fails closed: none named but `canonicalVersion` or a connection present; named but the seal is not v2/v3, `canonicalVersion` is not 2, the answer differs or lacks it, or the rebuilt bytes differ. `sourceConnectionId` is deliberately NOT in the reserve sum account reference list (payment seals are not reserve reads). New shared fixture `test/fixtures/sealPaymentSourceCross.json`.
- Order of release: this verifier first, then BIPCircle, then the bank service emits v3. See the bank service SEAL-V3-REPORT.md.

## [0.7.1] — 2026-09-30

**A tenant can be pinned to more than one bank-service deployment, and `tvvin-sandbox` now is.**

On 2026-09-27 BIPCircle staging moved `tvvin-sandbox` from the shared `bank-service-tvvin`
(signing key `tvvin-signer`) to its own `bank-service-tvvin-sandbox` (signing key
`tvvin-sandbox-signer`). 0.7.0 still pinned only the old deployment, so every attestation
signed after the move failed `MEMO_KID_MISMATCH`, even though it was genuine. Each
deployment's JWKS lists only its own key, so replacing the pin would have made every
attestation signed before the move fail instead.

- `src/tenants.json` schema **v5**: `bankServices[]`, one entry per deployment, each with its
  own `bankServiceUrl` and `kidPattern`. The single `bankServiceUrl` + `kidPattern` form is
  still read as a one-entry list; an entry using both forms is refused at load.
- A transaction is checked against the ONE deployment whose `kidPattern` matches the key
  Memo 5 names; the JWKS is fetched from that deployment only. With no key in Memo 5, every
  witness seal must name a key of the same pinned deployment. New failures:
  `REGISTRY_KID_AMBIGUOUS` (patterns overlap: a registry defect, never a guess) and
  `SEAL_KID_UNPINNED`.
- The loader refuses a list with a repeated URL, a non-https URL, or (with several
  deployments) an entry without a `kidPattern`.
- `tvvin-sandbox` pins both deployments, new first. Attestations from before and after the
  move both verify.
- The web verifier (`docs/index.html`) now names the pin `tvvin-sandbox` and reads the real
  publishing account `rL78qvWguiRiTjkwX4m8WfXaA84Te1ju2u`; it pinned the token issuer.
- Tests: `test/bankServices.test.js` (two deployments, two keys, each JWKS serving only its
  own). Mutation-checked: always picking the first deployment, dropping the seal-agreement
  check, restoring the old single pin, or accepting both forms each fails a test.

Staging note: attestations for the GBP cell currently publish `over_reserved` (bank reserves
above supply), so they verify as INCONCLUSIVE with every check passing, not PASS. That is the
producer's published verdict, not a verifier fault.

## [0.7.0] — 2026-09-20

**The registry conflated two on-chain identities, and every genuine attestation failed because of it.**

### Fixed — the publishing account is not the token issuer

`src/tenants.json` pinned the XRPL **token issuer** (`rD1ggC6…`) as the account a daily
attestation transaction must be signed by. The producer signs from a separate per-tenant
anchor wallet (`fund_tenants/{id}.xrplAttestationWallet.address`), which for the live
deployment is `rL78qv…`. Every attestation the platform has ever published therefore
failed the F2 account-binding check. The verifier was not verifying anything.

The field was also *named* for the confusion — `xrplIssuerAddress` — so the fix is a rename,
not just a value change:

- `xrplIssuerAddress` → **`xrplPublishingAccount`**. The old name is still read as a
  deprecated alias (silently dropping a third-party entry's F2 gate would be worse), but an
  entry setting **both** to different values is now **refused at load** rather than guessed.
- `src/tenants.json` carries a `THREE_SEPARATE_IDENTITIES` block spelling out that the
  publishing account (signs, issues nothing), `tokens[].issuer` (issues, signs nothing) and
  `tokens[].contract` (an EVM address, neither) are three values with three roles.

### Changed — the pinned tenant is now `tvvin-sandbox`

- **BREAKING:** the `tvvin` pin is **removed**, not repaired. It named the `(default)`-database
  deployment but had been repointed to staging's ETH token while keeping the token issuer as
  its publishing account, so it could verify a transaction from neither deployment. A pin name
  mapping to trust roots that verify nothing reads as coverage and is worse than no pin.
  `--tenant tvvin` now reports `UNKNOWN_TENANT` with an upgrade hint.
- Added **`tvvin-sandbox`** — the deployment that actually publishes (staging.bipcircle.com →
  `bipcircle-api-test` → `bipcircle-staging`), with the correct publishing account, both GBP-cell
  tokens, and the shared bank-service URL and kid pattern.
- Transactions from the other deployment's anchor wallet (`rat8Bjs…`, e.g. `7753CF92…`) **FAIL**
  the account check under this registry. That is correct: they are not `tvvin-sandbox`
  attestations, and they are not made to pass.

### Added — `bipcircleTenantId`, enforced against the witness

`tenantId` in the registry is the **pin name** (what a user types after `--tenant`); the new
`bipcircleTenantId` is the BIPCircle platform tenant id. They are separate fields even when the
strings match, so the public CLI surface and the platform's internal naming can move
independently.

It is load-bearing, not documentation: **the witness file's `tenantId` must equal it**
(`WITNESS_TENANT_MISMATCH` → FAIL). Memo 5 carries no tenant identifier, and there is exactly
one bank-service and one signing key today, so the kid pattern cannot tell two deployments
apart. Without this check, one deployment's reserve evidence could back another's transaction.

### Fixed — a check that could not RUN no longer reports as a reserve failure

A verifier that says FAIL for "you forgot a flag" teaches people to ignore FAIL. Two cases that
reported as supply-stage failures are now `INCONCLUSIVE` (still never PASS, still a non-zero
exit, but honestly attributed):

- **`ETH_RPC_URL_NOT_SUPPLIED`** — an EVM token with no `--eth-rpc-url`. Previously surfaced as
  `RESERVE_SHORTFALL`-adjacent noise in the failures list.
- **`XRPL_SUPPLY_PRECISION_UNPINNED`** — the ledger reports more fractional digits than the
  registry pins for an XRPL token. This was live: TVV was pinned at `decimals: 0` against real
  obligations of `2191947.52`, so the first real run would have reported a raw
  `decimalStringToMinorUnits` error as a reserve verdict. TVV is now pinned at `6`, and the
  registry documents `decimals` as a precision ceiling rather than a display preference.
- A pinned entry with **no** publishing account now reports `REGISTRY_ENTRY_INCOMPLETE` (a defect
  in this file) instead of rejecting every transaction with `XRPL_ACCOUNT_MISMATCH` — blaming the
  transaction for a hole in the registry.

### Added — a published drift verdict is headlined

`out_of_tolerance` and `partial_drift` already produced a `FAIL`. The rendered report now says so
on the verdict line: *"the issuer's own anchored record declares 'out_of_tolerance' — this
transaction is evidence of a DETECTED RESERVE DISCREPANCY, not of backing … (that is a published
attestation of drift, not a verifier malfunction)"*. The independent reserve comparison still runs;
the disclosure never short-circuits it.

### Internal

- `tenantRegistry.js` — the real loader and the test helper `_setForTests` now share **one**
  `normaliseTenant`. They previously carried separate copies, so a fixture could be accepted in a
  shape the shipped loader would reject.
- `test/registryIdentity.test.js` — 20 tests pinning the identity separation itself, not just the
  corrected values: a transaction signed by the token issuer is still rejected, the shipped
  registry's publishing account is asserted to differ from every issuer and contract, the witness
  binding follows `bipcircleTenantId` rather than the pin name, and no XRPL token may be pinned
  below 2 decimal places.

### Verified against real artefacts

Not only fixtures: the full chain was re-derived against the live published witness
`https://storage.googleapis.com/bipcircle-verifier-witnesses-testnet/tvvin/2026-05-25.json`, the
live bank-service JWKS, real ECDSA verification of both seals, the real Merkle root, a real Sepolia
`totalSupply()` (983,055 TVETH) and real XRPL `gateway_balances` (2,191,947.52 TVV) against a real
£0.00 sealed bank reserve — a correctly reported £3,175,002.52 shortfall.

---

## [0.6.0] — 2026-07-29 *(never published to npm)*

**BREAKING:** the verdict is bound to the currency cell the transaction attests.

- **Memo 1 is consumed.** `src/xrpl.js` always extracted the canonical `treasury-attestation-v1`
  record; nothing read it. Before 0.6.0 a GBP-cell tx and an EUR-cell tx returned **byte-identical**
  results, both driven by whichever cell `tenants.json` listed first. The supply stage and verdict
  are now scoped to the cell the record names (`stages.supply.verifiedCell`, `stages.record`).
- Producer/registry disagreement about a token's cell is a loud `CELL_BINDING_MISMATCH` FAIL,
  never a silent re-scope.
- A **published verdict** other than `balanced` is surfaced: drift (`out_of_tolerance`,
  `partial_drift`) → FAIL; incomplete coverage (`partial_balanced`, `provider_unavailable`) →
  INCONCLUSIVE.
- Canonical record versions v1 and v2 both parse. A v1 record's `bank`/`delta` are the literal
  `'null'` (a producer defect affecting every record anchored 2026-05-23…2026-07-29); `null` means
  "never committed" and is never coerced to `0`.
- `combined` cross-chain rows are labelled and verified as the whole cell.
- The record's claimed figures are **never** inputs to the PASS/FAIL comparison.

## [0.5.0] — 2026-07-29 *(never published to npm)*

**BREAKING:** each currency cell is verified against its own reserves.

- The issuer is a protected cell company: cells are legally segregated and never net. Pre-0.5.0
  summed all tokens' supplies into one pot against one currency's reserves, so a EUR surplus could
  silently cover a GBP shortfall.
- Introduced `reserveCurrency` per token (registry schema v3) and the `INCONCLUSIVE` verdict — a
  check that did not run is never reported as one that passed.
- Fixed a `RangeError` (negative BigInt exponent) when a cell's first token had fewer decimals than
  a sibling.

## [0.4.0] — 2026-07-07 *(npm `latest`)*

- `POR-RESERVE-DOUBLECOUNT-01` — dedup balance seals per account; filter to the reserves currency.
- `POR-MERKLE-V1-MALLEABLE-02` — RFC-6962 domain-separated Merkle root for v2 witnesses, dispatched
  on the witness's declared `protocolVersion`; published v1 witnesses still verify.
- `POR-SEAL-FRESHNESS-01` — gate summed seals to the witness date and the `/v1/balance` endpoint,
  closing attest-then-drain-then-replay.

## [0.3.x] — 2026-06-16

- Hosted browser verifier under `docs/`; formatted treasury balances and XRPL account links.

## [0.1.x] — 2026-05-24

- Initial open-source verifier for public-reserve-verifier protocol v1; pinned tenant registry
  closing audit findings F1 (user-supplied bank-service URL) and F2 (attestation accepted from any
  account).
