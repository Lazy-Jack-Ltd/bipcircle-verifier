# VERIFIER-V2 report (G170)

STATUS: fix round 1 built, tested and committed on coord/verifier-v2 (not pushed, not published, not tagged). The release is the owner.

## What changed
- `src/sealVersion.js`: reads the canonical version from the SIGNED bytes of a seal. Absent or 1 is v1 (unchanged). 2 needs a non-empty string `bankAccountId` (SEAL_ACCOUNT_MISSING). Any other value, including "2", 3, null, is refused (SEAL_VERSION_UNKNOWN). An envelope `canonicalVersion` that disagrees with the signed bytes is refused (SEAL_VERSION_MISMATCH). A v1 seal for an account bound coin is refused (SEAL_V1_FOR_ACCOUNT_BOUND), including a version 1 input that still carries `bankAccountId`. Naming an account does not make the seal version 2.
- `src/canonical.js`: `buildCanonicalInput` takes optional `canonicalVersion`. Absent or 1 gives the old bytes exactly. 2 requires `bankAccountId` and adds `canonicalVersion: 2`, matching the bank signer. Other values throw.
- `src/sigverify.js`: every seal is classified before the ECDSA check; a refused seal is not verified (so the run fails). The signature stage does not see `accountBound`.
- `src/onchain.js`: unknown versions, a v2 seal with no account, and an envelope mismatch are refused for every balance seal. The account-bound refusal runs only after the non-balance skip and the currency filter, so a version 1 seal for another currency does not fail this cell. `src/index.js` still passes `accountBound` for the cell being summed and stays at its pinned size.
- Registry: OPTIONAL per-token `accountBound` boolean (default false, no schema bump, non-boolean refused at load). Documented in `src/tenantRegistry.js` and `schemaNotes` in `src/tenants.json`. No pinned token sets it today.
- `CHANGELOG.md`: Unreleased entry corrected. The account-bound check is not described as running in the signature stage.
- No new runtime dependency. No existing test was edited or weakened.

## Tests
- `test/sealV2.test.js`, 30 tests. Seals come from the bank service signer vendored in `test/fixtures/vendored/bankServiceSealSigner.mjs` (VERSION note: coord/bs-acct commits 4a7b3a5 and 8a6e509; changes from the original listed in the file; the folder name keeps it out of the file size ratchet).
- Covered: v2 seal verifies and the rebuild equals the signed bytes; v1 seal verifies and rebuilds as today; swapped account fails; dropped account fails; dropped canonicalVersion fails; v2 with no, empty or non-string account refused; unknown versions refused; envelope mismatch refused both ways; account bound coin refuses v1 and accepts v2; end to end through verify().
- Fix round 1: a v2 GBP seal plus a v1 EUR seal, summed for GBP with `accountBound: true`, counts the GBP seal only (matchedSealCount 1, 100000 minor units). The GBP seal alone with `accountBound: true` sums to 100000. A version 1 canonical input that still carries `bankAccountId` is refused by classify, by the sum, and by verify() when the coin is account bound.
- Controls: explicit canonicalVersion 1 verifies; v1 still PASSes when the coin is not account bound (flag absent or false); the same GBP+EUR pair with the flag off counts the GBP seal only; the EUR cell, not account bound, still sums its own v1 seal; the version 1 seal that carries `bankAccountId` still PASSes through verify() when the flag is off. Unknown versions and a v2 seal with no account are still refused in the sum even when they belong to another currency.
- Full `hq-board queue -- npm test`: 162 tests, 162 pass, 0 fail (132 existing untouched, plus 30 in sealV2.test.js). Old v1 fixtures (per-cell, canonical pin, record binding, end to end) still pass in that suite.
- `hq-board queue -- npm run lint` (`node --check` on the src and bin scripts, the CI step): exit 0.

## Mutants (each applied by hand, run on sealV2.test.js through the queue, then reverted)
| Mutant | Result |
|---|---|
| M1 unknown version read as v1 | KILLED (3 tests) — previous commit, not re-applied this round |
| M2 drop the v2 missing-account check | KILLED (3 tests) — previous commit, not re-applied this round |
| M3 ignore accountBound in the classifier | KILLED (3 tests) — previous commit, not re-applied this round |
| M4 canonical.js v2 rebuild omits canonicalVersion | KILLED (1 test) — previous commit, not re-applied this round |
| M5 sigverify ignores the version error | KILLED (4 tests) — previous commit, not re-applied this round |
| M6 index.js stops passing accountBound | KILLED (1 test, the end to end one) — previous commit, not re-applied this round |
| M7 accountBound classified before the currency filter | KILLED (1 test). The other 29 in sealV2.test.js still passed. The failure is SEAL_V1_FOR_ACCOUNT_BOUND thrown on the other currency seal. |
| M8 classifier throws SEAL_V1_FOR_ACCOUNT_BOUND only when bankAccountId is missing | KILLED (3 tests: classify, the sum, and verify()). verify() returned PASS under the mutant. The other 27 in sealV2.test.js still passed, including the v1 seal that names no account. |

## Notes for the owner
- A signed v1 canonical input that carries `bankAccountId` (the pre-account-binding multi-bank reference) still verifies when the coin is not account bound, so old attestations keep verifying. When the coin is account bound that shape is refused: carrying an account id does not make a version 1 seal into version 2. The real signer never emits that shape now (it always adds canonicalVersion 2 when the account id is present).
- A version 1 seal for another currency in the same witness is judged by its own cell. It does not fail an account-bound cell of a different currency.
- The bank signer accepts a null or empty `bankAccountId` as v2; the verifier refuses it, as briefed.
- The web verifier `docs/index.html` was not touched.
- Before a coin is marked `accountBound: true` in `src/tenants.json`, BIPCircle must be reading named account seals for it; that registry edit is a separate PR plus release.
