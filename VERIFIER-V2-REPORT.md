# VERIFIER-V2 report (G170)

STATUS: built, tested, committed on coord/verifier-v2 (not pushed, not published, not tagged). The release is the owner.

## What changed
- `src/sealVersion.js` (new): reads the canonical version from the SIGNED bytes of a seal. Absent or 1 is v1 (unchanged). 2 needs a non-empty string `bankAccountId` (SEAL_ACCOUNT_MISSING). Any other value, including "2", 3, null, is refused (SEAL_VERSION_UNKNOWN). An envelope `canonicalVersion` that disagrees with the signed bytes is refused (SEAL_VERSION_MISMATCH). A v1 seal for an account bound coin is refused (SEAL_V1_FOR_ACCOUNT_BOUND).
- `src/canonical.js`: `buildCanonicalInput` takes optional `canonicalVersion`. Absent or 1 gives the old bytes exactly. 2 requires `bankAccountId` and adds `canonicalVersion: 2`, matching the bank signer. Other values throw.
- `src/sigverify.js`: every seal is classified before the ECDSA check; a refused seal is not verified (so the run fails).
- `src/onchain.js` and `src/index.js`: the reserve sum applies the same classification and the registry `accountBound` rule per cell. index.js stays at its pinned size.
- Registry: new OPTIONAL per-token `accountBound` boolean (default false, no schema bump, non-boolean refused at load). Documented in `src/tenantRegistry.js` and `schemaNotes` in `src/tenants.json`. No pinned token sets it today.
- `CHANGELOG.md`: entry under Unreleased.
- No new runtime dependency.

## Tests
- `test/sealV2.test.js`, 25 tests. Seals come from the bank service signer vendored in `test/fixtures/vendored/bankServiceSealSigner.mjs` (VERSION note: coord/bs-acct commits 4a7b3a5 and 8a6e509; changes from the original listed in the file; the folder name keeps it out of the file size ratchet).
- Covered: v2 seal verifies and the rebuild equals the signed bytes; v1 seal verifies and rebuilds as today; swapped account fails; dropped account fails; dropped canonicalVersion fails; v2 with no, empty or non-string account refused; unknown versions refused; envelope mismatch refused both ways; account bound coin refuses v1 and accepts v2; end to end through verify().
- Controls: explicit canonicalVersion 1 verifies; v1 still PASSes when the coin is not account bound (flag absent or false).
- Full `hq-board queue -- npm test`: 157 tests, 157 pass, 0 fail (132 existing untouched, plus 25 new). `hq-board queue -- npm run lint` (node --check, as CI runs it): clean. No existing test was edited or weakened.

## Mutants (each applied by hand, run on sealV2.test.js through the queue, then reverted)
| Mutant | Result |
|---|---|
| M1 unknown version read as v1 | KILLED (3 tests) |
| M2 drop the v2 missing-account check | KILLED (3 tests) |
| M3 ignore accountBound in the classifier | KILLED (3 tests) |
| M4 canonical.js v2 rebuild omits canonicalVersion | KILLED (1 test) |
| M5 sigverify ignores the version error | KILLED (4 tests) |
| M6 index.js stops passing accountBound | KILLED (1 test, the end to end one) |
After reverting, the full suite was run green again.

## Notes for the owner
- A signed v1 canonical input that carries `bankAccountId` (the pre-account-binding multi-bank reference) is still accepted, because old attestations must keep verifying. The real signer never emits that shape now (it always adds canonicalVersion 2).
- The bank signer accepts a null or empty `bankAccountId` as v2; the verifier refuses it, as briefed.
- The web verifier `docs/index.html` was not touched.
- Before a coin is marked `accountBound: true` in `src/tenants.json`, BIPCircle must be reading named account seals for it; that registry edit is a separate PR plus release.
