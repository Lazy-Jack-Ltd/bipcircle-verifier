# SEAL-V3 report, public verifier (6 Dec 2026)

Branch `coord/seal-v3` off c3f8d47. Version 0.8.0 in `package.json` and `CHANGELOG.md`. Not published, not pushed.

## What changed

- **Witness protocolVersion `v4`** (`witness.js`): same Merkle tree as v3 (`merkle.js` maps v4 to the RFC-6962 root; without this line v4 would have fallen back to the v1 root). Each seal entry must carry `signatures` = exactly `[{alg:"ES256",kid,sig},{alg:"ML-DSA-65",kid,sig}]`. `signatures` inside a v1-v3 witness is refused (never silently ignored). Unknown versions (v5, ...) are still refused.
- **Key list** (`keys.js`): new `fetchKeySet` returns P-256 keys and ML-DSA-65 AKP keys; `fetchJwks` still returns the P-256 map only. Unknown key types are skipped as before. AKP keys with the wrong length or another algorithm are skipped. A kid repeated anywhere is refused. In `index.js` every kid, P-256 or PQ, must match the pinned `kidPattern` (the deployment pin is unchanged).
- **Signature checks** (`sigverify.js`, the one crypto helper): ES256 as today; in v4 the ES256 entry must equal `publicKeyId` and `signature`; the ML-DSA entry kid must be in the pinned key list; signature length must be 3309; verified with `node:crypto` (`crypto.verify(null, bytes, key, sig)`). Both required: a good ES256 with a bad PQ is a FAIL.
- **Old Node**: the package supports Node 20+, ML-DSA needs 24.7+. There, ES256 and all structural and kid checks run and the PQ signature is reported `unchecked`: "present, not checked on this Node" (`stages.signatures.pq.unchecked`, a line in `renderHuman`). Not a failure, never counted as verified. Documented in the README.
- README stages 5 and 6 and CHANGELOG updated.

## Tests

`test/sealV3.test.js`, 17 tests. `npm test` through hq-board queue: 132 pass, 0 fail, 0 skipped on Node 24.9 (real ML-DSA). Covered: both signatures verify; tampered ML-DSA signature fails; tampered bytes fail; ES256 good but PQ from another key fails; PQ kid missing from the list fails; ES256 entry mismatch; wrong length; missing `signatures`; old Node path (forced with `mlDsaAvailable:false`) passes as unchecked and still fails a bad ES256; pre-v4 behaviour unchanged; report line; key set skips unknown types and refuses duplicate kids; witness accepts v4, refuses v5, bad or reordered or wrong-alg `signatures`, and `signatures` in a v3 witness; v4 Merkle root equals v3. The four tests that need a real ML-DSA key skip themselves on a Node below 24.7 (they did not skip here). No existing test, expected value or assertion was changed.

## Assumptions to confirm (BIPCircle owns the witness)

- The witness builder in BIPCircle stamps `protocolVersion: "v4"` when its seals are bank service v3 seals and copies each seal `signatures` array verbatim into the witness seal entry. I chose v4 because the gaps note says a required second signature needs a new witness protocolVersion; the name is mine, change it before release if BIPCircle prefers another.
- A witness mixing v2 and v3 seals is refused under v4 (every seal needs `signatures`), which prevents a PQ downgrade by stripping. A day that spans the bank service cutover would need a v3 witness (v2 seals) and a v4 witness, or the bank service must be cut over at a day boundary.
- The key list ML-DSA entry shape is `{kty:"AKP",alg:"ML-DSA-65",pub,use:"sig",kid}`, the same as the bank service now publishes.

## BIPCircle side still to do (not touched)

- `bankServiceSeal.js`: accept `version: "v3"`, verify ES256 and ML-DSA-65, bind each `signatures[].kid` to the key list, refuse unknown versions, keep the HMAC check.
- `bankServiceKeyCache.js`: accept `kty:"AKP"` / `ML-DSA-65` entries (today :106-110 skips anything not EC P-256), keep skipping other types. BIPCircle runs Node 20, which has no ML-DSA: needs Node 24.7+ or a vetted library.
- Witness builder: stamp v4 and carry `signatures`. Merkle leaf and the XRPL memo stay as they are (root only; no signature goes in a size capped place).

## Deploy order

1. Release this verifier 0.8.0 (needs Mark: publish and push are his).
2. BIPCircle accepts v3 and builds v4 witnesses (staging first).
3. Bank service: provision the PQ key, set `BANK_SERVICE_PQ_SIGNING_KEY_NAME` on sandbox, check the key list, then live. Rollback = unset the variable.

## FIX ROUND (Grok review, verdict FIX)

- **Finding 1, unchecked ML-DSA gave PASS**: `index.js` now pushes one `inconclusive` entry (`PQ_SIGNATURE_UNCHECKED`, stage signatures) when `stages.signatures.pq.unchecked > 0`, same path as `--skip-onchain`, so the verdict is INCONCLUSIVE. The seal level `pq: 'unchecked'` flag and the report line stay. A bad P-256 signature is still FAIL. `verify()` gained an optional `mlDsaAvailable` test seam (default: detect, not a CLI flag) so the old Node path can be tested on any Node. README (Node line and v4 section) and CHANGELOG say a PASS on v4 needs Node 24.7 or newer. Tests: new `sealV3.verdict.test.js` (v4 unchecked is INCONCLUSIVE with zero failures; bad P-256 plus unchecked is FAIL; genuine v4 is PASS on Node 24.7+). The two tests that locked the weak result were made stricter: the Node without ML-DSA seal test now also asserts the PQ flag is never verified and points to the verdict test; the report test now renders INCONCLUSIVE with the PQ_SIGNATURE_UNCHECKED line and asserts there is no `VERDICT: PASS`.
- **Finding 2, kid pins rejected the -pq key**: `tenants.json` kidPatterns are now `...cryptoKeys/tvvin-sandbox-signer(-pq)?/cryptoKeyVersions/\d+$` and `...tvvin-signer(-pq)?/...`, still anchored both ends. Tests use the shipped patterns read from the registry: a JWKS with the `tvvin-sandbox-signer-pq` key loads; an extra key `tvvin-sandbox-signer-evil` fails the whole list with JWKS_KID_PATTERN_MISMATCH; a table of near misses (`-evil`, `-pqx`, `-pq-pq`, prefixes, suffixes) is refused for both deployments; the two patterns do not overlap.
- **Finding 5, verifier mutants**: (a) two AKP keys, signature valid under A, kid set to B, expects FAIL (needs Node 24.7+, skips below); (b) a v4 body is hashed, a downgraded v3 body without `signatures` is served against that original hash, expects WITNESS_TAMPERED.
- Findings 3 and 4 and the bank side mutants are in the bank service report.
- Result: `npm test` 139 pass, 0 fail, 0 skipped (hq-board queue, Node 24.9). No test was deleted, skipped or weakened.
