// Cross test with BIPCircle (BIP-PQC FIX ROUND): test/fixtures/sealV3Cross.json is byte for byte the same file as
// api/test/fixtures/sealV3Cross.json in BIPCircle. Both sides must give the same answer on every seal in it:
// the good seal passes (both signatures checked) and the seal whose canonicalInput names other bytes is refused.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';

import { verifySealSignatures, importMlDsaJwk, mlDsaSupported } from '../src/sigverify.js';

const FX = JSON.parse(readFileSync(new URL('./fixtures/sealV3Cross.json', import.meta.url), 'utf8'));
const needMlDsa = { skip: !mlDsaSupported() && 'node:crypto has no ML-DSA on this Node' };

const run = (seal) => verifySealSignatures({
  witnessSeals: [seal],
  jwksByKid: new Map([[FX.kidEc, crypto.createPublicKey({ key: FX.keys[FX.kidEc], format: 'jwk' })]]),
  pqKeysByKid: new Map([[FX.kidPq, importMlDsaJwk(FX.keys[FX.kidPq])]]),
  protocolVersion: 'v4',
}).results[0];

test('cross fixture: the good seal verifies with both signatures checked', needMlDsa, () => {
  const r = run(FX.good);
  assert.equal(r.ok, true);
  assert.equal(r.pq, 'verified');
});

test('cross fixture: a seal whose canonicalInput names other bytes is refused (BIPCircle refuses the same seal)', needMlDsa, () => {
  const r = run({ ...FX.good, canonicalInput: FX.swappedCanonicalInput.canonicalInputOverride });
  assert.equal(r.ok, false);
});
