/**
 * REQ-AUDEXP-006 and REQ-AUDEXP-015 (D-870): the published hash algorithm of each audit chain version gives the hashes BIPCircle's own chain
 * writer made. test/fixtures/auditChainCross.json holds a chain of every version written by that writer, an export of it and a signed
 * evidence pack; BIPCircle holds the same file and proves its writer still produces it, so a change on either side fails.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { entryHashes, digestHex, canonicalJsonText, rowsBindingText } from '../src/audit/hashSpec.js';

const FIXTURE = JSON.parse(readFileSync(new URL('./fixtures/auditChainCross.json', import.meta.url), 'utf8'));
const versionOf = (e) => {
  if (e.schemaVersion == null && e.hashAlgorithm == null) return 'v0';
  const base = `v${e.schemaVersion ?? 1}`;
  return e.hashAlgorithm === 'SHA-3-256' ? `${base} SHA-3-256` : base;
};

test('REQ-AUDEXP-006 D-870 the fixture chain holds every published chain version', () => {
  const seen = new Set(FIXTURE.chain.map(versionOf));
  assert.deepEqual([...seen].sort(), ['v0', 'v1', 'v2', 'v3', 'v3 SHA-3-256']);
});

test('REQ-AUDEXP-006 D-870 every entry of every version hashes to the hash the BIPCircle chain writer stored', () => {
  for (const row of FIXTURE.chain) {
    const ours = entryHashes(row, row.previousHash);
    const got = versionOf(row) === 'v0' ? ours.legacy : ours.modern;
    assert.equal(got, row.entryHash, `position ${row.sequence} (${versionOf(row)})`);
  }
});

test('REQ-AUDEXP-006 D-870 a hash algorithm that is null or unpublished is refused, never hashed as SHA-256', () => {
  const row = FIXTURE.chain.at(-1);
  assert.throws(() => entryHashes({ ...row, hashAlgorithm: null }, row.previousHash), /unknown hash algorithm/);
  assert.throws(() => entryHashes({ ...row, hashAlgorithm: 'MD5' }, row.previousHash), /unknown hash algorithm/);
});

test('REQ-AUDEXP-015 D-870 the rows digest of the export is the one BIPCircle signed into the head', () => {
  const { rows, signedHead } = FIXTURE.export;
  assert.equal(digestHex(signedHead.payload.rowsDigestAlgorithm, rowsBindingText(rows)), signedHead.payload.rowsDigest);
});

test('REQ-AUDEXP-006 D-870 the evidence pack canonical form gives the digest BIPCircle signed', () => {
  const { signedHead, ...body } = FIXTURE.evidencePack;
  assert.equal(digestHex(signedHead.payload.bodyDigestAlgorithm, canonicalJsonText(body)), signedHead.payload.bodyDigest);
});
