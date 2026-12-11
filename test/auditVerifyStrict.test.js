/**
 * AUDITEXPORT3: the review findings on bipcircle-verify-audit, over the export BIPCircle's own builders made (test/fixtures/auditChainCross.json,
 * whose chain stores, on its v0, v1 and v2 rows, a payload and an identity those versions do not hash, as real rows do).
 *
 * REQ-AUDEXP-016 (D-870) only what a hash or the signature covers may be in the file: a visible entry carries only the fields its schemaVersion
 *                  hashes, a hidden row is exactly position, hidden, entryHash and previousHash, and the file and the signed head carry
 *                  nothing beside their parts. An unknown schemaVersion fails closed.
 * REQ-AUDEXP-017 (D-868, D-870) the signed head binds which rows are hidden and where they stand, not only how many.
 * REQ-AUDEXP-019 (D-870) the key id is pinned on every key source.
 */
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { run } from '../src/audit/verifyAuditExport.js';
import { verifyChainExport } from '../src/audit/verifyCore.js';
import { canonicalize, digestHex, entryHashes, rowsBindingText } from '../src/audit/hashSpec.js';

const FIXTURE = JSON.parse(readFileSync(new URL('./fixtures/auditChainCross.json', import.meta.url), 'utf8'));
const KEY_ID = FIXTURE.export.signedHead.payload.keyId;
const UNHASHED_BEFORE_V3 = ['before', 'after', 'userEmail', 'userRole', 'ipAddress', 'walletDID'];
const VERSION_NAMES = ['v0', 'v0', 'v1', 'v2']; // positions 1 to 4 of the fixture chain

const scratch = mkdtempSync(join(tmpdir(), 'verify-audit-strict-'));
after(() => rmSync(scratch, { recursive: true, force: true }));
let written = 0;
const file = (content) => {
  const path = join(scratch, `f${(written += 1)}`);
  writeFileSync(path, typeof content === 'string' ? content : JSON.stringify(content));
  return path;
};
const clone = (v) => JSON.parse(JSON.stringify(v));
const publishedPem = file(FIXTURE.publicKeyPem);
const jwks = (kid) => file({ keys: [{ ...crypto.createPublicKey(FIXTURE.publicKeyPem).export({ format: 'jwk' }), kid }] });
const verify = async (doc, keyArgs = ['--public-key', publishedPem, '--key-id', KEY_ID]) => (await run(['--export', file(doc), ...keyArgs])).result;

/**
 * The real content of a v3 chain row as a caller who reads every row receives it: the stored row without what the store adds (the test then
 * proves it gives the row's hash).
 */
function shownEntryOf(position) {
  const { fundTenantId, userAgent, createdAt, previousHash, entryHash, ...entry } = FIXTURE.chain.find((r) => r.sequence === position); // eslint-disable-line no-unused-vars
  return entry;
}

test('REQ-AUDEXP-016 D-870 control: the fixture chain stores unhashed fields on its v0, v1 and v2 rows, and the export as built verifies', async () => {
  for (const row of FIXTURE.chain.slice(0, 4)) for (const f of UNHASHED_BEFORE_V3) assert.ok(f in row, `position ${row.sequence} stores ${f}`);
  for (const row of FIXTURE.export.rows.slice(0, 4)) for (const f of UNHASHED_BEFORE_V3) assert.ok(!(f in row.entry), `the export of position ${row.position} carries ${f}`);
  assert.equal((await verify(FIXTURE.export)).verdict, 'PASS');
});

test('REQ-AUDEXP-016 D-870 an unhashed field put on a v0, v1 or v2 entry is refused, not passed: a rewritten payload or identity there could say anything', async () => {
  for (const i of [0, 1, 2, 3]) {
    for (const field of UNHASHED_BEFORE_V3) {
      const doc = clone(FIXTURE.export);
      doc.rows[i].entry[field] = { rewritten: field };
      const out = await verify(doc);
      assert.equal(out.code, 'UNCOVERED_FIELD', `${field} on the ${VERSION_NAMES[i]} row: ${JSON.stringify(out)}`);
      assert.equal(out.position, i + 1);
    }
  }
  const v2 = clone(FIXTURE.export);
  v2.rows[3].entry.stamp = 'any other key';
  assert.equal((await verify(v2)).code, 'UNCOVERED_FIELD', 'any key outside the list');
});

test('REQ-AUDEXP-016 D-868 D-870 a hidden row is exactly position, hidden and two hashes: an action name or an entry on it is refused', async () => {
  const hiddenIndex = FIXTURE.export.rows.findIndex((r) => r.hidden);
  for (const [key, value] of [['action', 'MLRO_CASE_DECIDED'], ['entry', { action: 'MLRO_CASE_DECIDED' }], ['resourceType', 'mlro_cases']]) {
    const doc = clone(FIXTURE.export);
    doc.rows[hiddenIndex][key] = value;
    const out = await verify(doc);
    assert.equal(out.code, 'UNCOVERED_FIELD', `${key}: ${JSON.stringify(out)}`);
    assert.equal(out.position, doc.rows[hiddenIndex].position);
  }
});

test('REQ-AUDEXP-016 D-870 an extra key on a visible row, the file or beside the signed head is refused; a row with no hidden mark is malformed', async () => {
  const cases = [
    [(d) => { d.rows[5].note = 'not covered'; }, 'UNCOVERED_FIELD'],
    [(d) => { d.note = 'position 8 is a SAR'; }, 'UNCOVERED_FIELD'],
    [(d) => { d.signedHead.note = 'not signed'; }, 'UNCOVERED_FIELD'],
    [(d) => { delete d.rows[5].hidden; }, 'MALFORMED'],
    [(d) => { d.rows[5].hidden = 'no'; }, 'MALFORMED'],
  ];
  for (const [mutate, code] of cases) {
    const doc = clone(FIXTURE.export);
    mutate(doc);
    assert.equal((await verify(doc)).code, code, mutate.toString());
  }
});

test('REQ-AUDEXP-016 D-870 an unknown schemaVersion fails closed, even where the v1 hash would not see it', async () => {
  for (const schemaVersion of [4, '3', 0, true]) {
    const doc = clone(FIXTURE.export);
    doc.rows[2].entry.schemaVersion = schemaVersion; // a v1 row: its hash does not read schemaVersion
    const out = await verify(doc);
    assert.equal(out.code, 'UNKNOWN_SCHEMA_VERSION', `${JSON.stringify(schemaVersion)}: ${JSON.stringify(out)}`);
    assert.equal(out.position, 3);
  }
  const one = clone(FIXTURE.export);
  one.rows[2].entry.schemaVersion = 1;
  assert.equal((await verify(one)).verdict, 'PASS', 'control: 1 is v1 and is covered');
});

test('REQ-AUDEXP-017 D-868 D-870 the hidden mark moved to another row, the hidden count kept, fails on the row digest', async () => {
  const doc = clone(FIXTURE.export);
  const from = doc.rows.findIndex((r) => r.hidden);
  const to = from - 2;
  assert.equal(doc.rows[to].hidden, false, 'control: the target row is visible');
  doc.rows[from] = { ...doc.rows[from], hidden: false, entry: shownEntryOf(doc.rows[from].position) };
  assert.equal(entryHashes(doc.rows[from].entry, doc.rows[from].previousHash).modern, doc.rows[from].entryHash, 'control: the real content gives the hidden hash');
  const { position, entryHash, previousHash } = doc.rows[to];
  doc.rows[to] = { position, hidden: true, entryHash, previousHash };
  assert.equal(doc.rows.filter((r) => r.hidden).length, doc.signedHead.payload.hiddenCount, 'control: the count is kept');
  const out = await verify(doc);
  assert.equal(out.code, 'HEAD_MISMATCH', JSON.stringify(out));
  assert.match(out.reason, /rowsDigest/);
});

test('REQ-AUDEXP-017 D-870 a hidden position slid onto a neighbour, or into a gap between them, fails on the row digest', async () => {
  const hiddenIndex = FIXTURE.export.rows.findIndex((r) => r.hidden);
  const at = FIXTURE.export.rows[hiddenIndex].position;
  for (const slid of [at - 1, at + 1]) {
    const doc = clone(FIXTURE.export);
    doc.rows[hiddenIndex].position = slid;
    const out = await verify(doc);
    assert.equal(out.code, 'HEAD_MISMATCH', `slid to ${slid}: ${JSON.stringify(out)}`);
    assert.match(out.reason, /rowsDigest/);
  }
  const { doc, keyArgs } = gappedSigned();
  assert.equal((await verify(doc, keyArgs)).verdict, 'PASS', 'control: the gapped range as signed verifies');
  const slid = clone(doc);
  slid.rows[2].position = 7; // into the gap between 5's neighbours 2 and 9
  const out = await verify(slid, keyArgs);
  assert.equal(out.code, 'HEAD_MISMATCH', JSON.stringify(out));
  assert.match(out.reason, /rowsDigest/);
});

test('REQ-AUDEXP-017 D-868 D-870 over a range this test signs itself, moving the hidden mark (count kept) fails: the binding text holds each row\'s mark', async () => {
  const { doc, keyArgs, entries } = gappedSigned();
  const moved = clone(doc);
  moved.rows[2] = { ...moved.rows[2], hidden: false, entry: entries[2] }; // the hidden row's real content put back
  const { position, entryHash, previousHash } = moved.rows[1];
  moved.rows[1] = { position, hidden: true, entryHash, previousHash }; // and the row before it hidden instead
  const out = await verify(moved, keyArgs);
  assert.equal(out.code, 'HEAD_MISMATCH', JSON.stringify(out));
  assert.match(out.reason, /rowsDigest/);
});

/**
 * A range with a gap (rows 1, 2, a hidden row at 5, row 9) and a head this test signs with its own key through the published rowsBindingText,
 * so a change to that binding changes both sides and only the binding's content decides the answer.
 */
function gappedSigned() {
  const key = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const entries = [1, 2, 5, 9].map((sequence) => ({ sequence, tenantId: 't', hashAlgorithm: 'SHA-256', action: 'A', timestamp: sequence }));
  const rows = [];
  for (const e of entries) {
    const previousHash = rows.length ? rows.at(-1).entryHash : '0';
    rows.push({ position: e.sequence, hidden: false, previousHash, entryHash: entryHashes(e, previousHash).modern, entry: e });
  }
  const { entry: dropped, ...hiddenRow } = rows[2]; // eslint-disable-line no-unused-vars
  rows[2] = { ...hiddenRow, hidden: true };
  const payload = {
    kind: 'audit_chain_head', format: 'bipcircle-audit-chain-export', formatVersion: 1, tenantId: 't', firstPosition: 1, lastPosition: 9,
    rowCount: 4, hiddenCount: 1, anchorPreviousHash: '0', headHash: rows[3].entryHash, rowsDigestAlgorithm: 'SHA-256',
    rowsDigest: digestHex('SHA-256', rowsBindingText(rows)), signAlgorithm: 'EC_SIGN_P256_SHA256', keyId: 'k', publicKeyJwk: key.publicKey.export({ format: 'jwk' }),
  };
  const signature = crypto.sign('sha256', Buffer.from(JSON.stringify(canonicalize(payload))), { key: key.privateKey, dsaEncoding: 'der' }).toString('base64');
  const doc = { format: payload.format, formatVersion: 1, tenantId: 't', rows, signedHead: { payload, signature } };
  const keyArgs = ['--public-key', file(key.publicKey.export({ type: 'spki', format: 'pem' })), '--key-id', 'k'];
  return { doc, keyArgs, entries };
}

test('REQ-AUDEXP-019 D-870 a bare public key with no --key-id is a usage error naming the flag, on a file and a URL, and nothing is fetched', async () => {
  const path = file(FIXTURE.export);
  const asked = [];
  const fetchImpl = async (url) => { asked.push(url); return { ok: true, status: 200, text: async () => FIXTURE.publicKeyPem }; };
  for (const keyArgs of [['--public-key', publishedPem], ['--fetch-public-key', 'https://storage.googleapis.com/witnesses/audit-chain-signer/v1.pem'], ['--public-key', publishedPem, '--key-id', '']]) {
    const out = await run(['--export', path, ...keyArgs], { fetchImpl });
    assert.equal(out.exit, 2, `${keyArgs.join(' ')}: ${JSON.stringify(out.result)}`);
    assert.match(out.result.reason, /--key-id/);
  }
  assert.equal(asked.length, 0);
  const evidence = await run(['--evidence', file(FIXTURE.evidencePack), '--public-key', publishedPem], { fetchImpl });
  assert.equal(evidence.exit, 2, 'the evidence pack too');
});

test('REQ-AUDEXP-019 D-870 the head key id is held to the trusted id on every source: a key set asked for another id fails, a trusted key with no id matches nothing', async () => {
  assert.notEqual((await verify(FIXTURE.export, ['--jwks', jwks(KEY_ID), '--key-id', 'another-version'])).verdict, 'PASS', 'a key set held to another id');
  assert.equal((await verify(FIXTURE.export, ['--jwks', jwks('another-version'), '--key-id', 'another-version'])).code, 'WRONG_KEY', 'the right key under another id');
  assert.equal((await verify(FIXTURE.export, ['--jwks', jwks(KEY_ID), '--key-id', KEY_ID])).verdict, 'PASS', 'control: the key set with the right id');
  assert.equal((await verify(FIXTURE.export, ['--jwks', jwks(KEY_ID)])).verdict, 'PASS', 'control: the key set looked up by the head id');
  const key = crypto.createPublicKey(FIXTURE.publicKeyPem);
  for (const keyId of [null, undefined, '']) {
    assert.throws(() => verifyChainExport(clone(FIXTURE.export), { key, keyId, label: 'a test key' }), (err) => err.code === 'WRONG_KEY', `keyId ${keyId}`);
  }
  assert.equal(verifyChainExport(clone(FIXTURE.export), { key, keyId: KEY_ID, label: 'a test key' }).rows, FIXTURE.export.rows.length, 'control');
});
