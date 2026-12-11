/**
 * bipcircle-verify-audit over an export and an evidence pack BIPCircle's own builders made (test/fixtures/auditChainCross.json).
 *
 * REQ-AUDEXP-007 (D-870) a clean export verifies; a rewritten, removed, reordered or tail removed entry, a forged head and a wrong key each
 *                  fail with their own named break.
 * REQ-AUDEXP-002 (D-868, D-869) a row shown only as position and hashes still verifies.
 * REQ-AUDEXP-009 (D-870) a signed evidence pack verifies and a changed body fails.
 * REQ-AUDEXP-015 (D-870) rows before a hidden row cannot be rewritten and hashed again: the head signs a digest over every row.
 */
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { run } from '../src/audit/verifyAuditExport.js';
import { canonicalize, digestHex, entryHashes, rowsBindingText } from '../src/audit/hashSpec.js';

const FIXTURE = JSON.parse(readFileSync(new URL('./fixtures/auditChainCross.json', import.meta.url), 'utf8'));
const BIN = fileURLToPath(new URL('../bin/bipcircle-verify-audit.js', import.meta.url));
const KEY_ID = FIXTURE.export.signedHead.payload.keyId;

const scratch = mkdtempSync(join(tmpdir(), 'verify-audit-'));
after(() => rmSync(scratch, { recursive: true, force: true }));
let written = 0;
const file = (content) => {
  const path = join(scratch, `f${(written += 1)}`);
  writeFileSync(path, typeof content === 'string' ? content : JSON.stringify(content));
  return path;
};
const clone = (v) => JSON.parse(JSON.stringify(v));
const publishedPem = file(FIXTURE.publicKeyPem);
const other = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const otherPem = file(other.publicKey.export({ type: 'spki', format: 'pem' }));
const jwks = (kid, pem) => file({ keys: [{ ...crypto.createPublicKey(pem).export({ format: 'jwk' }), kid }] });
const verify = async (doc, keyArgs = ['--public-key', publishedPem, '--key-id', KEY_ID], flag = '--export') => (await run([flag, file(doc), ...keyArgs])).result;
const signWithOther = (payload) => crypto.sign('sha256', Buffer.from(JSON.stringify(canonicalize(payload))), { key: other.privateKey, dsaEncoding: 'der' }).toString('base64');

/** Hashes the visible row at `index` again over its (possibly new) previous hash, linking from the row before. */
function rehash(rows, index) {
  const row = rows[index];
  row.previousHash = rows[index - 1].entryHash;
  row.entryHash = entryHashes(row.entry, row.previousHash).modern;
}

test('REQ-AUDEXP-007 REQ-AUDEXP-002 D-870 a clean export with hidden rows verifies', async () => {
  const out = await verify(FIXTURE.export);
  assert.equal(out.verdict, 'PASS', JSON.stringify(out));
  assert.equal(out.rows, 13);
  assert.equal(out.hiddenRows, 2);
  for (const row of FIXTURE.export.rows.filter((r) => r.hidden)) assert.deepEqual(Object.keys(row).sort(), ['entryHash', 'hidden', 'position', 'previousHash']);
});

test('REQ-AUDEXP-007 D-870 a rewritten entry fails at its position as rewritten', async () => {
  const doc = clone(FIXTURE.export);
  doc.rows[5].entry.resourceId = 'f-rewritten';
  const out = await verify(doc);
  assert.equal(out.code, 'REWRITTEN_ENTRY', JSON.stringify(out));
  assert.equal(out.position, 6);
});

test('REQ-AUDEXP-007 D-870 a removed entry fails at the next position as a broken link', async () => {
  const doc = clone(FIXTURE.export);
  doc.rows.splice(5, 1);
  const out = await verify(doc);
  assert.equal(out.code, 'BROKEN_LINK', JSON.stringify(out));
  assert.equal(out.position, 7);
});

test('REQ-AUDEXP-007 D-870 a reordered entry fails as out of order', async () => {
  const doc = clone(FIXTURE.export);
  [doc.rows[3], doc.rows[4]] = [doc.rows[4], doc.rows[3]];
  const out = await verify(doc);
  assert.equal(out.code, 'OUT_OF_ORDER', JSON.stringify(out));
  assert.equal(out.position, 4);
});

test('REQ-AUDEXP-007 D-870 an entry removed from the end fails as a head that does not match the rows', async () => {
  const doc = clone(FIXTURE.export);
  doc.rows.pop();
  assert.equal((await verify(doc)).code, 'HEAD_MISMATCH');
});

test('REQ-AUDEXP-015 D-870 rows before a hidden row rewritten and hashed again fail as a head that does not match the rows', async () => {
  const doc = clone(FIXTURE.export);
  doc.rows[5].entry.resourceId = 'f-rewritten';
  rehash(doc.rows, 5);
  rehash(doc.rows, 6);
  assert.equal(doc.rows[7].hidden, true, 'control: the next row is hidden');
  doc.rows[7].previousHash = doc.rows[6].entryHash;
  const out = await verify(doc);
  assert.equal(out.code, 'HEAD_MISMATCH', JSON.stringify(out));
  assert.match(out.reason, /rowsDigest/);
});

test('REQ-AUDEXP-007 D-870 an entry of another position or another tenant is named', async () => {
  const moved = clone(FIXTURE.export);
  moved.rows[5].entry.sequence = 99;
  assert.equal((await verify(moved)).code, 'POSITION_MISMATCH');
  const foreign = clone(FIXTURE.export);
  foreign.rows[5].entry.tenantId = 'tenant-other';
  assert.equal((await verify(foreign)).code, 'TENANT_MISMATCH');
});

test('REQ-AUDEXP-007 D-870 a forged head fails: a changed head, and a head the forger signed with their own key', async () => {
  const changed = clone(FIXTURE.export);
  changed.signedHead.payload.rowCount = 12;
  assert.equal((await verify(changed)).code, 'HEAD_SIGNATURE_INVALID');
  const forged = clone(FIXTURE.export);
  forged.signedHead.payload.publicKeyJwk = other.publicKey.export({ format: 'jwk' });
  forged.signedHead.signature = signWithOther(forged.signedHead.payload);
  assert.equal((await verify(forged)).code, 'WRONG_KEY');
});

test('REQ-AUDEXP-007 D-870 a wrong key fails as the wrong key; a key set without the key fails as key not found', async () => {
  const doc = FIXTURE.export;
  assert.equal((await verify(doc, ['--public-key', otherPem, '--key-id', KEY_ID])).code, 'WRONG_KEY');
  assert.equal((await verify(doc, ['--public-key', publishedPem, '--key-id', 'another-version'])).code, 'WRONG_KEY');
  assert.equal((await verify(doc, ['--jwks', jwks(KEY_ID, readFileSync(otherPem, 'utf8'))])).code, 'WRONG_KEY');
  assert.equal((await verify(doc, ['--jwks', jwks('some-other-key', FIXTURE.publicKeyPem)])).code, 'KEY_NOT_FOUND');
  assert.equal((await verify(doc, ['--jwks', jwks(KEY_ID, FIXTURE.publicKeyPem)])).verdict, 'PASS', 'control: the published key set verifies');
});

test('REQ-AUDEXP-007 D-870 a remediation marker that bridges a break is never accepted unless named', async () => {
  const entry = (sequence, action) => ({ sequence, tenantId: 't', hashAlgorithm: 'SHA-256', action, timestamp: sequence });
  const rows = [entry(1, 'A'), entry(2, 'AUDIT_CHAIN_REMEDIATION_EPOCH')].map((e) => ({ position: e.sequence, hidden: false, previousHash: '0', entry: e }));
  for (const row of rows) row.entryHash = entryHashes(row.entry, row.previousHash).modern;
  const payload = {
    kind: 'audit_chain_head', format: 'bipcircle-audit-chain-export', formatVersion: 1, tenantId: 't', firstPosition: 1, lastPosition: 2,
    rowCount: 2, hiddenCount: 0, anchorPreviousHash: '0', headHash: rows[1].entryHash, rowsDigestAlgorithm: 'SHA-256',
    rowsDigest: digestHex('SHA-256', rowsBindingText(rows)), signAlgorithm: 'EC_SIGN_P256_SHA256', keyId: 'k', publicKeyJwk: other.publicKey.export({ format: 'jwk' }),
  };
  const doc = { format: payload.format, formatVersion: 1, tenantId: 't', rows, signedHead: { payload, signature: signWithOther(payload) } };
  const refused = await verify(doc, ['--public-key', otherPem, '--key-id', 'k']);
  assert.equal(refused.code, 'BROKEN_LINK', JSON.stringify(refused));
  const accepted = await verify(doc, ['--public-key', otherPem, '--key-id', 'k', '--accept-marker', '2']);
  assert.equal(accepted.verdict, 'PASS', JSON.stringify(accepted));
  assert.deepEqual(accepted.markersAccepted, [2]);
});

test('REQ-AUDEXP-009 D-870 a signed evidence pack verifies, whole answer or data, and a changed body fails', async () => {
  const pack = FIXTURE.evidencePack;
  assert.equal((await verify(pack, undefined, '--evidence')).verdict, 'PASS');
  assert.equal((await verify({ success: true, data: pack }, undefined, '--evidence')).verdict, 'PASS');
  const changed = clone(pack);
  changed.receipt.amount = '11.00';
  assert.equal((await verify(changed, undefined, '--evidence')).code, 'EVIDENCE_CHANGED');
});

test('REQ-AUDEXP-007 D-870 the published key is fetched over https only, and only when asked', async () => {
  const path = file(FIXTURE.export);
  const asked = [];
  const fetchImpl = async (url) => { asked.push(url); return { ok: true, status: 200, text: async () => FIXTURE.publicKeyPem }; };
  const url = 'https://storage.googleapis.com/witnesses/audit-chain-signer/v1.pem';
  const ok = await run(['--export', path, '--fetch-public-key', url, '--key-id', KEY_ID], { fetchImpl });
  assert.equal(ok.result.verdict, 'PASS', JSON.stringify(ok.result));
  assert.deepEqual(asked, [url]);
  assert.equal((await run(['--export', path, '--fetch-public-key', 'http://storage.googleapis.com/x.pem', '--key-id', KEY_ID], { fetchImpl })).exit, 2);
  await run(['--export', path, '--public-key', publishedPem, '--key-id', KEY_ID], { fetchImpl });
  assert.equal(asked.length, 1, 'an http address and a local key fetch nothing');
});

test('REQ-AUDEXP-007 D-870 the command runs as its own process with nothing but Node, with help, and exit 2 when it cannot run', () => {
  const node = (args) => spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', env: { PATH: '' } });
  const ok = node(['--export', file(FIXTURE.export), '--public-key', publishedPem, '--key-id', KEY_ID, '--json']);
  assert.equal(ok.status, 0, ok.stderr + ok.stdout);
  assert.equal(JSON.parse(ok.stdout).verdict, 'PASS');
  const help = node(['--help']);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /bipcircle-verify-audit --export/);
  assert.equal(node(['--export', file(FIXTURE.export)]).status, 2, 'no key: it cannot run');
  assert.equal(node(['--export', join(scratch, 'absent.json'), '--public-key', publishedPem, '--key-id', KEY_ID]).status, 2);
});
