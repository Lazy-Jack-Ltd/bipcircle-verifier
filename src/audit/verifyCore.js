/**
 * The checks of an audit chain export and of a signed evidence pack, with a key the stranger trusts (AUDITEXPORT, REQ-AUDEXP-006 to
 * REQ-AUDEXP-009, REQ-AUDEXP-015 to REQ-AUDEXP-019, D-870). Pure: no file, no network. Standalone: imports node:crypto and hashSpec.js only.
 *
 * Order, so the answer names the FIRST break a reader should be told:
 *   1. the file's shape                                    MALFORMED; UNCOVERED_FIELD (a key no hash or signature covers)
 *   2. the key: the one trusted is the one the head names   WRONG_KEY (the key id is always pinned: REQ-AUDEXP-019)
 *   3. the head's signature under that key                  HEAD_SIGNATURE_INVALID (a forged or changed head)
 *   4. every row in chain order                             UNCOVERED_FIELD (a hidden row is exactly position, hidden and two hashes; a
 *                                                           visible entry carries only the fields its version hashes), UNKNOWN_SCHEMA_VERSION,
 *                                                           OUT_OF_ORDER, POSITION_MISMATCH, TENANT_MISMATCH, REWRITTEN_ENTRY, BROKEN_LINK
 *   5. the head against the rows                            HEAD_MISMATCH (a row removed from either end, a count changed, or any row's
 *                                                           position, visibility or hashes changed: the head signs a digest over every row)
 * An evidence pack has 1 to 3, then its body digest        EVIDENCE_CHANGED
 */
import crypto from 'node:crypto';
import { entryHashes, digestHex, canonicalize, canonicalJsonText, rowsBindingText, ENTRY_FIELDS, fieldVersionOf } from './hashSpec.js';

export const CHAIN_FORMAT = Object.freeze({ format: 'bipcircle-audit-chain-export', formatVersion: 1, headKind: 'audit_chain_head' });
export const EVIDENCE_FORMAT = Object.freeze({ format: 'bipcircle-evidence-pack', formatVersion: 1, headKind: 'evidence_pack_head', excluded: ['packageSignature', 'signedHead'] });
const GENESIS = '0';
const EPOCH_MARKER_ACTION = 'AUDIT_CHAIN_REMEDIATION_EPOCH';
const PSS = { padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST };
/** The signing algorithms a head may name (the platform's allow list) and how each verifies. */
export const SIGN_ALGORITHMS = Object.freeze({
  EC_SIGN_P256_SHA256: { digest: 'sha256', options: { dsaEncoding: 'der' } },
  EC_SIGN_P384_SHA384: { digest: 'sha384', options: { dsaEncoding: 'der' } },
  RSA_SIGN_PSS_2048_SHA256: { digest: 'sha256', options: PSS },
  RSA_SIGN_PSS_3072_SHA256: { digest: 'sha256', options: PSS },
  RSA_SIGN_PSS_4096_SHA256: { digest: 'sha256', options: PSS },
});
const KEY_MEMBERS = { EC: ['kty', 'crv', 'x', 'y'], RSA: ['kty', 'n', 'e'] };
/**
 * The only keys a chain export may carry at each level (REQ-AUDEXP-016, D-870). Everything a reader is shown must be under the signature or a
 * row hash: a hidden row is exactly these four, a visible row adds its entry, the file and the signed head carry nothing beside their parts.
 */
export const EXPORT_KEYS = Object.freeze({
  file: Object.freeze(['format', 'formatVersion', 'tenantId', 'rows', 'signedHead']),
  signedHead: Object.freeze(['payload', 'signature']),
  hiddenRow: Object.freeze(['position', 'hidden', 'entryHash', 'previousHash']),
  visibleRow: Object.freeze(['position', 'hidden', 'entryHash', 'previousHash', 'entry']),
});

export class Break extends Error {
  constructor(code, message, position = null) {
    super(message);
    this.code = code;
    this.position = position;
  }
}
const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

/** Refuses any key outside `allowed`: a key no hash or signature covers could say anything and the file would still verify. */
function refuseUncovered(object, allowed, where, position = null) {
  const extra = Object.keys(object).filter((k) => !allowed.includes(k));
  if (extra.length > 0) throw new Break('UNCOVERED_FIELD', `${where} carries ${extra.join(', ')}, which no hash or signature covers`, position);
}

/**
 * The head's key is the trusted key: the same id, always (REQ-AUDEXP-019: a trusted key with no id is refused, never matched to any head),
 * and the same public members.
 */
function checkKey(head, trusted) {
  const pinned = typeof trusted.keyId === 'string' && trusted.keyId.length > 0;
  if (!pinned || trusted.keyId !== head.keyId) throw new Break('WRONG_KEY', `the head names key ${head.keyId}; the key you trust is ${pinned ? trusted.keyId : 'given with no key id'}`);
  const jwk = trusted.key.export({ format: 'jwk' });
  const members = KEY_MEMBERS[jwk.kty] ?? [];
  const same = members.length > 0 && isObject(head.publicKeyJwk) && members.every((m) => head.publicKeyJwk[m] === jwk[m]);
  if (!same) throw new Break('WRONG_KEY', `the head was not signed with the key you trust (${trusted.label}): it names another public key`);
}

/** The signature over the head's canonical bytes, under the trusted key. */
export function checkSignedHead(signedHead, trusted, kind) {
  if (!isObject(signedHead) || !isObject(signedHead.payload) || typeof signedHead.signature !== 'string') throw new Break('MALFORMED', 'the file has no signed head');
  refuseUncovered(signedHead, EXPORT_KEYS.signedHead, 'the signed head');
  const head = signedHead.payload;
  if (head.kind !== kind) throw new Break('MALFORMED', `the head is a ${head.kind}, not a ${kind}`);
  checkKey(head, trusted);
  const algorithm = SIGN_ALGORITHMS[head.signAlgorithm];
  if (!algorithm) throw new Break('MALFORMED', `the head names a signing algorithm that is not published: ${head.signAlgorithm}`);
  const bytes = Buffer.from(JSON.stringify(canonicalize(head)), 'utf8');
  let ok = false;
  try {
    ok = crypto.verify(algorithm.digest, bytes, { key: trusted.key, ...algorithm.options }, Buffer.from(signedHead.signature, 'base64'));
  } catch {
    ok = false;
  }
  if (!ok) throw new Break('HEAD_SIGNATURE_INVALID', `the signed head does not verify under ${trusted.label}: the head was changed after signing, or was never signed by this key`);
  return head;
}

/** One visible row: its inputs give its position, its tenant and its hash. Returns whether it opens a new segment (a remediation marker). */
function checkVisible(row, head, seen) {
  const entry = row.entry;
  if (!isObject(entry)) throw new Break('MALFORMED', `the row at position ${row.position} has no entry`, row.position);
  const version = fieldVersionOf(entry);
  if (version === null) throw new Break('UNKNOWN_SCHEMA_VERSION', `the row at position ${row.position} names schemaVersion ${JSON.stringify(entry.schemaVersion)}, which is not published`, row.position);
  refuseUncovered(entry, ENTRY_FIELDS[version], `the ${version} entry at position ${row.position}`, row.position);
  if (entry.sequence !== row.position) throw new Break('POSITION_MISMATCH', `the row at position ${row.position} holds an entry of position ${entry.sequence}`, row.position);
  if (entry.tenantId != null && entry.tenantId !== head.tenantId) throw new Break('TENANT_MISMATCH', `the row at position ${row.position} is an entry of tenant ${entry.tenantId}`, row.position);
  let hashes;
  try { hashes = entryHashes(entry, row.previousHash); } catch (err) { throw new Break('REWRITTEN_ENTRY', `the row at position ${row.position} cannot be hashed: ${err.message}`, row.position); }
  const legacyOk = hashes.legacy !== null && hashes.legacy === row.entryHash && !seen.modern;
  if (hashes.modern !== row.entryHash && !legacyOk) throw new Break('REWRITTEN_ENTRY', `the row at position ${row.position} was rewritten: its content does not give its hash`, row.position);
  if (hashes.legacy === null) seen.modern = true;
  return entry.action === EPOCH_MARKER_ACTION && row.previousHash === GENESIS;
}

/**
 * Every row has a position, a visibility and two hashes and nothing else its kind does not allow, and the positions never fall: a reorder
 * is named as one before any link it breaks.
 */
function checkOrder(rows) {
  let before = null;
  for (const row of rows) {
    if (!isObject(row) || !Number.isSafeInteger(row.position) || typeof row.entryHash !== 'string' || typeof row.previousHash !== 'string') throw new Break('MALFORMED', 'a row has no position or hashes');
    if (typeof row.hidden !== 'boolean') throw new Break('MALFORMED', `the row at position ${row.position} does not say whether it is hidden`, row.position);
    refuseUncovered(row, row.hidden ? EXPORT_KEYS.hiddenRow : EXPORT_KEYS.visibleRow, `the ${row.hidden ? 'hidden' : 'visible'} row at position ${row.position}`, row.position);
    if (before && row.position < before.position) throw new Break('OUT_OF_ORDER', `the row at position ${row.position} comes after position ${before.position}: rows were reordered`, row.position);
    before = row;
  }
}

/**
 * Every row in chain order: positions rising, each linked to the one before, each visible row's hash recomputed. A remediation marker (a
 * visible row that restarts at the genesis hash) bridges a broken link only when the stranger named its position (acceptedMarkers): whether a
 * marker was authorised is kept on our side, so the verifier never accepts one silently.
 */
function walkRows(rows, head, acceptedMarkers) {
  checkOrder(rows);
  const seen = { modern: false, markers: [] };
  let before = null;
  for (const row of rows) {
    const marker = row.hidden === true ? false : checkVisible(row, head, seen);
    const linked = before === null ? row.previousHash === head.anchorPreviousHash : row.previousHash === before.entryHash;
    if (!linked && marker && acceptedMarkers.has(row.position)) seen.markers.push(row.position);
    else if (!linked && marker) throw new Break('BROKEN_LINK', `the row at position ${row.position} is a remediation marker that bridges a break; name it with --accept-marker ${row.position} only if you accept that incident`, row.position);
    else if (!linked) throw new Break('BROKEN_LINK', `the row at position ${row.position} does not link to the row before it: a row is missing or was moved`, row.position);
    before = row;
  }
  return seen.markers;
}

/** The digest over every row, by the algorithm the head names. A head with no published algorithm is refused. */
function rowsDigestOf(rows, head) {
  try { return digestHex(head.rowsDigestAlgorithm, rowsBindingText(rows)); } catch (err) { throw new Break('MALFORMED', err.message); }
}

/** The head against the rows: both ends, the counts, the tenant and every row's hashes. */
function checkHeadBinding(doc, head) {
  const rows = doc.rows;
  const expected = {
    tenantId: doc.tenantId, firstPosition: rows[0].position, lastPosition: rows[rows.length - 1].position, rowCount: rows.length,
    hiddenCount: rows.filter((r) => r.hidden === true).length, anchorPreviousHash: rows[0].previousHash, headHash: rows[rows.length - 1].entryHash,
    rowsDigest: rowsDigestOf(rows, head),
  };
  for (const [field, value] of Object.entries(expected)) {
    if (head[field] !== value) throw new Break('HEAD_MISMATCH', `the signed head says ${field} ${head[field]}, the rows give ${value}: rows were removed, added or rewritten`);
  }
}

/** Verifies an audit chain export. @returns {{rows: number, hidden: number, markers: number[], head: object}} or throws a Break */
export function verifyChainExport(doc, trusted, acceptedMarkers = new Set()) {
  if (!isObject(doc) || doc.format !== CHAIN_FORMAT.format || doc.formatVersion !== CHAIN_FORMAT.formatVersion) throw new Break('MALFORMED', 'not a BIPCircle audit chain export of a version this verifier knows');
  if (!Array.isArray(doc.rows) || doc.rows.length === 0) throw new Break('MALFORMED', 'the export has no rows');
  refuseUncovered(doc, EXPORT_KEYS.file, 'the export');
  const head = checkSignedHead(doc.signedHead, trusted, CHAIN_FORMAT.headKind);
  const markers = walkRows(doc.rows, head, acceptedMarkers);
  checkHeadBinding(doc, head);
  return { rows: doc.rows.length, hidden: head.hiddenCount, markers, head };
}

/** Verifies a signed evidence pack (the `data` of the answer, or the whole answer). */
export function verifyEvidencePack(file, trusted) {
  const doc = isObject(file) && isObject(file.data) && file.success === true ? file.data : file;
  if (!isObject(doc)) throw new Break('MALFORMED', 'not a JSON object');
  const head = checkSignedHead(doc.signedHead, trusted, EVIDENCE_FORMAT.headKind);
  if (head.format !== EVIDENCE_FORMAT.format || head.formatVersion !== EVIDENCE_FORMAT.formatVersion) throw new Break('MALFORMED', 'an evidence pack head of a version this verifier knows is needed');
  const body = { ...doc };
  for (const field of EVIDENCE_FORMAT.excluded) delete body[field];
  let digest;
  try { digest = digestHex(head.bodyDigestAlgorithm, canonicalJsonText(body)); } catch (err) { throw new Break('MALFORMED', err.message); }
  if (digest !== head.bodyDigest) throw new Break('EVIDENCE_CHANGED', 'the evidence pack was changed after it was signed: its body does not give the signed digest');
  return { head };
}
