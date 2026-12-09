/**
 * The published hash algorithm of the BIPCircle audit chain, every version, written out for a stranger to read and run (AUDITEXPORT,
 * REQ-AUDEXP-006, REQ-AUDEXP-015, D-870). Standalone: this file imports nothing but node:crypto. The known answers of every version, made
 * by BIPCircle's own chain writer, are in test/fixtures/auditChainCross.json, a file BIPCircle holds too: its test proves its writer still
 * gives them, test/auditHashSpec.test.js proves these builders still do, so a change on either side fails.
 *
 * An entry hash is HASH(content + previousHash) in lower case hex, where HASH is the entry's hashAlgorithm (SHA-256 when absent) and content is:
 *   v0 (pre cutover: no schemaVersion and no hashAlgorithm)  JSON of 10 fields in fixed order
 *   v1 (no schemaVersion, or 1)                              the same 10 fields then sequence
 *   v2 (schemaVersion 2)                                     v1 then schemaVersion, originatingUserId, approvalRequestId, sagaId (|| null)
 *   v3 (schemaVersion 3)                                     v1 then schemaVersion, the three actor ids, before and after (keys sorted at every
 *                                                            depth), userEmail, userRole, ipAddress, walletDID (?? null)
 * JSON drops a field whose value is undefined, so a field absent from the entry is absent from the content.
 * An entry may carry only the fields its version hashes (ENTRY_FIELDS); any other schemaVersion is not published and is refused.
 */
import crypto from 'node:crypto';

/** Algorithm labels of the chain and the Node digest that computes each. */
export const HASH_ALGORITHMS = Object.freeze({ 'SHA-256': 'sha256', 'SHA-3-256': 'sha3-256' });
const LEGACY_ALGORITHM = 'SHA-256';
const ACTOR_BOUND = 2;
const PAYLOAD_BOUND = 3;

/** Keys sorted at every depth, arrays kept in order (the chain's canonicalize). */
export function canonicalize(value) {
  if (typeof value === 'bigint') throw new TypeError('canonicalize: BigInt is not canonical JSON');
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(canonicalize);
  const result = {};
  for (const key of Object.keys(value).sort()) result[key] = canonicalize(value[key]);
  return result;
}

/** Sorted key JSON text (the evidence pack digest's canonical form, canonicalJsonStringify). */
export function canonicalJsonText(value) {
  if (value === null || value === undefined || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJsonText).join(',')}]`;
  return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonicalJsonText(value[k])}`).join(',')}}`;
}

const V1_FIELDS = ['timestamp', 'nonce', 'userId', 'action', 'resourceType', 'resourceId', 'outcome', 'correlationId', 'hashAlgorithm', 'tenantId', 'sequence'];
const V2_FIELDS = [...V1_FIELDS, 'schemaVersion', 'originatingUserId', 'approvalRequestId', 'sagaId'];

/**
 * The fields each chain version's hash covers, and so the only fields an exported entry of that version may carry (AUDITEXPORT3,
 * REQ-AUDEXP-016, D-870). A v0 or v1 entry may name schemaVersion only as null or 1, the values that select the v1 shape. A field outside its
 * version's list is not in the hash: a file carrying it could show anything there and still verify, so the verifier refuses it.
 */
export const ENTRY_FIELDS = Object.freeze({
  v1: Object.freeze([...V1_FIELDS, 'schemaVersion']),
  v2: Object.freeze(V2_FIELDS),
  v3: Object.freeze([...V2_FIELDS, 'before', 'after', 'userEmail', 'userRole', 'ipAddress', 'walletDID']),
});

/**
 * The version whose field list an entry is held to: v1 (absent, null or 1, as the writer reads them; every pre cutover v0 entry too), v2 or
 * v3; null for any other schemaVersion, a text "3" included.
 */
export function fieldVersionOf(e) {
  if (e.schemaVersion === undefined || e.schemaVersion === null || e.schemaVersion === 1) return 'v1';
  if (e.schemaVersion === ACTOR_BOUND) return 'v2';
  if (e.schemaVersion === PAYLOAD_BOUND) return 'v3';
  return null;
}

function v1Fields(e) {
  return {
    timestamp: e.timestamp, nonce: e.nonce, userId: e.userId, action: e.action, resourceType: e.resourceType, resourceId: e.resourceId,
    outcome: e.outcome, correlationId: e.correlationId, hashAlgorithm: e.hashAlgorithm, tenantId: e.tenantId, sequence: e.sequence,
  };
}

/**
 * The text the signed head's rowsDigest covers: every row's position, whether it is hidden, and its two hashes, in file order. The chain
 * alone cannot bind a row that stands before a hidden one (the hidden row's hash cannot be recomputed), so the head binds each row.
 */
export function rowsBindingText(rows) {
  return JSON.stringify(rows.map((r) => [r.position, r.hidden === true, r.previousHash, r.entryHash]));
}

/** The content of a v1, v2 or v3 entry. */
export function contentOf(e) {
  const v1 = v1Fields(e);
  if (e.schemaVersion === ACTOR_BOUND) {
    return JSON.stringify({ ...v1, schemaVersion: ACTOR_BOUND, originatingUserId: e.originatingUserId || null, approvalRequestId: e.approvalRequestId || null, sagaId: e.sagaId || null });
  }
  if (e.schemaVersion === PAYLOAD_BOUND) {
    return JSON.stringify({
      ...v1, schemaVersion: PAYLOAD_BOUND,
      originatingUserId: e.originatingUserId ?? null, approvalRequestId: e.approvalRequestId ?? null, sagaId: e.sagaId ?? null,
      before: canonicalize(e.before ?? null), after: canonicalize(e.after ?? null),
      userEmail: e.userEmail ?? null, userRole: e.userRole ?? null, ipAddress: e.ipAddress ?? null, walletDID: e.walletDID ?? null,
    });
  }
  return JSON.stringify(v1);
}

/** The content of a pre cutover entry: v1 without sequence. */
export function legacyContentOf(e) {
  const { sequence, ...v0 } = v1Fields(e); // eslint-disable-line no-unused-vars
  return JSON.stringify(v0);
}

export const isPreCutover = (e) => e.schemaVersion == null && e.hashAlgorithm == null;

/** HASH(text) by chain label, or throws for a label the chain has not published. */
export function digestHex(label, text) {
  const node = HASH_ALGORITHMS[label];
  if (!node) throw new Error(`unknown hash algorithm ${label}`);
  return crypto.createHash(node).update(text).digest('hex');
}

/** The hash of an entry under its own version, and under the pre cutover shape when the entry predates it (else null). */
export function entryHashes(entry, previousHash) {
  // Absent means SHA-256 (the writer's default); null is not absent and is refused as an unknown label, as the writer's own hash refuses it.
  const label = entry.hashAlgorithm === undefined ? LEGACY_ALGORITHM : entry.hashAlgorithm;
  const modern = digestHex(label, contentOf(entry) + previousHash);
  const legacy = isPreCutover(entry) ? digestHex(LEGACY_ALGORITHM, legacyContentOf(entry) + previousHash) : null;
  return { modern, legacy };
}
