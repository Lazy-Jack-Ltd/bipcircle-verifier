/**
 * attestationPack.js — check a reserve attestation pack.
 *
 * A pack with no signatureEnvelope keeps the one digest signature check: ECDSA P-256
 * over the SHA-256 of the seven canonical fields, in the order they are signed.
 * correlationId and signature are not in that digest.
 *
 * A pack with signatureEnvelope is a dual signature (pq-dual-sign.v1) and fails closed
 * on anything else. Both keys sign the same canonical statement. The ML-DSA-65 verify
 * is verifyMlDsa65 in sigverify.js. This file does not call the raw ML-DSA verify itself.
 *
 * The caller passes the configured HSM key version and both public keys. The post-quantum
 * key version is composed from that HSM key (same ring, key id plus -pq, version 1).
 * A key version the pack merely claims is not accepted.
 */

'use strict';

import crypto from 'node:crypto';

import { canonicalize } from './audit/hashSpec.js';
import {
  ML_DSA_65_SIGNATURE_BYTES,
  importMlDsaJwk,
  mlDsaSupported,
  verifyMlDsa65,
} from './sigverify.js';

export const ATTESTATION_PACK_ENVELOPE = 'pq-dual-sign.v1';
export const ATTESTATION_PACK_RECORD = 'reserve-attestation-pack';
export const ATTESTATION_PACK_CLASSICAL_ALG = 'EC_SIGN_P256_SHA256';
export const ATTESTATION_PACK_PQ_ALG = 'PQ_SIGN_ML_DSA_65';

const PQ_KEY_ID_SUFFIX = '-pq';
const PQ_KEY_VERSION = '1';
const KEY_VERSION_NAME = /^(projects\/[^/]+\/locations\/[^/]+\/keyRings\/[^/]+)\/cryptoKeys\/([A-Za-z0-9_-]+)\/cryptoKeyVersions\/[1-9][0-9]*$/;

const fail = (code, detail) => ({ ok: false, reason: `${code}: ${detail}` });
const text = (v) => typeof v === 'string' && v.length > 0;

/**
 * The ML-DSA-65 key version beside a configured HSM key version.
 * Same ring, the HSM key id plus -pq, cryptoKeyVersions/1. Null when the HSM name is not a full key version name.
 */
export function attestationPackPqKeyVersion(hsmKeyVersion) {
  const match = KEY_VERSION_NAME.exec(String(hsmKeyVersion ?? ''));
  if (!match) return null;
  return `${match[1]}/cryptoKeys/${match[2]}${PQ_KEY_ID_SUFFIX}/cryptoKeyVersions/${PQ_KEY_VERSION}`;
}

/** UTF-8 JSON of the seven fields in signed order, or null when one is missing. Not key-sorted. */
function canonicalPackBytes(pack) {
  const amount = (v) => typeof v === 'string' || (typeof v === 'number' && Number.isFinite(v));
  if (!text(pack.tenantId) || !text(pack.tokenAddress) || !text(pack.attestorId) || !text(pack.attestedAt) || !text(pack.chain)) return null;
  if (!amount(pack.reserveValue) || !amount(pack.haircut)) return null;
  const payload = {
    tenantId: pack.tenantId,
    tokenAddress: pack.tokenAddress.toLowerCase(),
    reserveValue: String(pack.reserveValue),
    haircut: String(pack.haircut),
    attestorId: pack.attestorId,
    attestedAt: pack.attestedAt,
    chain: pack.chain,
  };
  return Buffer.from(JSON.stringify(payload), 'utf8');
}

function contentSha256(bytes) {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

/** Canonical JSON of { envelope, record, contentSha256, signers }. Signers are only { alg, keyVersion }. */
function statementBytes(digest, signers) {
  const body = canonicalize({
    envelope: ATTESTATION_PACK_ENVELOPE,
    record: ATTESTATION_PACK_RECORD,
    contentSha256: digest,
    signers: signers.map((s) => ({ alg: s.alg, keyVersion: s.keyVersion })),
  });
  return Buffer.from(JSON.stringify(body), 'utf8');
}

function ecdsaSha256(bytes, key, signatureBase64) {
  try {
    const sig = Buffer.from(signatureBase64, 'base64');
    return sig.length > 0 && crypto.verify('sha256', bytes, { key, dsaEncoding: 'der' }, sig);
  } catch {
    return false;
  }
}

function readClassicalKey(value) {
  if (value == null || value === '') return null;
  // This Node's createPublicKey rejects a public KeyObject ("expected private"). A public key is already usable.
  if (value instanceof crypto.KeyObject && value.type === 'public') return value;
  try {
    return crypto.createPublicKey(value);
  } catch {
    return null;
  }
}

/** { missing, keyObject }. keyObject is null when the key was supplied but this Node cannot import ML-DSA. */
function readPqKey(value) {
  if (value == null || value === '') return { missing: true, keyObject: null };
  if (value instanceof crypto.KeyObject) return { missing: false, keyObject: value };
  let pub = null;
  if (Buffer.isBuffer(value)) pub = value.toString('base64url');
  else if (typeof value === 'string') pub = value;
  else if (typeof value === 'object' && text(value.pub)) pub = value.pub;
  if (!text(pub)) return { missing: true, keyObject: null };
  const imported = importMlDsaJwk({ kty: 'AKP', alg: 'ML-DSA-65', pub });
  if (!imported) return { missing: true, keyObject: null };
  return { missing: false, keyObject: imported.keyObject };
}

function signatureEntries(pack) {
  const sg = pack.signatures;
  if (!Array.isArray(sg) || sg.length !== 2) return null;
  for (const entry of sg) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return null;
    if (Object.keys(entry).sort().join(',') !== 'alg,keyVersion,sig') return null;
    if (!text(entry.alg) || !text(entry.keyVersion) || !text(entry.sig)) return null;
  }
  return sg;
}

function verifyClassicalDigest(pack, classicalPublicKey) {
  const bytes = canonicalPackBytes(pack);
  if (!bytes) return fail('PACK_FIELDS', 'the seven canonical fields are not all present');
  const key = readClassicalKey(classicalPublicKey);
  if (!key) return fail('PUBLIC_KEY_MISSING', 'the classical public key is required');
  if (!text(pack.signature) || !ecdsaSha256(bytes, key, pack.signature)) {
    return fail('CLASSICAL_VERIFY_FAILED', 'the digest signature does not verify');
  }
  return { ok: true };
}

function refusedRecord(pack, options) {
  const named = [options.record, pack.record].filter((v) => v !== undefined);
  return named.find((v) => v !== ATTESTATION_PACK_RECORD);
}

function verifyDual(pack, options) {
  if (pack.signatureEnvelope !== ATTESTATION_PACK_ENVELOPE) {
    return fail('ENVELOPE', `signature envelope '${pack.signatureEnvelope}' is not ${ATTESTATION_PACK_ENVELOPE}`);
  }
  const record = refusedRecord(pack, options);
  if (record !== undefined) return fail('RECORD_LABEL', `record label '${record}' is not ${ATTESTATION_PACK_RECORD}`);
  const bytes = canonicalPackBytes(pack);
  if (!bytes) return fail('PACK_FIELDS', 'the seven canonical fields are not all present');
  const digest = contentSha256(bytes);
  if ((pack.contentSha256 !== undefined && pack.contentSha256 !== digest) || (pack.digestHex !== undefined && pack.digestHex !== digest)) {
    return fail('CONTENT_DIGEST', 'contentSha256 is not the lower-case hex SHA-256 of the seven canonical fields');
  }
  const signers = signatureEntries(pack);
  if (!signers) return fail('SIGNATURES_MALFORMED', 'signatures must be exactly two entries, each only { alg, keyVersion, sig }');
  if (signers[0].alg !== ATTESTATION_PACK_CLASSICAL_ALG) {
    return fail('CLASSICAL_ALG', `the first algorithm is '${signers[0].alg}', not ${ATTESTATION_PACK_CLASSICAL_ALG}`);
  }
  if (signers[1].alg !== ATTESTATION_PACK_PQ_ALG) {
    return fail('PQ_ALG', `the second algorithm is '${signers[1].alg}', not ${ATTESTATION_PACK_PQ_ALG}`);
  }
  if (pack.signature !== signers[0].sig) return fail('SIGNATURE_FIELD', 'signature does not repeat the first signature');
  const expectedPq = attestationPackPqKeyVersion(options.hsmKeyVersion);
  if (!expectedPq || signers[0].keyVersion !== options.hsmKeyVersion || signers[1].keyVersion !== expectedPq) {
    return fail('KEY_VERSION', 'a signature names a key version that is not the configured one');
  }
  const mlSig = Buffer.from(signers[1].sig, 'base64');
  if (mlSig.length !== ML_DSA_65_SIGNATURE_BYTES) {
    return fail('ML_DSA_SIGNATURE_LENGTH', `expected ${ML_DSA_65_SIGNATURE_BYTES} bytes, got ${mlSig.length}`);
  }
  const classicalKey = readClassicalKey(options.classicalPublicKey);
  const pq = readPqKey(options.pqPublicKey);
  if (!classicalKey || pq.missing) return fail('PUBLIC_KEY_MISSING', 'both public keys are required');
  const statement = statementBytes(digest, signers);
  if (!ecdsaSha256(statement, classicalKey, signers[0].sig)) {
    return fail('CLASSICAL_VERIFY_FAILED', 'the classical signature does not verify over the statement');
  }
  const mlDsaAvailable = options.mlDsaAvailable ?? mlDsaSupported();
  if (!mlDsaAvailable || !pq.keyObject) return fail('PQ_SIGNATURE_UNCHECKED', 'the ML-DSA-65 signature was not checked');
  let pqOk = false;
  try {
    pqOk = verifyMlDsa65(pq.keyObject, statement, mlSig);
  } catch {
    pqOk = false;
  }
  if (!pqOk) return fail('ML_DSA_VERIFY_FAILED', 'the ML-DSA-65 signature does not verify over the statement');
  return { ok: true };
}

/**
 * @param {object} pack the reserve attestation pack
 * @param {{ classicalPublicKey?: import('node:crypto').KeyObject|string, pqPublicKey?: import('node:crypto').KeyObject|Buffer|string,
 *   hsmKeyVersion?: string, record?: string, mlDsaAvailable?: boolean }} [options]
 *   hsmKeyVersion is the configured HSM attestation-pack key version. pqPublicKey is required only for a dual pack.
 * @returns {{ ok: true } | { ok: false, reason: string }}
 */
export function verifyAttestationPack(pack, options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  if (!pack || typeof pack !== 'object' || Array.isArray(pack)) return fail('PACK_FIELDS', 'the pack is not an object');
  if (pack.signatureEnvelope === undefined) return verifyClassicalDigest(pack, opts.classicalPublicKey);
  return verifyDual(pack, opts);
}
