// The registryIdentity.test.js evidence world, moved here unchanged (VERIFIERFIX2 pure move, so that file stays under
// its size ceiling). Only `export` was added to each top-level declaration. After the move, VERIFIERFIX2 gave the
// world the real anchor shape (anchorShape.js): a validated tesSUCCESS tx with hash and close time, obligations at
// the asked ledger, and Ethereum blocks for the at-height supply read.
import crypto from 'node:crypto';

import { buildCanonicalInput } from '../../src/canonical.js';
import { computeMerkleRoot, leafDigest } from '../../src/merkle.js';
import { anchoredTx, xrplAtHeight, ethBlockAnswer } from './anchorShape.js';

// ── Fixture constants ────────────────────────────────────────────────────
export const PIN = 'acme-sandbox';
export const PLATFORM_TENANT = 'acme-sandbox';
export const DATE = '2026-09-19';
export const ENDPOINT = '/v1/balance';
export const KID = 'projects/p/locations/l/keyRings/bank-service-signers/cryptoKeys/acme-signer/cryptoKeyVersions/1';
export const KID_PATTERN = '^projects/p/locations/l/keyRings/bank-service-signers/cryptoKeys/acme-signer/cryptoKeyVersions/\\d+$';
export const TXHASH = 'A'.repeat(64);
export const BANK_URL = 'https://bank-service-acme.example';
export const WITNESS_URL = `https://storage.googleapis.com/witnesses/${PLATFORM_TENANT}/${DATE}.json`;

// THE THREE IDENTITIES — deliberately different strings.
export const PUBLISHING_ACCOUNT = 'rPUBLISHacct0000000000000000000000';
export const XRPL_TOKEN_ISSUER = 'rISSUERtoken00000000000000000000000';
export const ETH_CONTRACT = '0x1111111111111111111111111111111111111111';

/** A combined-row record binds to the GBP cell whatever tokens it holds. */
export function combinedRecord({ verdict = 'balanced', currency = 'GBP', date = DATE } = {}) {
  return `v2|${date}|combined|combined:${currency}|${currency}|${verdict}|1000.00|1000.00|1000.00|0|${date}_${PLATFORM_TENANT}_combined_${currency}`;
}

/**
 * Build a coherent evidence world: 1 GBP balance seal of £1,000.00, a witness
 * committing to it, a JWKS holding the signing key, and an XRPL tx anchoring
 * the witness. Callers override the pieces each test is about.
 */
export function makeWorld({
  txAccount = PUBLISHING_ACCOUNT,
  witnessTenantId = PLATFORM_TENANT,
  canonicalRecord = combinedRecord(),
  bankBalance = '1000.00',
  xrplObligations = '500',
  ethSupplyHex = null,
} = {}) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });

  const eventId = '00000000-0000-4000-8000-000000000001';
  const signedAt = `${DATE}T10:00:00.000Z`;
  const payload = {
    type: 'balance',
    provider: 'mock',
    currency: 'GBP',
    availableBalance: bankBalance,
    asOf: signedAt,
  };
  const canonical = buildCanonicalInput({ payload, tenantId: witnessTenantId, eventId, signedAt, endpoint: ENDPOINT });
  const canonicalBytes = Buffer.from(canonical, 'utf8');
  const sig = crypto.sign('sha256', canonicalBytes, { key: privateKey, dsaEncoding: 'der' });
  const seals = [{
    eventId,
    signedAt,
    canonicalInput: canonicalBytes.toString('base64'),
    signature: sig.toString('base64'),
    publicKeyId: KID,
  }];
  const sealMerkleRoot = computeMerkleRoot([leafDigest(canonicalBytes)]);

  const witness = {
    protocolVersion: 'v1',
    asOfDate: DATE,
    tenantId: witnessTenantId,
    bankServicePublicKeyId: KID,
    sealMerkleRoot,
    sealCount: seals.length,
    seals,
  };
  const witnessJson = JSON.stringify(witness);
  const witnessSha256 = crypto.createHash('sha256').update(witnessJson, 'utf8').digest('hex');

  const jwk = publicKey.export({ format: 'jwk' });
  const jwks = { keys: [{ kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, use: 'sig', alg: 'ES256', kid: KID }] };

  const memo5 = {
    protocolVersion: 'v1',
    sealMerkleRoot,
    witnessSha256,
    bankServicePublicKeyId: KID,
    sealCount: seals.length,
    witnessUrl: WITNESS_URL,
  };
  const hex = (s) => Buffer.from(s, 'utf8').toString('hex').toUpperCase();
  const xrplTx = {
    result: anchoredTx({
      Account: txAccount,
      ledger_index: 999,
      Memos: [
        ...(canonicalRecord ? [{ Memo: { MemoType: hex('treasury-attestation-v1'), MemoData: hex(canonicalRecord) } }] : []),
        { Memo: { MemoType: hex('reserve-verifier-v1'), MemoData: hex(JSON.stringify(memo5)) } },
      ],
    }, { txHash: TXHASH, asOfDate: DATE }),
  };

  const fetchImpl = async (url, opts) => {
    if (typeof url === 'string' && url.includes('.well-known/bank-service-keys')) {
      return { ok: true, json: async () => jwks };
    }
    if (url === WITNESS_URL) {
      const b = Buffer.from(witnessJson, 'utf8');
      return { ok: true, arrayBuffer: async () => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) };
    }
    let body = {};
    try { body = JSON.parse(opts?.body || '{}'); } catch { /* not JSON */ }
    if (body.method === 'gateway_balances') {
      return { ok: true, json: async () => xrplAtHeight(body, { TVV: xrplObligations }) };
    }
    if (body.method === 'eth_getBlockByNumber') {
      return { ok: true, json: async () => ethBlockAnswer(body, DATE) };
    }
    if (body.method === 'eth_call') {
      return { ok: true, json: async () => ({ result: ethSupplyHex || '0x0' }) };
    }
    return { ok: true, json: async () => xrplTx };
  };

  return { fetchImpl };
}
