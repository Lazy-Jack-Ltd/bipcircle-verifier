// A fully shaped synthetic attestation world for the VERIFIERFIX2 tests (D-1044).
// Everything a real anchor carries is here: a validated tesSUCCESS transaction with its hash, ledger index and
// close time, a v2 witness of signed balance seals (each naming its tenant inside the signed bytes), the bank
// service key list, XRPL obligations read at a named ledger and an Ethereum chain whose blocks have timestamps.
// No socket is opened. `requests` records every JSON-RPC call the verifier made, so a test can ask what was read.
import crypto from 'node:crypto';

import { buildCanonicalInput } from '../../src/canonical.js';
import { computeMerkleRootForVersion, leafDigest } from '../../src/merkle.js';

export const TENANT = 'vfix2-tenant';
export const PUBLISHER = 'rVfix2Publisher000000000000000000';
export const XRPL_ISSUER = 'rVfix2TokenIssuer00000000000000000';
export const ETH_CONTRACT = '0x00000000000000000000000000000000000000e1';
export const KID = 'projects/p/locations/l/keyRings/r/cryptoKeys/vfix2-signer/cryptoKeyVersions/1';
export const KID_PATTERN = '^projects/p/locations/l/keyRings/r/cryptoKeys/vfix2-signer/cryptoKeyVersions/\\d+$';
export const BANK_URL = 'https://bank-service-vfix2.example';
export const TX_HASH = 'AB'.repeat(32);
export const RIPPLE_EPOCH_OFFSET_S = 946684800;
export const ETH_GENESIS_S = 1600000000;
export const ETH_SLOT_S = 12;
const ENDPOINT = '/v1/balance';
const hex = (s) => Buffer.from(s, 'utf8').toString('hex').toUpperCase();

/** Block n of the synthetic chain: one block per 12 s slot, with the slots in `missed` left empty. */
export function ethBlockTime(n, missed = new Set()) {
  let slot = n;
  for (const m of [...missed].sort((a, b) => a - b)) {
    if (m <= slot) slot += 1;
  }
  return ETH_GENESIS_S + slot * ETH_SLOT_S;
}

/** The registry entry the world was built for: pinned keys, publisher, tokens and reserve accounts. */
export function registryFor(world, over = {}) {
  return {
    tenants: [{
      tenantId: TENANT,
      bipcircleTenantId: TENANT,
      xrplPublishingAccount: PUBLISHER,
      bankServices: [{ label: 'vfix2', bankServiceUrl: BANK_URL, kidPattern: KID_PATTERN }],
      tokens: world.tokens,
      reserveAccounts: world.reserveAccounts,
      ...over,
    }],
  };
}

/**
 * sealSpecs: [{ payload: {...balance fields}, tenantId?, signedAt?, envelopeSignedAt? }]. `payload.asOf` defaults to
 * signedAt; pass `asOf: undefined` to leave it out of the signed bytes.
 */
export function makeWorld({
  asOfDate = '2026-12-09',
  closeIso = `${asOfDate}T23:05:11Z`,
  ledgerIndex = 358903,
  sealSpecs = [{ payload: { provider: 'bank-a', currency: 'GBP', availableBalance: '1000.00' } }],
  xrplObligations = { TVV: '400' },
  ethSupplyMinor = 500n * 10n ** 18n,
  tokens = [
    { label: 'TVV-XRPL', chain: 'xrpl', issuer: XRPL_ISSUER, currency: 'TVV', decimals: 2, reserveCurrency: 'GBP' },
    { label: 'TVETH', chain: 'ethereum', contract: ETH_CONTRACT, decimals: 18, currency: 'GBP', reserveCurrency: 'GBP' },
  ],
  reserveAccounts = [{ label: 'bank-a GBP', currency: 'GBP', provider: 'bank-a', bankAccountId: null }],
  txEdit = (r) => r,
  missedSlots = new Set(),
} = {}) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const seals = [];
  const leaves = [];
  sealSpecs.forEach((spec, i) => {
    const eventId = `00000000-0000-4000-8000-${String(i + 1).padStart(12, '0')}`;
    const signedAt = spec.signedAt || `${asOfDate}T22:00:0${i}.000Z`;
    const payload = { type: 'balance', endpoint: ENDPOINT, asOf: signedAt, ...spec.payload };
    if ('asOf' in spec.payload && spec.payload.asOf === undefined) delete payload.asOf;
    const built = buildCanonicalInput({ payload, tenantId: spec.tenantId || TENANT, eventId, signedAt, endpoint: ENDPOINT });
    // VERIFIERFIX3 (REQ-VFIX3-004): `dropSigned` leaves fields out of the SIGNED bytes (an older or foreign signer's
    // shape), so a test can ask what the verifier does with a genuinely signed seal that never named them.
    const canonical = spec.dropSigned ? JSON.stringify(Object.fromEntries(Object.entries(JSON.parse(built)).filter(([k]) => !spec.dropSigned.includes(k)))) : built;
    const bytes = Buffer.from(canonical, 'utf8');
    const sig = crypto.sign('sha256', bytes, { key: privateKey, dsaEncoding: 'der' });
    seals.push({ eventId, signedAt: spec.envelopeSignedAt || signedAt, canonicalInput: bytes.toString('base64'), signature: sig.toString('base64'), publicKeyId: KID });
    leaves.push(leafDigest(bytes));
  });
  const sealMerkleRoot = computeMerkleRootForVersion(leaves, 'v2');
  const witnessUrl = `https://witnesses.example/${TENANT}/${asOfDate}.json`;
  const witnessJson = JSON.stringify({ protocolVersion: 'v2', asOfDate, tenantId: TENANT, bankServicePublicKeyId: KID, sealMerkleRoot, sealCount: seals.length, seals });
  const witnessSha256 = crypto.createHash('sha256').update(witnessJson, 'utf8').digest('hex');
  const jwk = publicKey.export({ format: 'jwk' });
  const jwks = { keys: [{ kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, use: 'sig', alg: 'ES256', kid: KID }] };
  const memo5 = { protocolVersion: 'v2', sealMerkleRoot, witnessSha256, bankServicePublicKeyId: KID, sealCount: seals.length, witnessUrl };
  const record = ['v2', asOfDate, 'xrpl-testnet', `gbp.${XRPL_ISSUER}`, 'GBP', 'balanced', 'null', 'null', 'null', 'null', `${asOfDate}_${TENANT}`].join('|');
  const closeS = Date.parse(closeIso) / 1000;
  const txResult = txEdit({
    Account: PUBLISHER,
    hash: TX_HASH,
    ledger_index: ledgerIndex,
    date: closeS - RIPPLE_EPOCH_OFFSET_S,
    validated: true,
    meta: { TransactionResult: 'tesSUCCESS' },
    Memos: [
      { Memo: { MemoType: hex('treasury-attestation-v1'), MemoData: hex(record) } },
      { Memo: { MemoType: hex('reserve-verifier-v1'), MemoData: hex(JSON.stringify(memo5)) } },
    ],
  });
  const headBlock = Math.ceil((closeS - ETH_GENESIS_S) / ETH_SLOT_S) + 50;
  const requests = [];
  const answer = (body) => ({ ok: true, status: 200, json: async () => body });

  const rpc = (body) => {
    if (body.method === 'tx') return { result: txResult };
    if (body.method === 'gateway_balances') {
      return { result: { account: XRPL_ISSUER, obligations: xrplObligations, ledger_index: body.params[0].ledger_index, validated: true, status: 'success' } };
    }
    if (body.method === 'eth_getBlockByNumber') {
      const tag = body.params[0];
      const n = tag === 'latest' ? headBlock : Number.parseInt(tag, 16);
      if (n > headBlock) return { jsonrpc: '2.0', id: 1, result: null };
      return { jsonrpc: '2.0', id: 1, result: { number: `0x${n.toString(16)}`, timestamp: `0x${ethBlockTime(n, missedSlots).toString(16)}` } };
    }
    if (body.method === 'eth_call') return { jsonrpc: '2.0', id: 1, result: `0x${ethSupplyMinor.toString(16).padStart(64, '0')}` };
    throw new Error(`world: unexpected method ${body.method}`);
  };

  const fetchImpl = async (url, opts) => {
    if (String(url).includes('.well-known/bank-service-keys')) return answer(jwks);
    if (url === witnessUrl) {
      const b = Buffer.from(witnessJson, 'utf8');
      return { ok: true, status: 200, arrayBuffer: async () => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) };
    }
    const body = JSON.parse(opts.body);
    requests.push(body);
    return answer(rpc(body));
  };
  return { fetchImpl, requests, tokens, reserveAccounts, closeS, headBlock };
}
