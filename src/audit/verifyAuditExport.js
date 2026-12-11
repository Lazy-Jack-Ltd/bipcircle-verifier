#!/usr/bin/env node
/**
 * Offline verifier of a BIPCircle audit chain export and of a signed evidence pack (AUDITEXPORT, REQ-AUDEXP-006 to REQ-AUDEXP-009,
 * REQ-AUDEXP-019, D-870). The key id is pinned on every key source: given with --key-id, or the kid of the key set entry.
 * The command is bipcircle-verify-audit (bin/bipcircle-verify-audit.js); USAGE below is its help.
 *
 * Standalone: Node 20 or later and the three files of this folder, nothing else. No network unless you ask it to fetch the published key
 * (--fetch-public-key or --fetch-jwks, https only). No shared secret. The key is NEVER taken from the file being verified: you give it.
 */
import { readFileSync } from 'node:fs';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { Break, verifyChainExport, verifyEvidencePack } from './verifyCore.js';

export const USAGE = `bipcircle-verify-audit: check a BIPCircle audit chain export or signed evidence pack offline

USAGE:
  bipcircle-verify-audit --export chain.json   --public-key audit-chain-signer-v1.pem --key-id <key version name>
  bipcircle-verify-audit --export chain.json   --fetch-public-key https://storage.googleapis.com/<bucket>/audit-chain-signer/v1.pem --key-id <key version name>
  bipcircle-verify-audit --evidence pack.json  --jwks key-set.json [--key-id <key version name>]   (a key set whose kid is the key version name)

OPTIONS:
  --key-id <key version name>  the id of the key you trust; the head must name exactly this id. Required with a bare public key
                               (--public-key, --fetch-public-key). With a key set, the key of this id is used; without it, the
                               key whose kid the head names
  --fetch-jwks <https url>     fetch a key set instead of reading a file
  --accept-marker <position>   a remediation marker you accept (repeatable; never accepted silently)
  --json                       one JSON line out
  -h, --help                   show this help

EXIT CODES:
  0   PASS
  1   FAIL, the first break named (code, position, reason)
  2   the check could not run (usage, unreadable file, no key)
`;

const VALUE_FLAGS = new Set(['--export', '--evidence', '--public-key', '--key-id', '--jwks', '--fetch-jwks', '--fetch-public-key', '--accept-marker']);
const BOOLEAN_FLAGS = new Set(['--json']);

export class UsageError extends Error {}

export function parseArgs(argv) {
  const args = { accept: new Set() };
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i];
    if (BOOLEAN_FLAGS.has(flag)) { args[flag.slice(2)] = true; continue; }
    if (!VALUE_FLAGS.has(flag) || i + 1 >= argv.length) throw new UsageError(`unknown or incomplete option ${flag}`);
    const value = argv[i += 1];
    if (flag === '--accept-marker') args.accept.add(Number(value));
    else args[flag.slice(2)] = value;
  }
  if (Boolean(args.export) === Boolean(args.evidence)) throw new UsageError('give exactly one of --export or --evidence');
  const keySources = ['public-key', 'jwks', 'fetch-jwks', 'fetch-public-key'].filter((k) => args[k]);
  if (keySources.length !== 1) throw new UsageError('give exactly one key: --public-key, --fetch-public-key, --jwks or --fetch-jwks');
  // REQ-AUDEXP-019 (D-870): a bare public key carries no id, so the id it is trusted under must be given; the head is then held to it.
  const bareKey = Boolean(args['public-key'] || args['fetch-public-key']);
  if (bareKey && !args['key-id']) throw new UsageError('a bare public key needs --key-id <key version name>: the head must name the key you trust');
  return args;
}

/** The one key of a key set with this id. Two keys with one id are refused (a key substitution). */
function keyFromSet(set, keyId, label) {
  const keys = Array.isArray(set?.keys) ? set.keys.filter((k) => k && k.kid === keyId) : [];
  if (keys.length > 1) throw new UsageError(`${label} holds two keys with id ${keyId}`);
  if (keys.length === 0) throw new Break('KEY_NOT_FOUND', `${label} has no key with the id the head names (${keyId}): this file was not signed by a published key`);
  return { key: crypto.createPublicKey({ key: keys[0], format: 'jwk' }), keyId, label: `${label} key ${keyId}` };
}

/** The text at an https address (the published key or key set). Anything but https, or an answer that is not 200, refuses. */
async function fetchText(url, fetchImpl) {
  if (!/^https:\/\//.test(url)) throw new UsageError('a key is fetched from an https address only');
  const res = await fetchImpl(url);
  if (!res.ok) throw new UsageError(`the key at ${url} answered ${res.status}`);
  return res.text();
}

/** The key the stranger trusts, from the source they named. The head is read only for the id of the key to look up. */
export async function trustedKeyOf(args, headKeyId, fetchImpl = globalThis.fetch) {
  if (args['public-key']) {
    return { key: crypto.createPublicKey(readFileSync(args['public-key'], 'utf8')), keyId: args['key-id'], label: `the key in ${args['public-key']}` };
  }
  if (args['fetch-public-key']) {
    const url = args['fetch-public-key'];
    return { key: crypto.createPublicKey(await fetchText(url, fetchImpl)), keyId: args['key-id'], label: `the key at ${url}` };
  }
  const kid = args['key-id'] ?? headKeyId; // a key set names its own ids; a pinned --key-id is looked up instead of the head's
  if (args.jwks) return keyFromSet(JSON.parse(readFileSync(args.jwks, 'utf8')), kid, args.jwks);
  return keyFromSet(JSON.parse(await fetchText(args['fetch-jwks'], fetchImpl)), kid, args['fetch-jwks']);
}

const headKeyIdOf = (doc) => (doc?.success === true ? doc.data : doc)?.signedHead?.payload?.keyId ?? null;

/** Runs one verification. @returns {Promise<{exit: number, result: object}>} */
export async function run(argv, { fetchImpl } = {}) {
  let args;
  try {
    args = parseArgs(argv);
    const doc = JSON.parse(readFileSync(args.export ?? args.evidence, 'utf8'));
    const trusted = await trustedKeyOf(args, headKeyIdOf(doc), fetchImpl);
    const outcome = args.export ? verifyChainExport(doc, trusted, args.accept) : verifyEvidencePack(doc, trusted);
    return { exit: 0, json: args.json, result: { verdict: 'PASS', ...summaryOf(outcome) } };
  } catch (err) {
    if (err instanceof Break) return { exit: 1, json: args?.json, result: { verdict: 'FAIL', code: err.code, position: err.position, reason: err.message } };
    return { exit: 2, json: args?.json, result: { verdict: 'ERROR', reason: err.message } };
  }
}

function summaryOf(outcome) {
  const h = outcome.head;
  const base = { tenantId: h.tenantId, keyId: h.keyId, signAlgorithm: h.signAlgorithm, issuedAt: h.issuedAt };
  if (h.kind === 'audit_chain_head') return { ...base, firstPosition: h.firstPosition, lastPosition: h.lastPosition, rows: outcome.rows, hiddenRows: outcome.hidden, headHash: h.headHash, markersAccepted: outcome.markers };
  return { ...base, resourceType: h.resourceType, resourceId: h.resourceId, bodyDigest: h.bodyDigest };
}

function print({ json, result }) {
  if (json) { process.stdout.write(`${JSON.stringify(result)}\n`); return; }
  for (const [k, v] of Object.entries(result)) if (v !== null && v !== undefined) process.stdout.write(`${k}: ${Array.isArray(v) ? v.join(', ') : v}\n`);
}

/** The command line: help, or one verification printed. @returns {Promise<number>} the exit code */
export async function main(argv) {
  if (argv.includes('--help') || argv.includes('-h')) {
    process.stdout.write(USAGE);
    return 0;
  }
  const outcome = await run(argv);
  print(outcome);
  return outcome.exit;
}

const isMain = process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url;
if (isMain) process.exitCode = await main(process.argv.slice(2));
