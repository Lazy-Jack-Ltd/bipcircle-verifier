/**
 * ethBlockAtTime.js — the last Ethereum block whose timestamp is at or before a given time (VERIFIERFIX2 B1,
 * REQ-VFIX2-003, D-NEW-VERIFIERFIX2). verify() reads an ERC-20 totalSupply() at that block, so the supply it
 * compares is the supply when the XRPL anchor closed, not the supply today.
 *
 * Block timestamps strictly increase, so the answer is the unique block b with time(b) <= target < time(b + 1).
 * The search keeps that bracket (lo at or before, hi after) and narrows it, alternating an interpolation guess with
 * a plain halving so it always ends within about log2(height) reads. Every block answer must carry the number that
 * was asked for. Anything the node cannot answer, or a search that reaches its step limit, is
 * SUPPLY_HEIGHT_UNAVAILABLE: never a guessed block.
 */

'use strict';

import { heightUnavailable } from '../onchain.js';

const DEFAULT_FETCH_TIMEOUT_MS = 15000;

async function readBlock({ rpcUrl, tag, fetchImpl, timeoutMs }) {
  const res = await fetchImpl(rpcUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', method: 'eth_getBlockByNumber', params: [tag, false], id: 1 }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) throw heightUnavailable(`eth_getBlockByNumber(${tag}): HTTP ${res.status}`);
  const body = await res.json();
  const block = body && body.result;
  if (body.error || !block || typeof block.number !== 'string' || typeof block.timestamp !== 'string') {
    throw heightUnavailable(`eth_getBlockByNumber(${tag}) gave no block${body && body.error ? `: ${body.error.message}` : ''}`);
  }
  const number = Number.parseInt(block.number, 16);
  const time = Number.parseInt(block.timestamp, 16);
  if (!Number.isSafeInteger(number) || !Number.isSafeInteger(time) || (tag !== 'latest' && `0x${number.toString(16)}` !== tag)) {
    throw heightUnavailable(`eth_getBlockByNumber(${tag}) answered block ${JSON.stringify(block.number)}, not the block asked for`);
  }
  return { number, time };
}

function nextGuess(lo, hi, targetS, interpolate) {
  const span = hi.number - lo.number;
  const guess = interpolate
    ? lo.number + Math.floor(((targetS - lo.time) * span) / (hi.time - lo.time))
    : lo.number + Math.floor(span / 2);
  return Math.min(hi.number - 1, Math.max(lo.number + 1, guess));
}

/**
 * @param {{ rpcUrl: string, targetS: number, fetchImpl?: Function, maxSteps: number, timeoutMs?: number }} args
 *   targetS is a Unix time in seconds; maxSteps bounds the number of block reads.
 * @returns {Promise<number>} the block number
 */
export async function findEthBlockAtOrBefore({ rpcUrl, targetS, fetchImpl = fetch, maxSteps, timeoutMs = DEFAULT_FETCH_TIMEOUT_MS }) {
  if (!Number.isSafeInteger(targetS) || targetS <= 0) throw heightUnavailable(`no anchor close time to find a block for (${targetS})`);
  const read = (n) => readBlock({ rpcUrl, tag: n === 'latest' ? n : `0x${n.toString(16)}`, fetchImpl, timeoutMs });
  const head = await read('latest');
  if (head.time === targetS) return head.number;
  if (head.time < targetS) throw heightUnavailable(`the Ethereum node's newest block ${head.number} is older than the anchor close time`);
  const first = await read(0);
  if (first.time > targetS) throw heightUnavailable('the anchor close time is before the first block of this chain');
  let lo = first;
  let hi = head;
  let steps = 2;
  while (hi.number - lo.number > 1) {
    if (steps >= maxSteps) throw heightUnavailable(`no block found at the anchor close time within ${maxSteps} block reads`);
    const probe = await read(nextGuess(lo, hi, targetS, steps % 2 === 0));
    steps += 1;
    if (probe.time <= targetS) lo = probe; else hi = probe;
  }
  return lo.number;
}
