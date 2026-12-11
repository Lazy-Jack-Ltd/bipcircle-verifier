/**
 * policy.js — loads src/config/verifierPolicy.json at module load and checks it against its closed schema
 * (REQ-VFIX2-008, D-NEW-VERIFIERFIX2). A missing, unparseable or out of range value throws here, so importing the
 * verifier fails before any check runs. There is no environment or argument override: the policy ships with the
 * release.
 */

'use strict';

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function fail(path, why) {
  throw new Error(`verifierPolicy.json: ${path || '(root)'} ${why}`);
}

function checkScalar(value, schema, path) {
  if ('const' in schema && value !== schema.const) fail(path, `must be ${JSON.stringify(schema.const)}`);
  if (schema.type === 'integer' && !Number.isInteger(value)) fail(path, 'must be an integer');
  if (schema.type === 'string' && typeof value !== 'string') fail(path, 'must be a string');
  if (schema.minimum !== undefined && value < schema.minimum) fail(path, `must be at least ${schema.minimum}`);
  if (schema.maximum !== undefined && value > schema.maximum) fail(path, `must be at most ${schema.maximum}`);
  if (schema.minLength !== undefined && value.length < schema.minLength) fail(path, `must have at least ${schema.minLength} characters`);
}

function checkObject(value, schema, path) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) fail(path, 'must be an object');
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_KEYS.has(key)) fail(path, `has a forbidden key '${key}'`);
    if (key.startsWith('_')) continue;
    if (!(key in schema.properties)) fail(path, `has an unknown key '${key}'`);
  }
  for (const key of schema.required) {
    if (!Object.hasOwn(value, key)) fail(path, `is missing '${key}'`);
  }
  for (const [key, sub] of Object.entries(schema.properties)) {
    if (Object.hasOwn(value, key)) checkNode(value[key], sub, path ? `${path}.${key}` : key);
  }
}

function checkNode(value, schema, path) {
  if (schema.type === 'object') checkObject(value, schema, path);
  else checkScalar(value, schema, path);
}

/** Returns `policy` unchanged when it meets `schema`; throws naming the first bad path otherwise. */
export function validatePolicy(policy, schema) {
  checkNode(policy, schema, '');
  return policy;
}

function deepFreeze(o) {
  for (const v of Object.values(o)) if (v && typeof v === 'object') deepFreeze(v);
  return Object.freeze(o);
}

function readJson(name) {
  const text = readFileSync(join(HERE, name), 'utf8');
  if (/"(__proto__|constructor|prototype)"\s*:/.test(text)) fail('', `${name} has a forbidden key`);
  try {
    return JSON.parse(text);
  } catch (err) {
    return fail('', `${name} is not valid JSON (${err.message})`);
  }
}

export const POLICY = deepFreeze(validatePolicy(readJson('verifierPolicy.json'), readJson('verifierPolicy.schema.json')));
