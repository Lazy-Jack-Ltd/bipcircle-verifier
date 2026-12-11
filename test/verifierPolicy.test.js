// REQ-VFIX2-008 (D-NEW-VERIFIERFIX2): the verifier's time windows and search limits live in src/config/verifierPolicy.json,
// checked against its closed schema when the module loads. A bad value stops the process at load, never at first use.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, copyFileSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { POLICY, validatePolicy } from '../src/config/policy.js';

const CONFIG_DIR = new URL('../src/config/', import.meta.url);
const SHIPPED = JSON.parse(readFileSync(new URL('verifierPolicy.json', CONFIG_DIR), 'utf8'));
const SCHEMA = JSON.parse(readFileSync(new URL('verifierPolicy.schema.json', CONFIG_DIR), 'utf8'));
const META = JSON.parse(readFileSync(new URL('verifierPolicy.meta.json', CONFIG_DIR), 'utf8'));

/** Loads a copy of policy.js beside `policyJson` in a fresh process; returns { ok, stderr }. */
function loadInChild(policyJson) {
  const dir = mkdtempSync(join(tmpdir(), 'vfix2-policy-'));
  try {
    copyFileSync(new URL('policy.js', CONFIG_DIR), join(dir, 'policy.mjs'));
    copyFileSync(new URL('verifierPolicy.schema.json', CONFIG_DIR), join(dir, 'verifierPolicy.schema.json'));
    writeFileSync(join(dir, 'verifierPolicy.json'), typeof policyJson === 'string' ? policyJson : JSON.stringify(policyJson));
    try {
      execFileSync(process.execPath, [join(dir, 'policy.mjs')], { stdio: 'pipe', env: {} });
      return { ok: true, stderr: '' };
    } catch (err) {
      return { ok: false, stderr: String(err.stderr) };
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const withValue = (path, value) => {
  const copy = structuredClone(SHIPPED);
  const keys = path.split('.');
  let at = copy;
  for (const k of keys.slice(0, -1)) at = at[k];
  if (value === undefined) delete at[keys.at(-1)]; else at[keys.at(-1)] = value;
  return copy;
};

describe('REQ-VFIX2-008 verifier policy config is validated at load', () => {
  test('REQ-VFIX2-008 the shipped policy loads, is frozen and passes its schema', () => {
    assert.deepEqual(validatePolicy(SHIPPED, SCHEMA), SHIPPED);
    assert.ok(Object.isFrozen(POLICY) && Object.isFrozen(POLICY.anchorFreshness));
    assert.equal(POLICY.sealFreshness.maxSealAgeHours, 48);
    assert.equal(POLICY.sealFreshness.balanceEndpoint, '/v1/balance');
    assert.equal(POLICY.ethBlockSearch.maxSteps, 64);
  });

  test('REQ-VFIX2-008 the meta file names the config, its schema, decision and requirements', () => {
    assert.equal(META.config, 'verifierPolicy.json');
    assert.equal(META.schema, 'verifierPolicy.schema.json');
    assert.equal(META.decision, 'D-NEW-VERIFIERFIX2');
    assert.ok(META.requirements.includes('REQ-VFIX2-001') && META.requirements.includes('REQ-VFIX2-008'));
  });

  test('REQ-VFIX2-008 the shipped policy loads in a fresh process (control for the refusals below)', () => {
    assert.deepEqual(loadInChild(SHIPPED), { ok: true, stderr: '' });
  });

  for (const [name, bad] of [
    ['a missing window', withValue('anchorFreshness.maxAsOfDistanceHours', undefined)],
    ['a zero window', withValue('anchorFreshness.maxAsOfDistanceHours', 0)],
    ['a window given as text', withValue('anchorFreshness.maxAsOfDistanceHours', '48')],
    ['a window of a year', withValue('anchorFreshness.maxAsOfDistanceHours', 8760)],
    ['a fractional seal age', withValue('sealFreshness.maxSealAgeHours', 1.5)],
    ['an empty balance endpoint', withValue('sealFreshness.balanceEndpoint', '')],
    ['a step limit of zero', withValue('ethBlockSearch.maxSteps', 0)],
    ['an unknown top level key', { ...SHIPPED, skipFreshness: true }],
    ['an unknown nested key', withValue('anchorFreshness.disabled', true)],
    ['a __proto__ key', '{"__proto__":{"x":1},' + JSON.stringify(SHIPPED).slice(1)],
    ['a wrong schemaVersion', withValue('schemaVersion', 2)],
    ['text that is not JSON', '{ not json'],
  ]) {
    test(`REQ-VFIX2-008 the process stops at load on ${name}`, () => {
      const r = loadInChild(bad);
      assert.equal(r.ok, false);
      assert.match(r.stderr, /verifierPolicy/);
    });
  }
});
