/**
 * The Node pin is config/nodeRuntime.json. Every place that chooses the Node
 * this repo builds and tests with must name that same version. A Dockerfile,
 * workflow, engines field, lock root, .nvmrc or proof-runner default that
 * still says an older version fails this check.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SKIP = new Set(['node_modules', '.git', 'Documentation', 'dist', 'coverage', '.next']);

function read(rel) {
  return readFileSync(path.join(ROOT, rel), 'utf8');
}

function exists(rel) {
  return existsSync(path.join(ROOT, rel));
}

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    if (SKIP.has(name)) continue;
    const abs = path.join(dir, name);
    let st;
    try { st = statSync(abs); } catch { continue; }
    if (st.isDirectory()) walk(abs, out);
    else out.push(abs);
  }
  return out;
}

function cloudFunctionMajor(dirRel) {
  const deploy = dirRel ? `${dirRel}/deploy.sh` : 'deploy.sh';
  if (!exists(deploy)) return null;
  const majors = [...read(deploy).matchAll(/--runtime=nodejs(\d+)/g)].map((m) => m[1]);
  return majors.length ? majors[0] : null;
}

function engineWant(dirRel, pin, version, major) {
  // The published package tells its users libraryEngines; it is tested on version.
  if (dirRel === '' && pin.libraryEngines) return { want: pin.libraryEngines, note: '' };
  const fnMajor = cloudFunctionMajor(dirRel);
  if (fnMajor) return { want: major, note: fnMajor === major ? '' : `deploy.sh runtime is nodejs${fnMajor}` };
  if (pin.firebaseEngines && (dirRel === 'functions' || dirRel.endsWith('/functions'))) return { want: pin.firebaseEngines, note: '' };
  return { want: version, note: '' };
}

function problems() {
  const pin = JSON.parse(read('config/nodeRuntime.json'));
  const version = pin.version;
  const major = String(version).split('.')[0];
  const found = [];
  const images = pin.images || {};
  const digest = '@sha256:[a-f0-9]{64}$';
  if (!/^[0-9]+\.[0-9]+\.[0-9]+$/.test(version)) found.push(`pin version ${version} is not major.minor.patch`);
  for (const [name, prefix] of [['alpine', `node:${version}-alpine`], ['debian', `node:${version}`], ['slim', `node:${version}-slim`]]) {
    if (images[name] === undefined) continue;
    if (!new RegExp(`^${prefix.replace(/[.]/g, '\\.')}${digest}`).test(images[name])) {
      found.push(`images.${name} must be ${prefix} plus a sha256 digest`);
    }
  }
  if (images.distroless !== undefined && images.distroless !== `gcr.io/distroless/nodejs${major}-debian12`) {
    found.push(`images.distroless must be the nodejs${major} tag`);
  }
  const pinnedNodeImages = ['alpine', 'debian', 'slim'].map((k) => images[k]).filter(Boolean);

  if (!exists('.nvmrc')) found.push('.nvmrc is missing');
  else if (read('.nvmrc').trim() !== version) found.push(`.nvmrc is ${read('.nvmrc').trim()}`);
  if (exists('.node-version') && read('.node-version').trim() !== version) found.push('.node-version differs');

  if (exists('package.json')) {
    const node = JSON.parse(read('package.json')).engines?.node;
    const { want, note } = engineWant('', pin, version, major);
    if (note) found.push(`package.json ${note}`);
    if (node !== want) found.push(`root package.json engines.node is ${node ?? 'missing'}`);
  }

  const envPath = 'tools/proof-runner/config/environment.json';
  if (exists(envPath) && JSON.parse(read(envPath)).nodeVersion !== version) {
    found.push(`proof runner environment.json nodeVersion is ${JSON.parse(read(envPath)).nodeVersion}`);
  }
  for (const rel of ['tools/proof-runner/vm/first-boot.sh', 'tools/proof-runner/image/build-image.sh']) {
    if (!exists(rel)) continue;
    if (!read(rel).includes(`NODE_VERSION=\${NODE_VERSION:-${version}}`)) found.push(`${rel} default is not ${version}`);
  }
  if (exists('tools/proof-runner/CONTRACT.md') && !read('tools/proof-runner/CONTRACT.md').includes(`Node ${version}`)) {
    found.push('proof runner contract names another Node');
  }
  const deploy = 'templates/tenant-signing-function/deploy.sh';
  if (exists(deploy)) {
    const majors = [...read(deploy).matchAll(/--runtime=nodejs(\d+)/g)].map((m) => m[1]);
    if (majors.length === 0) found.push('tenant signing deploy.sh names no Node runtime');
    for (const m of majors) if (m !== major) found.push(`tenant signing deploy.sh runtime is nodejs${m}`);
  }

  for (const abs of walk(ROOT)) {
    const rel = path.relative(ROOT, abs);
    const base = path.basename(abs);
    if (base === 'package.json') {
      if (rel === 'package.json') continue;
      let pkg;
      try { pkg = JSON.parse(readFileSync(abs, 'utf8')); } catch { found.push(`${rel} is not json`); continue; }
      if (!pkg.engines || pkg.engines.node === undefined) continue;
      const dirRel = path.dirname(rel) === '.' ? '' : path.dirname(rel);
      const { want, note } = engineWant(dirRel, pin, version, major);
      if (note) found.push(`${rel} ${note}`);
      if (pkg.engines.node !== want) found.push(`${rel} engines.node is ${pkg.engines.node}`);
    } else if (base === 'package-lock.json') {
      let lock;
      try { lock = JSON.parse(readFileSync(abs, 'utf8')); } catch { continue; }
      const lockDir = path.dirname(rel) === '.' ? '' : path.dirname(rel);
      for (const [key, entry] of Object.entries(lock.packages || {})) {
        if (key.includes('node_modules') || !entry?.engines?.node) continue;
        const dirRel = key ? path.join(lockDir, key) : lockDir;
        const { want, note } = engineWant(dirRel, pin, version, major);
        if (note) found.push(`${rel} packages[${key || '.'}] ${note}`);
        if (entry.engines.node !== want) found.push(`${rel} packages[${key || '.'}] engines.node is ${entry.engines.node}`);
      }
    } else if (base === 'Dockerfile' || base.startsWith('Dockerfile')) {
      const lines = readFileSync(abs, 'utf8').split('\n');
      lines.forEach((line, i) => {
        const from = line.match(/^\s*FROM\s+(\S+)/);
        if (!from) return;
        const image = from[1];
        if (image.startsWith('node:')) {
          if (!pinnedNodeImages.includes(image)) found.push(`${rel}:${i + 1} FROM ${image}`);
        } else if (image.startsWith('gcr.io/distroless/nodejs')) {
          if (image !== images.distroless) found.push(`${rel}:${i + 1} FROM ${image}`);
        }
      });
    } else if ((() => { const parts = rel.split(path.sep); const at = parts.indexOf('.github'); return at >= 0 && parts[at + 1] === 'workflows'; })() && (base.endsWith('.yml') || base.endsWith('.yaml'))) {
      readFileSync(abs, 'utf8').split('\n').forEach((line, i) => {
        const m = line.match(/node-version:\s*['"]?([^'"\s#]+)['"]?/);
        if (m && m[1] !== version) found.push(`${rel}:${i + 1} node-version ${m[1]}`);
      });
    } else if (base === 'cloudbuild.yaml' || base === 'cloudbuild.yml') {
      readFileSync(abs, 'utf8').split('\n').forEach((line, i) => {
        const m = line.match(/name:\s*['"](node:[^'"]+)['"]/);
        if (m && m[1] !== images.debian) found.push(`${rel}:${i + 1} image ${m[1]}`);
      });
    } else if (base === 'firebase.json') {
      const runtimes = [...readFileSync(abs, 'utf8').matchAll(/"runtime"\s*:\s*"(nodejs\d+)"/g)].map((m) => m[1]);
      for (const runtime of runtimes) {
        if (runtime !== `nodejs${major}`) found.push(`${rel} runtime ${runtime}`);
      }
    } else if (base === 'arch-manifest.json') {
      let manifest;
      try { manifest = JSON.parse(readFileSync(abs, 'utf8')); } catch { continue; }
      const nodeVersion = manifest.runtime?.nodeVersion;
      if (nodeVersion !== undefined && nodeVersion !== major) found.push(`${rel} runtime.nodeVersion is ${nodeVersion}`);
    }
  }
  return found;
}

test('REQ-NODE26-002 (D-1938): every Node source matches config/nodeRuntime.json', () => {
  const found = problems();
  assert.deepEqual(found, [], found.join('\n'));
});
