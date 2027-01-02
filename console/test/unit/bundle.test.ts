import assert from 'node:assert/strict';
import { appendFileSync, copyFileSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { POLICY } from '../../fake/server.ts';
import { check, HASHES, program } from '../../scripts/esbuild.mjs';
import { allowed } from '../../scripts/packages.mjs';

const root = join(import.meta.dirname, '../..');
const read = (path: string) => readFileSync(join(root, path), 'utf8');

test('the fake server sends the policy of the contract', () => {
  const contract = read('../docs/reference/contracts.md');
  assert.ok(contract.replace(/\s+/g, ' ').includes(POLICY), 'docs/reference/contracts.md has another Content-Security-Policy');
});

test('no page reaches into the fake server, the demo or the tests', () => {
  for (const file of readdirSync(join(root, 'src'), { recursive: true, encoding: 'utf8' }).filter((f) => /\.tsx?$/.test(f))) {
    assert.doesNotMatch(read(`src/${file}`), /from '\.\.\/(fake|demo|test)/, file);
  }
});

test('the built files hold nothing of the fake server or the demo, nothing inline and no other host', {
  skip: !existsSync(join(root, 'dist')) && 'not built',
}, () => {
  const files = readdirSync(join(root, 'dist'), { recursive: true, encoding: 'utf8' }).filter((f) => /\.(js|css|html|svg)$/.test(f));
  assert.ok(files.length >= 5, String(files));
  for (const file of files) {
    const text = read(`dist/${file}`);
    assert.doesNotMatch(text, /Bob Example|Alice Example|corp\/1042|The fake sluis|sluis\.example\.org|made-up people|demo-line|Go on, signed in again/, file);
    if (file !== 'index.html') assert.match(file, /^assets\/[a-z-]+-[0-9a-f]{16}\.\w+$/);
  }
  const index = read('dist/index.html');
  assert.doesNotMatch(index, /<style|<script(?![^>]* src=)|\son\w+=|https?:|data:/i);
});

test('a licence is allowed when every part that must hold is one of the four', () => {
  for (const ok of ['MIT', 'ISC', 'Apache-2.0', 'BSD-3-Clause', '(MIT OR GPL-3.0)', 'Apache-2.0 AND BSD-3-Clause']) assert.ok(allowed(ok), ok);
  for (const no of ['MPL-2.0', 'GPL-3.0-only', 'MIT AND GPL-3.0', '', 'UNLICENSED', 'SEE LICENSE IN x']) assert.ok(!allowed(no), no);
});

test('esbuild runs only as the program that the list names', () => {
  assert.equal(JSON.parse(read('package.json')).devDependencies.esbuild, HASHES.version);
  const installed = program();
  assert.equal(check(installed), installed);
  const dir = mkdtempSync(join(tmpdir(), 'console-esbuild-'));
  try {
    const changed = join(dir, 'esbuild');
    copyFileSync(installed, changed);
    assert.equal(check(changed), changed);
    appendFileSync(changed, 'x');
    assert.throws(() => check(changed), /is not the program of esbuild .* so it does not run: its SHA-256 is [0-9a-f]{64}, and the list has [0-9a-f]{64}/);
    // The program of another system, and a system that is not in the list.
    assert.throws(() => check(installed, process.arch === 'x64' ? 'linux-arm64' : 'linux-x64'), /so it does not run/);
    for (const other of ['aix-ppc64', 'version']) assert.throws(() => check(installed, other), /has no hash of the program/);
  } finally {
    rmSync(dir, { recursive: true });
  }
});
