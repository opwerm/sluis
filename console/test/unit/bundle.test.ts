import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { POLICY } from '../../fake/server.ts';
import { allowed } from '../../scripts/packages.mjs';

const root = join(import.meta.dirname, '../..');
const read = (path: string) => readFileSync(join(root, path), 'utf8');

test('the fake server sends the policy of the contract', () => {
  const contract = read('../docs/reference/contracts.md');
  assert.ok(contract.replace(/\s+/g, ' ').includes(POLICY), 'docs/reference/contracts.md has another Content-Security-Policy');
});

test('no page reaches into the fake server or the tests', () => {
  for (const file of readdirSync(join(root, 'src'), { recursive: true, encoding: 'utf8' }).filter((f) => /\.tsx?$/.test(f))) {
    assert.doesNotMatch(read(`src/${file}`), /from '\.\.\/(fake|test)/, file);
  }
});

test('the built files hold nothing of the fake server, nothing inline and no other host', { skip: !existsSync(join(root, 'dist')) && 'not built' }, () => {
  const files = readdirSync(join(root, 'dist'), { recursive: true, encoding: 'utf8' }).filter((f) => /\.(js|css|html|svg)$/.test(f));
  assert.ok(files.length >= 5, String(files));
  for (const file of files) {
    const text = read(`dist/${file}`);
    assert.doesNotMatch(text, /Bob Example|corp\/1042|The fake sluis/, file);
    if (file !== 'index.html') assert.match(file, /^assets\/[a-z-]+-[0-9a-f]{16}\.\w+$/);
  }
  const index = read('dist/index.html');
  assert.doesNotMatch(index, /<style|<script(?![^>]* src=)|\son\w+=|https?:|data:/i);
});

test('a licence is allowed when every part that must hold is one of the four', () => {
  for (const ok of ['MIT', 'ISC', 'Apache-2.0', 'BSD-3-Clause', '(MIT OR GPL-3.0)', 'Apache-2.0 AND BSD-3-Clause']) assert.ok(allowed(ok), ok);
  for (const no of ['MPL-2.0', 'GPL-3.0-only', 'MIT AND GPL-3.0', '', 'UNLICENSED', 'SEE LICENSE IN x']) assert.ok(!allowed(no), no);
});
