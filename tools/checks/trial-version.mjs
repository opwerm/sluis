#!/usr/bin/env node
// The page of the trial names the newest released version: its download commands hold full release addresses. The
// version is the first heading of CHANGELOG.md that is not "Unreleased", so the pull request that renames
// "## Unreleased" to the next version changes the page too.
//
// usage: tools/checks/trial-version.mjs [repo-root]
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { reporter, repoRoot } from './lib.mjs';

const PAGE = 'docs/runtimes/trial.md';
const r = reporter('check-trial-version');
const root = repoRoot();
const read = (path) => {
  try {
    return readFileSync(join(root, path), 'utf8');
  } catch {
    r.error(`${path}: cannot be read`);
    return '';
  }
};

const version = read('CHANGELOG.md').match(/^## \[?(\d+\.\d+\.\d+[0-9A-Za-z.+-]*)/m)?.[1];
if (!version) r.error('CHANGELOG.md: no heading with a version');

const page = read(PAGE);
const named = [
  ...page.matchAll(/releases\/download\/v([0-9][^/\s]*)\//g),
  ...page.matchAll(/sluis-trial_([0-9][0-9A-Za-z.+-]*?)(?=\.tar\.gz|[^0-9A-Za-z.+-]|$)/gm),
];
if (!page.includes('releases/download/v')) r.error(`${PAGE}: no download address of a release`);
for (const m of named) {
  if (version && m[1] !== version) {
    const line = page.slice(0, m.index).split('\n').length;
    r.error(`${PAGE}:${line}: names version ${m[1]}, the newest in CHANGELOG.md is ${version}`);
  }
}
r.finish(named.length, 'places that name the version');
