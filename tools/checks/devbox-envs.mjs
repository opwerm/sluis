#!/usr/bin/env node
// The small devbox environments of the CI jobs (.github/devbox/<name>/) hold a part of the full one (devbox.json), at the
// same versions: a job then installs only the tools it uses, and people and CI still run the same builds of them. In each:
//   - devbox.json names packages of the full devbox.json only, each at its version; a package may have options of its own
//     here (`patch: never` for Python: devbox otherwise builds a patched copy, two minutes on a fresh runner);
//   - devbox.lock holds exactly those packages, each entry equal to the one in the full devbox.lock.
//
// After a change to the full files, or to the list of packages of a small one, `--write` makes the small files again.
//
// usage: tools/checks/devbox-envs.mjs [--write] [repo-root]
import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { reporter, repoRoot } from './lib.mjs';

const DIR = '.github/devbox';
const root = repoRoot();
const write = process.argv.includes('--write');
const r = reporter('check-devbox-envs');
const read = (path) => JSON.parse(readFileSync(join(root, path), 'utf8'));
// A package is a version, or an object that holds the version and options.
const version = (p) => (typeof p === 'string' ? p : p.version);
const text = (value) => `${JSON.stringify(value, null, 2)}\n`;

const full = read('devbox.json').packages;
const lock = read('devbox.lock');
// Entries that belong to no package (the nixpkgs that devbox itself uses) are in every lock file.
const shared = Object.entries(lock.packages).filter(([key]) => !Object.entries(full).some(([n, p]) => key === `${n}@${version(p)}`));

let envs = 0;
for (const entry of existsSync(join(root, DIR)) ? readdirSync(join(root, DIR), { withFileTypes: true }) : []) {
  if (!entry.isDirectory()) continue;
  envs++;
  const dir = `${DIR}/${entry.name}`;
  const config = read(`${dir}/devbox.json`);
  const names = Object.keys(config.packages);
  if (!names.length) r.error(`${dir}/devbox.json: names no package`);
  const unknown = names.filter((n) => !(n in full));
  for (const n of unknown) r.error(`${dir}/devbox.json: ${n} is not in the full devbox.json`);
  if (unknown.length) continue;
  if (write) config.packages = Object.fromEntries(names.map((n) => [n, typeof config.packages[n] === 'string' ? version(full[n]) : { ...config.packages[n], version: version(full[n]) }]));
  for (const n of names) {
    const [here, there] = [version(config.packages[n]), version(full[n])];
    if (here !== there) r.error(`${dir}/devbox.json: ${n} is ${here}, and ${there} in the full devbox.json`);
  }
  const keys = names.map((n) => `${n}@${version(full[n])}`);
  const missing = keys.filter((k) => !(k in lock.packages));
  for (const k of missing) r.error(`devbox.lock: no entry for ${k}`);
  if (missing.length) continue;
  const packages = Object.fromEntries([...shared, ...keys.map((k) => [k, lock.packages[k]])].sort(([a], [b]) => (a < b ? -1 : 1)));
  const want = text({ ...lock, packages });
  if (write) {
    writeFileSync(join(root, dir, 'devbox.json'), text(config));
    writeFileSync(join(root, dir, 'devbox.lock'), want);
  } else if (!existsSync(join(root, dir, 'devbox.lock')) || readFileSync(join(root, dir, 'devbox.lock'), 'utf8') !== want) {
    r.error(`${dir}/devbox.lock: differs from the full devbox.lock; run tools/checks/devbox-envs.mjs --write`);
  }
}
r.finish(envs, 'small devbox environments');
