// The npm packages of the pages and what they are licensed under. The licence rule (docs/reference/approved-libraries.md) is for what
// the bundle links; here it holds for the tools of the pages too.
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const root = join(dirname(fileURLToPath(import.meta.url)), '..');

const ALLOWED = new Set(['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC']);

/** Whether an SPDX expression of the plain kind ("A", "(A AND B)", "A OR B") is allowed: every part of an AND, one of an OR. */
export function allowed(expression) {
  if (typeof expression !== 'string' || expression === '') return false;
  const bare = expression.replace(/^\((.*)\)$/, '$1');
  if (/[()]/.test(bare)) return false;
  return bare.split(' OR ').some((choice) => choice.split(' AND ').every((l) => ALLOWED.has(l.trim())));
}

/** Every package that is installed, from the store of the pnpm layout. Of a package for another system only the name is there. */
export function installed() {
  const store = join(root, 'node_modules/.store');
  return readdirSync(store)
    .map((name) => join(store, name, 'package/package.json'))
    .filter((file) => existsSync(file))
    .map((file) => ({ dir: dirname(file), ...JSON.parse(readFileSync(file, 'utf8')) }))
    .filter((p) => p.version !== undefined);
}

/** The text of a package's licence: its own file, or the one in licences/ for a package that comes without. */
export function licenceText({ dir, name }) {
  const own = readdirSync(dir).find((f) => /^licen[cs]e(\.(md|txt))?$/i.test(f));
  const kept = join(root, 'licences', `${name.replace('@', '').replace('/', '-')}.txt`);
  if (own) return readFileSync(join(dir, own), 'utf8');
  if (existsSync(kept)) return readFileSync(kept, 'utf8');
  throw new Error(`${name} has no licence text: put it into ${kept}`);
}
