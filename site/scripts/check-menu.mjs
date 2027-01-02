#!/usr/bin/env node
// Every page under docs/ is in the menu (src/sidebar.mjs) exactly once, so that every page has one place. Not the
// decision records and the requirements, which are pages built in src/pages, and not the pages HIDDEN below. A link of
// the menu that looks like a page of docs/ and is none fails too, unless it is in BUILT. An empty sweep fails.
//
// usage: site/scripts/check-menu.mjs
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sidebar } from '../src/sidebar.mjs';

// Pages that keep their address and are in no menu.
const HIDDEN = ['/integrations/cloud/', '/integrations/infrastructure-access/'];
// Entries that are built by the site, not written in docs/.
const BUILT = ['/changelog/', '/demo/', '/status/', '/v1/', '/decisions/', '/requirements/', '/requirements/matrix/', '/requirements/coverage/'];

const docs = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'docs');
const pages = readdirSync(docs, { recursive: true })
  .map((f) => f.split(sep).join('/'))
  .filter((f) => /\.mdx?$/.test(f) && !/^(decisions|requirements)\//.test(f) && !/(^|\/)_/.test(f))
  .map((f) => {
    const slug = f.replace(/\.mdx?$/, '').replace(/(^|\/)index$/, '');
    return { file: relative('.', join(docs, f)), url: slug ? `/${slug}/` : '/' };
  });

const entries = new Map();
const add = (url) => entries.set(url, (entries.get(url) ?? 0) + 1);
const walk = (items) => {
  for (const item of items) {
    if (item.items) walk(item.items);
    else if (item.link) add(item.link);
    else if (item.autogenerate) {
      const prefix = `/${item.autogenerate.directory}/`;
      for (const p of pages) if (p.url.startsWith(prefix) && p.url !== prefix) add(p.url);
    }
  }
};
walk(sidebar);

const problems = [];
if (pages.length < 20) problems.push(`only ${pages.length} pages under docs/`);
for (const p of pages) {
  const n = entries.get(p.url) ?? 0;
  const want = HIDDEN.includes(p.url) ? 0 : 1;
  if (n !== want) problems.push(`${p.url} (${p.file}) is in the menu ${n} times, expected ${want}`);
}
const urls = new Set(pages.map((p) => p.url));
for (const url of entries.keys()) {
  if (!urls.has(url) && !BUILT.includes(url)) problems.push(`the menu links ${url}, which is no page of docs/`);
}

if (problems.length) {
  for (const p of problems) console.error(`check-menu: ${p}`);
  process.exit(1);
}
console.log(`check-menu: ok (${pages.length} pages)`);
