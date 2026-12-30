#!/usr/bin/env node
// Builds the bundle into dist/: one page, one script, one style sheet, the icons, and the licences of what is linked. The names of the
// files hold the hash of what is in them, so all but index.html can be cached for ever. Two builds of one tree give the same bytes.
//
// usage: scripts/build.mjs [out-dir]
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { gzipSync } from 'node:zlib';
import { checkedEsbuild } from './esbuild.mjs';
import { allowed, installed, licenceText, root } from './packages.mjs';

const out = resolve(process.argv[2] ?? join(root, 'dist'));
const files = new Map();

const add = (name, ext, bytes) => {
  const path = `assets/${name}-${createHash('sha256').update(bytes).digest('hex').slice(0, 16)}.${ext}`;
  files.set(path, bytes);
  return `/${path}`;
};

const { build } = await checkedEsbuild();
const result = await build({
  absWorkingDir: root,
  entryPoints: { console: 'src/main.tsx', style: 'src/style.css' },
  bundle: true,
  minify: true,
  write: false,
  outdir: 'out',
  format: 'esm',
  // The first versions that have everything the pages call. esbuild only looks at the language, so these are looked up by hand (MDN's
  // browser-compat-data 8.1.14): AbortSignal.any needs Firefox 124 and Safari 17.4, Intl.Segmenter needs Firefox 125.
  target: ['chrome120', 'firefox125', 'safari17.4'],
  jsx: 'automatic',
  define: { 'process.env.NODE_ENV': '"production"' },
  legalComments: 'none', // the texts are in third-party-licences.txt
  metafile: true,
  logLevel: 'warning',
});
if (result.warnings.length) throw new Error('the build has warnings');
const output = (ext) => result.outputFiles.find((f) => f.path.endsWith(ext)).contents;

const icon = (m) => add(`icon-${m}`, 'svg', readFileSync(join(root, `src/icons/icon-${m}.svg`)));
const address = {
  style: add('style', 'css', output('.css')),
  script: add('console', 'js', output('.js')),
  'icon-light': icon('light'),
  'icon-dark': icon('dark'),
};
const page = readFileSync(join(root, 'src/index.html'), 'utf8').replace(/@([a-z-]+)@/g, (_, name) => {
  if (!address[name]) throw new Error(`index.html names ${name}, which is not there`);
  return address[name];
});
files.set('index.html', Buffer.from(page));

// The packages that the script holds code of, with their licences.
const linked = new Set(
  Object.keys(result.metafile.inputs)
    .filter((path) => path.includes('node_modules'))
    .map((path) => /node_modules\/\.store\/[^/]+\/package(?=\/)/.exec(path)?.[0] ?? path),
);
const packages = installed()
  .filter((p) => [...linked].some((path) => p.dir === join(root, path)))
  .sort((a, b) => (a.name < b.name ? -1 : 1));
if (packages.length !== linked.size) throw new Error(`of ${linked.size} linked packages, ${packages.length} were found`);
for (const p of packages) if (!allowed(p.license)) throw new Error(`${p.name}: the licence ${p.license} is not allowed`);
const licences = packages.map((p) => `${p.name} ${p.version} (${p.license})\n\n${licenceText(p).trim()}\n`).join(`\n${'='.repeat(80)}\n\n`);
files.set('third-party-licences.txt', Buffer.from(licences));

// The Content-Security-Policy of the console allows files of its own host and nothing else (docs/reference/contracts.md).
const script = Buffer.from(files.get(address.script.slice(1))).toString();
const style = Buffer.from(files.get(address.style.slice(1))).toString();
if (/\beval\(|\bnew Function\(/.test(script)) throw new Error('the script makes code out of text');
if (/url\(|@import/.test(style)) throw new Error('the style sheet loads something');
if (/<style|\sstyle=|\son[a-z]+=|<script(?![^>]*\ssrc=)|data:|https?:/.test(page)) throw new Error('index.html has something inline or from elsewhere');

rmSync(out, { recursive: true, force: true });
mkdirSync(join(out, 'assets'), { recursive: true });
let [all, packed] = [0, 0];
for (const [path, bytes] of files) {
  writeFileSync(join(out, path), bytes);
  const small = gzipSync(bytes, { level: 9 }).length;
  all += bytes.length;
  packed += small;
  console.log(`${path.padEnd(44)} ${String(bytes.length).padStart(8)} bytes ${String(small).padStart(8)} with gzip`);
}
console.log(
  `${'together'.padEnd(44)} ${String(all).padStart(8)} bytes ${String(packed).padStart(8)} with gzip; linked: ${packages.map((p) => `${p.name} ${p.version}`).join(', ')}`,
);
