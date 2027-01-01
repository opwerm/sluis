// One bundle of static files: a page, one script, one style sheet, the icons, and the licences of what is linked. The names of the
// files hold the hash of what is in them, so all but the pages can be cached for ever. Two builds of one tree give the same bytes.
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { checkedEsbuild } from './esbuild.mjs';
import { allowed, installed, licenceText, root } from './packages.mjs';

/**
 * @param {object} what
 * @param {string} what.out the folder that is made anew
 * @param {string} what.script the entry of the script, from the folder of the console
 * @param {string} what.style the style sheet
 * @param {string} what.page the page, with @style@, @script@, @icon-light@ and @icon-dark@ where the addresses go
 * @param {string} [what.base] what stands before the address of every file, without a slash at the end
 * @param {string[]} [what.names] the names that the page is written under
 */
export async function bundle({ out, script, style, page, base = '', names = ['index.html'] }) {
  const files = new Map();
  const add = (name, ext, bytes) => {
    const path = `assets/${name}-${createHash('sha256').update(bytes).digest('hex').slice(0, 16)}.${ext}`;
    files.set(path, bytes);
    return `${base}/${path}`;
  };

  const { build } = await checkedEsbuild();
  const result = await build({
    absWorkingDir: root,
    entryPoints: { console: script, style },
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
  const html = readFileSync(join(root, page), 'utf8').replace(/@([a-z-]+)@/g, (_, name) => {
    if (!address[name]) throw new Error(`${page} names ${name}, which is not there`);
    return address[name];
  });
  for (const name of names) files.set(name, Buffer.from(html));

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

  // The Content-Security-Policy of these pages allows files of their own host and nothing else (docs/reference/contracts.md).
  const code = Buffer.from(files.get(address.script.slice(base.length + 1))).toString();
  const look = Buffer.from(files.get(address.style.slice(base.length + 1))).toString();
  if (/\beval\(|\bnew Function\(/.test(code)) throw new Error('the script makes code out of text');
  if (/url\(|@import/.test(look)) throw new Error('the style sheet loads something');
  if (/<style|\sstyle=|\son[a-z]+=|<script(?![^>]*\ssrc=)|data:|https?:/.test(html)) throw new Error(`${page} has something inline or from elsewhere`);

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
}
