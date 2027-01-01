import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readdirSync, rmSync, statSync } from 'node:fs';
import type { Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import type { Browser, Page } from 'playwright-core';
import { serve } from '../../demo/serve.ts';
import { launch, WIDTHS } from '../stage.ts';

// The live demo of the site, in a browser, served with the headers of the site. It asks for its own files and for nothing else,
// keeps nothing, and never ends where a visitor cannot go on.

const root = join(import.meta.dirname, '../..');
const LINE = 'It shows the console only. Sign-in, passkeys and keys are not part of the demo.';

let browser: Browser;
let site: string;
let server: Server;
let address: string;
/** The paths that the demo may ask for: its pages and the files of its build. */
let own: Set<string>;

before(async () => {
  site = mkdtempSync(join(tmpdir(), 'console-demo-'));
  execFileSync(process.execPath, [join(root, 'scripts/build-demo.mjs'), join(site, 'demo')], { stdio: 'pipe' });
  const files = readdirSync(join(site, 'demo'), { recursive: true, encoding: 'utf8' }).filter((f) => statSync(join(site, 'demo', f)).isFile());
  own = new Set(['/demo', '/demo/', '/demo/person', ...files.map((f) => `/demo/${f}`)]);
  ({ server, address } = await serve(site, join(root, '../site/public/_headers')));
  browser = await launch();
});
after(async () => {
  await browser.close();
  server.closeAllConnections();
  server.close();
  rmSync(site, { recursive: true, force: true });
});

async function open(width: number) {
  const context = await browser.newContext({ viewport: { width, height: width < 600 ? 844 : 900 }, reducedMotion: 'reduce' });
  const page = await context.newPage();
  page.setDefaultTimeout(5000);
  const faults: string[] = [];
  await page.exposeFunction('stageFault', (text: string) => faults.push(text));
  await page.addInitScript(() => {
    const report = (globalThis as unknown as { stageFault: (t: string) => void }).stageFault;
    document.addEventListener('securitypolicyviolation', (e) => report(`the policy stopped ${e.violatedDirective} ${e.blockedURI}`));
  });
  page.on('pageerror', (e) => faults.push(`an error in the page: ${e.message}`));
  page.on('console', (m) => {
    // The site's Permissions-Policy, which every page of it has, names a feature that Chromium does not know.
    if (m.text().includes("Unrecognized feature: 'interest-cohort'")) return;
    if (m.type() === 'error' || m.type() === 'warning') faults.push(`the page wrote: ${m.text()}`);
  });
  // Everything that the browser asks for, whatever comes of it.
  context.on('request', (r) => {
    const url = new URL(r.url());
    if (url.origin !== address || !own.has(url.pathname) || r.method() !== 'GET')
      faults.push(`a request that is no file of the demo: ${r.method()} ${r.url()}`);
  });
  await page.clock.install();
  return { context, page, faults };
}

const heading = (page: Page, name: string) => page.getByRole('heading', { level: 1, name }).waitFor();
const button = (page: Page, name: string | RegExp) => page.getByRole('button', { name, exact: typeof name === 'string' });
const inQuestion = (page: Page, name: string) => page.getByRole('dialog').getByRole('button', { name, exact: true });
const text = (page: Page) => page.locator('body').innerText();

async function openBob(page: Page) {
  await page.getByRole('link', { name: 'Bob Example' }).click();
  await heading(page, 'Bob Example');
  await button(page, /^End sign-in/)
    .first()
    .waitFor();
}

/** The line, the bar and the open question, each by its top and bottom: none of them lies over another. */
async function inItsPlace(page: Page) {
  const [line, bar, question] = await Promise.all(
    ['.demo-line', '.top', 'dialog.question'].map((selector) =>
      page.locator(selector).evaluate((e) => {
        const { top, bottom } = e.getBoundingClientRect();
        return { top: Math.round(top), bottom: Math.round(bottom), height: innerHeight };
      }),
    ),
  );
  assert.ok(line && bar && question);
  assert.equal(line.top, 0, 'the line stays at the top');
  assert.ok(bar.top >= line.bottom, `the bar starts below the line: ${JSON.stringify({ line, bar })}`);
  assert.ok(question.top >= line.bottom && question.bottom <= question.height, `the question is below the line: ${JSON.stringify({ line, question })}`);
}

async function nothingIsKept(page: Page) {
  const kept = await page.evaluate(async () => ({
    local: Object.keys(localStorage),
    session: Object.keys(sessionStorage),
    cookies: document.cookie,
    databases: (await indexedDB.databases()).length,
    workers: (await navigator.serviceWorker.getRegistrations()).length,
  }));
  assert.deepEqual(kept, { local: [], session: [], cookies: '', databases: 0, workers: 0 });
}

for (const width of WIDTHS) {
  test(`a walk through the demo at ${width}: no call over the network, and nothing kept`, async () => {
    const { context, page, faults } = await open(width);
    try {
      await page.goto(`${address}/demo`);
      await heading(page, 'People');
      assert.equal(page.url(), `${address}/demo/`);
      await page.getByText(LINE).waitFor();
      assert.match(await text(page), /Signed in as Alice Example/);
      assert.equal(await page.getByRole('link', { name: 'Back to sluis.id' }).getAttribute('href'), '/');

      await openBob(page);
      assert.equal(page.url(), `${address}/demo/person#corp/1042`);
      await button(page, /^End sign-in/)
        .first()
        .click();
      await inItsPlace(page);
      // And with the page scrolled to its end.
      await page.evaluate(() => scrollTo(0, document.body.scrollHeight));
      await inItsPlace(page);
      await page.clock.runFor(1000);
      await inQuestion(page, 'End this sign-in').click();
      await page.locator('[data-note="outcome"]').waitFor();

      // A person's page can be loaded again, and that starts again.
      await page.reload();
      await heading(page, 'Bob Example');
      await button(page, /^End sign-in/)
        .nth(1)
        .waitFor();

      await page.getByRole('link', { name: /All people/ }).click();
      await heading(page, 'People');
      assert.equal(page.url(), `${address}/demo/`);
      await page.goBack();
      await heading(page, 'Bob Example');
      await nothingIsKept(page);

      await button(page, 'Sign out').click();
      await heading(page, 'You are signed out');
      await page.getByText(LINE).waitFor();
      assert.doesNotMatch(await text(page), /Bob|Alice/);
      await button(page, 'Start again').click();
      await heading(page, 'People');
      assert.equal(page.url(), `${address}/demo/`);
      await nothingIsKept(page);
      assert.deepEqual(faults, []);
    } finally {
      await context.close();
    }
  });

  test(`twenty minutes later at ${width} the demo asks for a new sign-in, and goes on with what was done`, async () => {
    const { context, page, faults } = await open(width);
    try {
      await page.goto(`${address}/demo/`);
      await heading(page, 'People');
      await openBob(page);
      await button(page, /^End agent/).click();
      await page.clock.runFor(1000);
      await inQuestion(page, 'End this agent').click();
      await page.locator('[data-note="outcome"]').waitFor();
      await page.clock.fastForward('20:00');

      await button(page, /^End sign-in/)
        .first()
        .click();
      await button(page, 'Sign in again').click();
      await heading(page, 'Here sluis asks you to sign in again');
      await page.getByText(LINE).waitFor();
      await button(page, 'Go on, signed in again').click();
      await heading(page, 'Bob Example');
      await button(page, /^End sign-in/)
        .first()
        .waitFor();
      assert.equal(await button(page, /^End agent/).count(), 0);
      await button(page, /^End sign-in/)
        .first()
        .click();
      await page.clock.runFor(1000);
      await inQuestion(page, 'End this sign-in').click();
      await page.locator('[data-note="outcome"]').waitFor();
      await nothingIsKept(page);
      assert.deepEqual(faults, []);
    } finally {
      await context.close();
    }
  });
}
