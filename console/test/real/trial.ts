import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Page } from 'playwright-core';
import { launch } from '../stage.ts';

// The sign-in of the trial (deploy/trial, docs/runtimes/trial.md) as its person does it: a browser on this computer opens the console,
// with no hosts file and no mapping of names, signs in at the identity provider with the password of users.txt and the one-time code of
// `sluis-trial code`, and the console says who signed in. Run by deploy/trial/test.sh with the unpacked folder of the trial.

const dir = process.argv[2] ?? '';
if (!dir) throw new Error('usage: node test/real/trial.ts <folder of the unpacked trial> [bob-allowed]');
const users = readFileSync(join(dir, 'state/users.txt'), 'utf8');
const port = /^port=(\d+)$/m.exec(readFileSync(join(dir, 'state/settings'), 'utf8'))?.[1];
assert.ok(port, 'no port in state/settings');
const CONSOLE = `https://sluis-console.dev.localhost:${port}/`;
const password = (user: string) => new RegExp(`user name: +${user}\\npassword: +(\\S+)`).exec(users)?.[1] ?? '';
// The codes already typed, of this run and of the runs before it on the same trial: the identity provider takes each once.
const usedFile = join(dir, 'state/test-used-codes');
const used = new Set(existsSync(usedFile) ? readFileSync(usedFile, 'utf8').split('\n') : []);
/** The code of this half minute, or of a later one that was not typed yet. */
async function code(user: string): Promise<string> {
  for (;;) {
    const now = execFileSync(join(dir, 'sluis-trial'), ['code', user], { encoding: 'utf8' }).trim();
    assert.match(now, /^\d{6}$/);
    if (!used.has(`${user} ${now}`)) {
      used.add(`${user} ${now}`);
      appendFileSync(usedFile, `${user} ${now}\n`);
      return now;
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
}

// The browser trusts the authority of the run in a home of its own, where `certutil` is there; so the chain and the names are
// judged by the browser. Without it the browser is told to go on past the warning, as a person does.
const home = mkdtempSync(join(tmpdir(), 'trial-browser-'));
const certutil = process.env.CERTUTIL ?? 'certutil';
const trusted = !spawnSync(certutil, ['--version']).error;
if (trusted) {
  const store = join(home, '.pki/nssdb');
  mkdirSync(store, { recursive: true });
  for (const args of [
    ['-N', '--empty-password'],
    ['-A', '-n', 'sluis-trial', '-t', 'C,,', '-i', join(dir, 'state/ca.pem')],
  ]) {
    const { status, stderr } = spawnSync(certutil, ['-d', `sql:${store}`, ...args], { encoding: 'utf8' });
    assert.equal(status, 0, stderr);
  }
}
const browser = await launch({
  env: { ...process.env, HOME: home } as Record<string, string>,
});

async function signIn(user: 'alice' | 'bob'): Promise<Page> {
  const context = await browser.newContext({ ignoreHTTPSErrors: !trusted });
  const page = await context.newPage();
  await page.goto(CONSOLE);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.locator('#username').fill(user);
  await page.locator('#password').fill(password(user));
  await page.locator('#kc-login').click();
  await page.locator('#otp').fill(await code(user));
  await page.locator('#kc-login').click();
  await page.waitForURL((u) => u.hostname === 'sluis-console.dev.localhost');
  return page;
}

/** What an operator sees: the list of people, and a person's page with every part of it read. */
async function operator(page: Page): Promise<void> {
  await page.locator('tbody tr').first().waitFor();
  await page.locator('tbody .c-name a').first().click();
  await page.locator('[data-strip]').waitFor();
  await page.waitForLoadState('networkidle');
  assert.equal(await page.getByText('Needs an operator').count(), 0, "a part of the person's page needs an operator");
}

try {
  const alice = await signIn('alice');
  await alice.getByRole('button', { name: 'Sign out' }).waitFor();
  await operator(alice);
  console.log('trial: ok, alice signed in at the console');
  const bob = await signIn('bob');
  if (process.argv[3] === 'bob-allowed') {
    // After `sluis-trial allow` with bob's ID.
    await bob.getByRole('button', { name: 'Sign out' }).waitFor();
    await operator(bob);
    console.log('trial: ok, bob, allowed, signed in at the console and sees the people');
  } else {
    // bob has no grant of the console: the sign-in is refused, and the console shows nobody.
    await bob
      .locator('main h1')
      .filter({ hasNotText: /Signing you in|The console of sluis…/ })
      .waitFor();
    await bob.getByRole('button', { name: 'Sign in' }).first().waitFor();
    assert.equal(await bob.getByRole('button', { name: 'Sign out' }).count(), 0, 'bob is in the console');
    console.log('trial: ok, bob was refused');
  }
} catch (e) {
  for (const c of browser.contexts()) for (const p of c.pages()) console.log(`page ${p.url().split('?')[0]}:\n${await p.locator('body').innerText()}`);
  throw e;
} finally {
  await browser.close();
  rmSync(home, { recursive: true, force: true });
}
