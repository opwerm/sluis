import assert from 'node:assert/strict';
import { mkdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import type { BrowserContext, Locator, Page } from 'playwright-core';
import { launch, older } from '../stage.ts';
import { addPasskey, CONSOLE, ISSUER, Program, provider, trusting } from './installation.ts';

// The pages against the real program: `just local-console-smoke`, with the local installation running. alice, whom its rules make an
// operator, signs in at the console in a browser and does to bob everything that the pages offer. After each step a program of bob says
// whether it is true. With SLUIS_CONSOLE_SHOTS it takes pictures.
//
// It leaves bob with no block, no sign-in and no passkey.

const SHOTS = process.env.SLUIS_CONSOLE_SHOTS;
const REASON = 'Laptop stolen on the train';
const BEHIND = 'Example server behind the database';

const { env, args, home } = trusting();
const browser = await launch({ env, args });

/** What must never happen in a page of the console. */
const faults: string[] = [];
const policies = new Set<string>();
/** Every call of the API with its answer, in order. */
const calls: string[] = [];
let answered = 0;
/**
 * A browser drops every open call when an interface of the machine comes or goes, as with each container that another job starts. The
 * pages say then that a step was not confirmed, which is right, and this test cannot go on.
 */
let disturbed = false;

async function open(options: Parameters<typeof browser.newContext>[0] = {}): Promise<{ context: BrowserContext; page: Page }> {
  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    colorScheme: 'light',
    reducedMotion: 'reduce',
    locale: 'en-GB',
    ...options,
  });
  const page = await context.newPage();
  page.setDefaultTimeout(30_000);
  page.on('requestfailed', (q) => {
    if (q.failure()?.errorText === 'net::ERR_NETWORK_CHANGED') disturbed = true;
  });
  return { context, page };
}

const ofConsole = (url: string) => url.startsWith(`${CONSOLE}/`);

async function watched(options: Parameters<typeof browser.newContext>[0] = {}) {
  const { context, page } = await open(options);
  await page.exposeFunction('smokeFault', (text: string) => faults.push(text));
  await page.addInitScript((origin) => {
    if (location.origin !== origin) return;
    const report = (globalThis as unknown as { smokeFault: (t: string) => void }).smokeFault;
    document.addEventListener('securitypolicyviolation', (e) => report(`the policy stopped ${e.violatedDirective} ${e.blockedURI} ${e.sample}`));
  }, CONSOLE);
  page.on('pageerror', (e) => faults.push(`an error in the page: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error' && ofConsole(m.location().url) && !m.text().startsWith('Failed to load resource')) faults.push(`the page wrote: ${m.text()}`);
  });
  // A page goes to the sign-in as a whole. Whatever else it asks for is of its own host.
  page.on('request', (r) => {
    if (!r.isNavigationRequest() && ofConsole(r.frame().url()) && !ofConsole(r.url())) faults.push(`a request to another host: ${r.url()}`);
  });
  page.on('response', (r) => {
    if (!ofConsole(r.url())) return;
    const headers = r.headers();
    const refused = new URL(r.url()).searchParams.get('error');
    if (refused) calls.push(`/callback with the error ${refused}`);
    if (r.request().isNavigationRequest()) policies.add(headers['content-security-policy'] ?? 'none');
    if (r.url().includes('/api/')) {
      answered += 1;
      calls.push(`${r.url().split('/').at(-1)} ${r.status()}`);
      if (headers['cache-control'] !== 'no-store') faults.push(`the answer of ${r.url()} may be kept`);
    }
  });
  page.on('requestfailed', (r) => {
    calls.push(`${r.url().split('/').at(-1)} FAILED ${r.failure()?.errorText} at ${new Date().toISOString()}`);
  });
  return { context, page };
}

const operator = await watched();
const { page } = operator;
const text = (of: Page | Locator = page) => ('locator' in of && 'goto' in of ? of.locator('body') : (of as Locator)).innerText();
const button = (name: string | RegExp, at: Page | Locator = page) => at.getByRole('button', { name, exact: typeof name === 'string' });
const dialog = page.getByRole('dialog');
const heading = (name: string | RegExp, at: Page = page) => at.getByRole('heading', { level: 1, name }).waitFor();
const part = (id: string) => page.locator(`[data-part="${id}"]`);

/** Until the button of an open question can be pressed. */
const awake = (at: Page) => at.waitForFunction(() => !document.querySelector('dialog button[aria-disabled="true"]'));

async function settled(at: Page = page) {
  await at.locator('main h1').first().waitFor();
  await at.waitForFunction(
    () => !/Reading…|Reading again…|One moment…|Reading the|Reading what|Ending…|Blocking,|Removing…|Lifting/.test(document.body.textContent),
  );
}

/** Signs in at the console. The button goes to the provider through two pages of sluis, so the provider's own page is waited for. */
async function enter(at: Page, user: 'alice' | 'bob') {
  await button('Sign in', at).click();
  await at.waitForURL((u) => u.pathname.startsWith('/realms/'));
  await provider(at, user);
}

class Disturbed extends Error {}

async function step(name: string, run: () => Promise<void>) {
  const [from, before] = [Date.now(), calls.length];
  try {
    await run();
    assert.deepEqual(faults, []);
  } catch (e) {
    console.log(
      `FAIL ${name}\n     calls: ${calls.slice(before).join(', ')}\n     the page:\n${(await text().catch(() => 'none')).replace(/^/gm, '       | ')}`,
    );
    if (disturbed) {
      console.log('The network interfaces of this machine changed during the test, and the browser dropped its calls (ERR_NETWORK_CHANGED). Run it again.');
      process.exitCode = 75;
      throw new Disturbed();
    }
    if (SHOTS) await page.screenshot({ path: join(SHOTS, 'failed.png') }).catch(() => undefined);
    throw e;
  }
  console.log(`ok   ${name} (${((Date.now() - from) / 1000).toFixed(1)} s; ${calls.slice(before).join(', ') || 'no call'})`);
}

/** A picture of where the operator is, at both widths: light and wide, and dark and narrow in a second window with the same cookie. */
async function picture(name: string, again: (at: Page) => Promise<void> = async () => undefined) {
  if (!SHOTS) return;
  mkdirSync(SHOTS, { recursive: true });
  const whole = (await dialog.count()) === 0;
  await awake(page);
  await page.screenshot({ path: join(SHOTS, `${name}-1440-light.png`), fullPage: whole });
  const phone = await watched({
    viewport: { width: 390, height: 844 },
    colorScheme: 'dark',
    deviceScaleFactor: 2,
    storageState: await operator.context.storageState(),
  });
  await phone.page.goto(page.url());
  await settled(phone.page);
  await again(phone.page);
  await awake(phone.page);
  await phone.page.screenshot({ path: join(SHOTS, `${name}-390-dark.png`), fullPage: whole });
  await phone.context.close();
}

/** Waits until the page has read the person again after what `press` does: before that it still shows some of what was there. */
async function reread(press: () => Promise<void>) {
  const reads = ['GetPerson', 'ListSignIns', 'ListPasskeys', 'ListLogouts'].map((name) =>
    page.waitForResponse((a) => a.url().endsWith(`/${name}`)).then((a) => a.finished()),
  );
  await Promise.all([press(), ...reads]);
  await dialog.waitFor({ state: 'detached' });
  await settled();
}

/** Presses the button of an action and the one of its question, and gives what the page then says. */
async function act(first: Locator, second: string | RegExp, look: () => Promise<void> = async () => undefined): Promise<string> {
  await first.click();
  await settled();
  await look();
  await reread(() => dialog.getByRole('button', { name: second }).click());
  const note = page.locator('[data-note="outcome"]');
  assert.equal(await note.evaluate((n) => n === document.activeElement), true, 'the outcome has the focus');
  return note.innerText();
}

try {
  // ---- the operator -----------------------------------------------------------------------------------------------------------
  await step('nobody is signed in, and the pages show nobody', async () => {
    await page.goto(CONSOLE);
    await heading('Sign in');
    assert.doesNotMatch(await text(), /Bob|Alice|workforce/);
  });
  await step('the operator signs in and comes to the list', async () => {
    await enter(page, 'alice');
    await heading('People');
    await settled();
    assert.equal(page.url(), `${CONSOLE}/`, 'the code of the sign-in is not left in the address');
    const said = await text(page.locator('footer'));
    assert.match(said, /Signed in as Alice .*\(\S+\)\. This console session ends (today|tomorrow) at \d/);
    assert.match(said, /You can end, block and remove until \d/);
    assert.doesNotMatch(said, /not known/);
  });
  await step('a page of an older version says to load it again, and loading it again helps', async () => {
    const newest = await older(page);
    await page.reload();
    await page.getByText('sluis was updated: load the page again.').waitFor();
    assert.match(await text(), /^The console did not start/);
    await picture('older-version', async (at) => {
      await older(at);
      await at.reload();
      await at.getByText('sluis was updated: load the page again.').waitFor();
    });
    await newest();
    await page.reload();
    await heading('People');
    await settled();
  });
  const row = page.getByRole('listitem').filter({ hasText: 'bob@example.test' });
  if (await row.count())
    await step('what an earlier run left of bob is cleared', async () => {
      await row.getByRole('link').click();
      await settled();
      if (await button('Lift the block').count()) await act(button('Lift the block'), 'Lift the block');
      if (await button(/^End this (sign-in|agent)/).count()) await act(button('End everything'), 'End everything');
      while (await button(/^Remove this passkey/).count()) await act(button(/^Remove this passkey/).first(), 'Remove this passkey');
    });

  // ---- bob, who works at two computers, has a passkey and lets a program act for him twice ------------------------------------
  const [laptop, desktop] = [await open(), await open()];
  const [onLaptop, onDesktop] = [new Program('sluis-cli'), new Program('sluis-cli')];
  const [agent, behind] = [new Program('example-agent'), new Program('example-agent')];
  const allow = async (p: Page) => {
    await provider(p, 'bob');
    await p.locator('body[data-sluis-page="agent-consent"]').waitFor();
    for (const box of await p.getByRole('checkbox').all()) await box.check();
    await p.getByRole('button', { name: 'Allow' }).click();
  };
  await step('bob signs in on a laptop, adds a passkey there and allows an agent at two servers', async () => {
    await onLaptop.signIn(laptop.page, {}, (p) => provider(p, 'bob'));
    await addPasskey(laptop.context, laptop.page, 'bob');
    await agent.signIn(laptop.page, { resource: 'https://db.example.test/', scope: 'openid example.read example.write' }, allow);
    await behind.signIn(laptop.page, { resource: 'https://behind.example.test/', scope: 'openid example.read' }, allow);
  });
  await step('bob signs in on a second computer', () => onDesktop.signIn(desktop.page, {}, (p) => provider(p, 'bob')));

  await step('the list has bob', async () => {
    await page.goto(CONSOLE);
    await settled();
    assert.match(await text(), /bob@example\.test/);
    assert.doesNotMatch(await text(), /sign-ins not known|agents not known/);
  });
  await picture('list');

  const bob = `${CONSOLE}${await row.getByRole('link').getAttribute('href')}`;
  const alice = `${CONSOLE}${await page.getByRole('listitem').filter({ hasText: 'alice@example.test' }).getByRole('link').getAttribute('href')}`;
  await step('the page of one person', async () => {
    await row.getByRole('link').click();
    await settled();
    assert.equal(await button(/^End this sign-in/, part('sign-ins')).count(), 2);
    assert.equal(await button(/^End this agent/, part('agents')).count(), 2);
    assert.equal(await button(/^Remove this passkey/, part('passkeys')).count(), 1);
    const agents = await text(part('agents'));
    for (const name of ['Example agent', 'Example database', BEHIND, 'Read the data of the example database']) assert.ok(agents.includes(name), agents);
    assert.doesNotMatch(await text(), /not known/);
  });
  await picture('person');
  if (process.env.SLUIS_CONSOLE_TEXT) console.log((await text()).replace(/^/gm, '     | '));

  await step('ending one agent ends that one, and the other agent and the sign-ins go on', async () => {
    const said = await act(button(/^End this agent/, part('agents').getByRole('listitem').filter({ hasText: BEHIND })), 'End this agent', async () => {
      const asked = await text(dialog);
      assert.ok(asked.includes(BEHIND), asked);
      assert.match(asked, /2 other sign-ins and 1 other agent/);
    });
    assert.match(said, /The agent has ended\./);
    const agents = await text(part('agents'));
    assert.ok(agents.includes('Example database') && !agents.includes(BEHIND), agents);
    assert.equal(await button(/^End this agent/, part('agents')).count(), 1);
    assert.equal(await button(/^End this sign-in/, part('sign-ins')).count(), 2);
    assert.deepEqual([await behind.renews(), await agent.renews(), await onLaptop.renews(), await onDesktop.renews()], [false, true, true, true]);
  });
  await step('ending one sign-in ends that one', async () => {
    const said = await act(button(/^End this sign-in/).first(), 'End this sign-in');
    assert.match(said, /The sign-in has ended, with everything under it/);
    assert.equal(await button(/^End this sign-in/, part('sign-ins')).count(), 1);
    // The newest is the first one.
    assert.deepEqual([await onDesktop.renews(), await onLaptop.renews(), await agent.renews()], [false, true, true]);
  });
  await step('ending everything ends the rest, and signing in goes on working', async () => {
    const said = await act(button('End everything'), 'End everything', async () =>
      assert.match(await text(dialog), /Tokens that are out already work for up to \d/),
    );
    assert.match(said, /Ended: 1 sign-in, 1 agent/);
    assert.match(said, /Nothing is left that sluis knows of/);
    assert.match(said, /Tokens that are out already work until .* at the latest/);
    assert.match(await text(part('sign-ins')), /No sign-ins/);
    assert.match(await text(part('agents')), /No agents/);
    assert.deepEqual([await onLaptop.renews(), await agent.renews()], [false, false]);
  });

  const name = (await page.locator('main h1').innerText()).trim();
  const ask = async (at: Page) => {
    await button(`Block ${name}`, at).click();
    await settled(at);
    await at.getByRole('dialog').getByRole('textbox').fill(REASON);
  };
  const again = new Program('sluis-cli');
  await step('a block with a reason ends what is open, and nobody signs in as bob', async () => {
    await again.signIn(desktop.page, {}, (p) => provider(p, 'bob'));
    await page.reload();
    await settled();
    await ask(page);
    await picture('block', ask);
    await reread(() => dialog.getByRole('button', { name: `Block ${name}` }).click());
    await page.locator('[data-note="outcome"]').getByText(REASON).waitFor();
    const said = await page.locator('[data-note="outcome"]').innerText();
    assert.match(said, /Ended: 1 sign-in/);
    await page.locator('.title').getByText('Blocked', { exact: true }).waitFor();
    assert.match(said, new RegExp(REASON));
    assert.equal(await again.renews(), false);
    await assert.rejects(
      new Program('sluis-cli').signIn(desktop.page, {}, (p) => provider(p, 'bob').then(() => notStopped(p))),
      /^Error: (stopped at sluis|sluis-cli: the sign-in ended with access_denied)/,
    );
  });
  await picture('blocked');
  await step('the list shows the block', async () => {
    await page.getByRole('link', { name: 'All people' }).click();
    await settled();
    await page.getByRole('checkbox', { name: 'Only blocked people' }).check();
    assert.match(await text(), new RegExp(`Blocked[\\s\\S]*${REASON}`));
    assert.doesNotMatch(await text(page.locator('main')), /alice@example/);
    await row.getByRole('link').click();
    await settled();
  });
  await step('removing the passkey', async () => {
    const said = await act(button(/^Remove this passkey/), 'Remove this passkey');
    assert.match(said, /The passkey is removed\. No other passkey is left/);
    assert.match(await text(part('passkeys')), /No passkeys/);
  });
  await step('lifting the block', async () => {
    const said = await act(button('Lift the block'), 'Lift the block', () =>
      picture('lift', async (at) => {
        await button('Lift the block', at).click();
        await settled(at);
      }),
    );
    assert.match(said, /The block is lifted/);
    await new Program('sluis-cli').signIn(desktop.page, {}, (p) => provider(p, 'bob'));
    await page.reload();
    await settled();
    await act(button('End everything'), 'End everything');
  });
  await step('nobody blocks themselves', async () => {
    await page.goto(CONSOLE);
    await settled();
    assert.equal(await page.getByRole('listitem').filter({ hasText: 'alice@example.test' }).getByText('You', { exact: true }).count(), 1);
    assert.equal(await row.getByText('You', { exact: true }).count(), 0);
    await page.goto(alice);
    await settled();
    assert.match(await text(), /This is you/);
    assert.equal(await button(/^(Block|Remove this passkey)/).count(), 0);
  });
  await picture('yourself');
  await step('signing out', async () => {
    const { cookies } = await operator.context.storageState();
    await button('Sign out').click();
    await heading('You are signed out');
    assert.equal(page.url(), `${CONSOLE}/`);
    assert.equal(await page.getByRole('link', { name: 'End the sign-in of this browser' }).getAttribute('href'), `${ISSUER}/signout`);
    await page.goto(bob);
    await heading('Sign in');
    assert.doesNotMatch(await text(), /Bob|bob@/);
    // A copy of the cookie from before gives nothing: the sign-in itself has ended, and not the cookie of this browser alone.
    const copy = await watched({ storageState: { cookies: cookies.filter((c) => c.name.startsWith('__Host-sluis_console')), origins: [] } });
    await copy.page.goto(bob);
    await heading('Sign in', copy.page);
    await copy.context.close();
  });
  await step('somebody who is no operator gets nothing', async () => {
    const other = await watched();
    await other.page.goto(CONSOLE);
    await enter(other.page, 'bob');
    await settled(other.page);
    assert.doesNotMatch(await other.page.locator('body').innerText(), /alice@|People/);
    await other.context.close();
  });

  assert.equal(policies.size, 1, `the pages came with ${policies.size} policies`);
  assert.match([...policies][0] ?? '', /^default-src 'none'; script-src 'self';/);
  assert.doesNotMatch([...policies][0] ?? '', /unsafe/);
  console.log(`ok   ${answered} answers of the API, no fault in any page; the policy: ${[...policies][0]}`);
} catch (e) {
  if (!(e instanceof Disturbed)) throw e;
} finally {
  await browser.close();
  rmSync(home, { recursive: true, force: true });
}

/** Whether the way to the program goes on. For somebody who may not sign in it can end at a page of sluis. */
async function notStopped(at: Page): Promise<void> {
  await at.waitForLoadState();
  if (at.url().startsWith(`${ISSUER}/`)) throw new Error(`stopped at sluis: ${(await at.locator('body').innerText()).split('\n')[0]}`);
}
