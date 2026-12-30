import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { type Browser, type BrowserContext, chromium, type Page } from 'playwright-core';
import { Fake } from '../fake/server.ts';

// A browser with the built pages and a fake server of its own behind them. It watches for everything that must never happen.

process.env.TZ = 'UTC';

export const DIST = process.env.CONSOLE_DIST ?? join(import.meta.dirname, '../dist');
/** The morning on which all of this happens. */
export const NOW = new Date(2026, 11, 30, 10, 24, 30);
export const WIDTHS = [390, 1440] as const;

const ACE = join(import.meta.dirname, '../node_modules/accessibility-checker-engine/ace.js');

export async function launch(options: { env?: Record<string, string>; args?: string[] } = {}): Promise<Browser> {
  return chromium.launch({ executablePath: browserPath(), ...options });
}

/** $CHROME (a path, or a name on PATH), or the headless Chromium that Playwright keeps in the home directory. Nothing is ever downloaded. */
function browserPath(): string {
  const { CHROME = '', PATH = '' } = process.env;
  if (CHROME.includes('/')) return CHROME;
  if (CHROME) {
    const at = PATH.split(':').find((dir) => existsSync(join(dir, CHROME)));
    if (!at) throw new Error(`No browser: ${CHROME} is not on PATH.`);
    return join(at, CHROME);
  }
  const cache = join(homedir(), '.cache/ms-playwright');
  const found = (existsSync(cache) ? readdirSync(cache) : [])
    .filter((d) => d.startsWith('chromium_headless_shell-'))
    .sort()
    .map((d) => join(cache, d, 'chrome-headless-shell-linux64/chrome-headless-shell'))
    .filter((p) => existsSync(p))
    .at(-1);
  if (!found) throw new Error('No browser: set CHROME to the path of a Chromium.');
  return found;
}

/** Makes a page one of an older version: the script that it asks for is one that the server has no more. Gives back the end of it. */
export async function older(page: Page): Promise<() => Promise<void>> {
  const script = /\/assets\/console-[0-9a-f]+\.js$/;
  await page.route(script, (route) => route.continue({ url: route.request().url().replace(script, '/assets/console-0123456789abcdef.js') }));
  return () => page.unroute(script);
}

interface Finding {
  ruleId: string;
  value: [string, string];
  message: string;
  snippet: string;
}

export class Stage {
  readonly fake: Fake;
  readonly page: Page;
  readonly address: string;
  /** What went wrong in the browser. A test ends with none. */
  readonly faults: string[] = [];
  private readonly context: BrowserContext;

  private constructor(fake: Fake, context: BrowserContext, page: Page, address: string) {
    this.fake = fake;
    this.context = context;
    this.page = page;
    this.address = address;
  }

  static async open(browser: Browser, width: number, options: { colour?: 'light' | 'dark'; signedIn?: boolean } = {}): Promise<Stage> {
    const fake = new Fake({ dist: DIST, now: () => NOW });
    const address = await fake.listen();
    const context = await browser.newContext({
      viewport: { width, height: width < 600 ? 844 : 900 },
      colorScheme: options.colour ?? 'light',
      reducedMotion: 'reduce',
      timezoneId: 'UTC',
      locale: 'en-GB',
      deviceScaleFactor: width < 600 ? 2 : 1,
    });
    const page = await context.newPage();
    const stage = new Stage(fake, context, page, address);
    await page.clock.setFixedTime(NOW);
    await page.exposeFunction('stageFault', (text: string) => stage.faults.push(text));
    await page.addInitScript(() => {
      const report = (globalThis as unknown as { stageFault: (t: string) => void }).stageFault;
      document.addEventListener('securitypolicyviolation', (e) => report(`the policy stopped ${e.violatedDirective} ${e.blockedURI} ${e.sample}`));
    });
    page.on('pageerror', (e) => stage.faults.push(`an error in the page: ${e.message}`));
    page.on('console', (m) => {
      // A refused call is a line of the browser itself, and is what many tests are about.
      if (m.type() === 'error' && !m.text().startsWith('Failed to load resource')) stage.faults.push(`the page wrote: ${m.text()}`);
    });
    page.on('request', (r) => {
      if (!r.url().startsWith(`${address}/`)) stage.faults.push(`a request to another place: ${r.url()}`);
    });
    page.on('download', () => stage.faults.push('a download'));
    page.on('dialog', (d) => {
      stage.faults.push(`a dialog of the browser: ${d.message()}`);
      void d.dismiss();
    });
    // A cookie with the __Host- prefix cannot be put in from outside, so a page of the fake sets it.
    if (options.signedIn !== false) await page.goto(`${address}/fake/signed-in`);
    return stage;
  }

  async close(): Promise<void> {
    await this.context.close();
    await this.fake.close();
  }

  async goto(path: string): Promise<void> {
    await this.page.goto(this.address + path);
    await this.settled();
  }

  /** Until nothing is being read. */
  async settled(): Promise<void> {
    await this.page.locator('main h1').first().waitFor();
    await this.page.waitForFunction(() => !/Reading…|Reading again…|One moment…|Reading the|Reading what/.test(document.body.textContent));
  }

  /** Until the button of an open question can be pressed: before that it has other colours. */
  async awake(): Promise<void> {
    await this.page.waitForFunction(() => !document.querySelector('dialog button[aria-disabled="true"]'));
  }

  button(name: string | RegExp) {
    return this.page.getByRole('button', { name, exact: typeof name === 'string' });
  }

  /** What the automatic check for accessibility finds, against WCAG 2.1 A and AA. */
  async barriers(): Promise<string[]> {
    if (!(await this.page.evaluate(() => 'ace' in globalThis))) await this.page.evaluate(readFileSync(ACE, 'utf8'));
    const found = await this.page.evaluate(async () => {
      const { ace } = globalThis as unknown as { ace: { Checker: new () => { check(d: Document, p: string[]): Promise<{ results: Finding[] }> } } };
      const { results } = await new ace.Checker().check(document, ['WCAG_2_1']);
      return results.filter((r) => r.value[0] === 'VIOLATION' && r.value[1] === 'FAIL').map((r) => `${r.ruleId}: ${r.message} ${r.snippet}`);
    });
    return [...new Set(found)];
  }

  /** How many pixels the page is wider than the window: people who zoom in must not scroll in two directions. */
  overflow(): Promise<number> {
    return this.page.evaluate(() => {
      const boxes = [document.documentElement, ...document.querySelectorAll('dialog')];
      return Math.max(...boxes.map((b) => b.scrollWidth - b.clientWidth));
    });
  }
}
