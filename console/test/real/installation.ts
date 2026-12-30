import { spawnSync } from 'node:child_process';
import { createHash, createHmac, randomBytes, X509Certificate } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { request } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { BrowserContext, Page } from 'playwright-core';

// The local installation that runs (docs/runtimes/local.md), as people and programs outside it see it: the names of its hosts, its
// certificates, the forms of its identity provider, and a program that somebody signs in at.

export const CONSOLE = 'https://sluis-console.dev.local.test';
export const ISSUER = 'https://sluis.dev.local.test';
const PORT = process.env.SLUIS_LOCAL_PORT ?? '8443';
const CA = readFileSync(needed('SSL_CERT_FILE'), 'utf8');
const SECRETS = new Map(
  readFileSync(needed('SLUIS_KEYCLOAK_SECRETS'), 'utf8')
    .split('\n')
    .map((line) => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)]),
);

function needed(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set: run this as \`just local-console-smoke\`, with the installation running.`);
  return value;
}

/** How a browser finds the installation and trusts it: a home of its own with the root of the run, and the names of the hosts. */
export function trusting(): { env: Record<string, string>; args: string[]; home: string } {
  const home = mkdtempSync(join(tmpdir(), 'console-smoke-'));
  const names = `--host-resolver-rules=MAP *.local.test 127.0.0.1:${PORT}`;
  const env = { ...process.env, HOME: home } as Record<string, string>;
  const certificates = CA.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? [];
  const certutil = process.env.CERTUTIL ?? 'certutil';
  if (!spawnSync(certutil, ['--version']).error) {
    const store = join(home, '.pki/nssdb');
    mkdirSync(store, { recursive: true });
    const run = (...args: string[]) => {
      const { status, stderr } = spawnSync(certutil, ['-d', `sql:${store}`, ...args], { encoding: 'utf8' });
      if (status !== 0) throw new Error(`certutil: ${stderr}`);
    };
    run('-N', '--empty-password');
    certificates.forEach((pem, i) => {
      const file = join(home, `root-${i}.pem`);
      writeFileSync(file, pem);
      run('-A', '-n', `root-${i}`, '-t', 'C,,', '-i', file);
    });
    return { env, args: [names], home };
  }
  console.log('note: there is no certutil, so the browser is told the key of the root and does not check the chain');
  const keys = certificates.map((pem) =>
    createHash('sha256')
      .update(new X509Certificate(pem).publicKey.export({ type: 'spki', format: 'der' }))
      .digest('base64'),
  );
  return { env, args: [names, `--ignore-certificate-errors-spki-list=${keys.join(',')}`], home };
}

const LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const usedSteps = new Map<string, number>();

/** The next one-time code of somebody (RFC 6238). The provider takes each once, so a second one waits for the next half minute. */
async function code(user: string): Promise<string> {
  const now = Math.floor(Date.now() / 30_000);
  const step = Math.max(now, (usedSteps.get(user) ?? 0) + 1);
  usedSteps.set(user, step);
  await new Promise((r) => setTimeout(r, Math.max(0, step * 30_000 - Date.now() + 500)));
  const bits = [...(SECRETS.get(`${user}_TOTP_BASE32`) ?? '')].map((c) => LETTERS.indexOf(c).toString(2).padStart(5, '0')).join('');
  const key = Buffer.from((bits.match(/.{8}/g) ?? []).map((b) => Number.parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = createHmac('sha1', key).update(counter).digest();
  const at = (mac.at(-1) ?? 0) & 15;
  return String((mac.readUInt32BE(at) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}

export type User = 'alice' | 'bob';

/** Fills in the forms of the identity provider until the browser is somewhere else. */
export async function provider(page: Page, user: User): Promise<void> {
  const upper = user.toUpperCase();
  const at = page.locator('#username, #password, #otp');
  for (let i = 0; i < 6; i++) {
    await Promise.race([at.first().waitFor(), page.waitForURL((u) => !u.pathname.startsWith('/realms/'))]).catch(() => undefined);
    if (!new URL(page.url()).pathname.startsWith('/realms/')) return;
    if (await page.locator('#otp').count()) await page.locator('#otp').fill(await code(upper));
    else {
      if (await page.locator('#username').isVisible()) await page.locator('#username').fill(user);
      await page.locator('#password').fill(SECRETS.get(`${upper}_PASSWORD`) ?? '');
    }
    await Promise.all([page.waitForNavigation({ waitUntil: 'load' }), page.locator('#kc-login').click()]);
  }
  throw new Error(`The identity provider goes on asking ${user} for something.`);
}

/** A program on the computer of a person, which they sign in at. */
export class Program {
  readonly client: string;
  private refresh = '';
  constructor(client: string) {
    this.client = client;
  }

  /** Signs in with the browser of the person. `meet` does what the pages on the way ask for. */
  async signIn(page: Page, more: Record<string, string>, meet: (page: Page) => Promise<void>): Promise<void> {
    let came: (u: URL) => void = () => undefined;
    const back = new Promise<URL>((r) => {
      came = r;
    });
    const server = createServer((req, res) => {
      const url = new URL(req.url ?? '', 'http://127.0.0.1');
      res.end('You can close this page.');
      if (url.pathname === '/callback') came(url);
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    try {
      const redirect = `http://127.0.0.1:${(server.address() as { port: number }).port}/callback`;
      const verifier = randomBytes(32).toString('base64url');
      const ask = new URLSearchParams({
        response_type: 'code',
        client_id: this.client,
        redirect_uri: redirect,
        scope: 'openid',
        state: randomBytes(16).toString('hex'),
        nonce: randomBytes(16).toString('hex'),
        code_challenge: createHash('sha256').update(verifier).digest('base64url'),
        code_challenge_method: 'S256',
        ...more,
      });
      await page.goto(`${ISSUER}/authorize?${ask}`);
      await meet(page);
      const late = new Promise<never>((_, no) =>
        setTimeout(() => no(new Error(`${this.client}: nobody came back; the page is ${page.url().split('?')[0]}`)), 30_000).unref(),
      );
      const got = (await Promise.race([back, late])).searchParams;
      if (!got.get('code')) throw new Error(`${this.client}: the sign-in ended with ${got.get('error')}`);
      const answer = await this.token({ grant_type: 'authorization_code', code: got.get('code') ?? '', redirect_uri: redirect, code_verifier: verifier });
      if (answer.status !== 200) throw new Error(`${this.client}: the code was refused: ${answer.status} ${answer.body}`);
      this.refresh = JSON.parse(answer.body).refresh_token;
    } finally {
      server.close();
    }
  }

  /** Whether the program can still renew its access. */
  async renews(): Promise<boolean> {
    const answer = await this.token({ grant_type: 'refresh_token', refresh_token: this.refresh });
    if (answer.status === 200) {
      this.refresh = JSON.parse(answer.body).refresh_token ?? this.refresh;
      return true;
    }
    if (answer.status !== 400 || !answer.body.includes('invalid_grant'))
      throw new Error(`${this.client}: the renewal answered ${answer.status} ${answer.body}`);
    return false;
  }

  private token(form: Record<string, string>): Promise<{ status: number; body: string }> {
    const host = new URL(ISSUER).hostname;
    return new Promise((yes, no) => {
      const req = request(
        {
          host: '127.0.0.1',
          port: PORT,
          servername: host,
          ca: CA,
          method: 'POST',
          path: '/token',
          headers: { host, 'content-type': 'application/x-www-form-urlencoded' },
        },
        (res) => {
          let body = '';
          res.on('data', (d) => {
            body += d;
          });
          res.on('end', () => yes({ status: res.statusCode ?? 0, body }));
        },
      );
      req.on('error', no);
      req.end(new URLSearchParams({ client_id: this.client, ...form }).toString());
    });
  }
}

/** Adds a passkey of this browser, with an authenticator of the DevTools protocol. */
export async function addPasskey(context: BrowserContext, page: Page, user: User): Promise<void> {
  const devtools = await context.newCDPSession(page);
  await devtools.send('WebAuthn.enable', { enableUI: false });
  await devtools.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      ctap2Version: 'ctap2_1',
      transport: 'usb',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  await page.goto(`${ISSUER}/passkeys/add`);
  await provider(page, user);
  await page.locator('body[data-sluis-page="passkey-register"]').waitFor();
  await page.locator('button[type=submit]').click();
  await page.locator('body[data-sluis-page="passkey-done"]').waitFor();
}
