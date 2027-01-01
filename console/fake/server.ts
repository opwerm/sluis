import { existsSync, readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { extname, join, normalize } from 'node:path';
import { Reason } from '../src/gen/sluis/console/v2alpha1/console_pb.js';
import { FakeConsole, type Ways } from './core.ts';
import { crowd, makeWorld } from './world.ts';

// The fake console (core.ts) behind HTTP, with the built pages and pages that stand in for those of sluis: for work on the pages
// and for their tests. It is in no bundle and no package, and listens on this machine only.

/** As docs/reference/contracts.md has it; a test compares the two. */
export const POLICY =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/** The ways through the sign-in page of the fake: what `just console-dev` offers. */
const SCENARIOS: Ways = {
  ok: ['An operator who may do everything', () => {}],
  old: [
    'The last proof is an hour old: each action asks for a new sign-in',
    (f) => {
      f.provedAt = new Date(f.now().getTime() - 3_600_000);
    },
  ],
  reader: ['May see, and may not know who blocked and why', (f) => (f.holds = false)],
  forbidden: ['May see nobody', (f) => f.refuse('listPeople', Reason.NOT_ALLOWED).refuse('getPerson', Reason.NOT_ALLOWED)],
  empty: ['Nobody has signed in', (f) => (f.world = { people: [], more: false, unnamed: 0, unreadable: 0 })],
  more: [
    'More people than one list takes',
    (f) => {
      f.world.people.push(...crowd(f.now(), 991));
      f.world.more = true;
      f.world.unreadable = 1;
    },
  ],
  unavailable: ['The lists do not answer', (f) => f.refuse('listPeople', Reason.UNAVAILABLE).refuse('listSignIns', Reason.UNAVAILABLE)],
};

export class Fake extends FakeConsole {
  /** The addresses of everything that was asked for, as an access log would have them. */
  readonly log: string[] = [];

  private readonly dist: string;
  private server: Server | undefined;

  constructor(options: { dist: string; now?: () => Date }) {
    const now = options.now ?? (() => new Date());
    super({ now, world: makeWorld(now()), ways: SCENARIOS });
    this.dist = options.dist;
  }

  async listen(port = 0): Promise<string> {
    const server = createServer((req, res) => {
      this.answer(req, res).catch((e: unknown) => {
        console.error('fake:', e);
        res.writeHead(500).end();
      });
    });
    this.server = server;
    await new Promise<void>((r) => server.listen(port, '127.0.0.1', r));
    return `http://localhost:${(server.address() as AddressInfo).port}`;
  }

  async close(): Promise<void> {
    this.server?.closeAllConnections();
    await new Promise((r) => this.server?.close(r));
  }

  private async answer(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? '/', 'http://localhost');
    this.log.push(`${req.method} ${req.url} ${req.headers.referer ?? ''}`);
    if (url.pathname.startsWith('/api/')) return this.forward(url, req, res);
    if (url.pathname.startsWith('/fake/')) return this.sluis(url, res);
    this.file(url, res);
  }

  private async forward(url: URL, req: IncomingMessage, res: ServerResponse): Promise<void> {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const answer = await this.api({
      method: req.method,
      path: url.pathname,
      headers: req.headers as Record<string, string | undefined>,
      body: Buffer.concat(chunks).toString(),
      at: `http://${req.headers.host}`,
    });
    res.writeHead(answer.status, answer.headers);
    res.end(answer.body);
  }

  // ---- the bundle -------------------------------------------------------------------------------------------------------

  private file(url: URL, res: ServerResponse): void {
    const types: Record<string, string> = {
      '.html': 'text/html; charset=utf-8',
      '.js': 'text/javascript',
      '.css': 'text/css',
      '.svg': 'image/svg+xml',
      '.txt': 'text/plain',
    };
    const path = normalize(url.pathname).replace(/^\/+/, '');
    const there = path !== '' && !path.startsWith('..') && existsSync(join(this.dist, path)) && extname(path) in types;
    if (!there && path.startsWith('assets/')) {
      res.writeHead(404).end();
      return;
    }
    const name = there ? path : 'index.html';
    res.writeHead(200, {
      'Content-Type': types[extname(name)],
      'Content-Security-Policy': POLICY,
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'Cache-Control': name.startsWith('assets/') ? 'public, max-age=31536000, immutable' : 'no-cache',
    });
    res.end(readFileSync(join(this.dist, name)));
  }

  // ---- the pages of sluis -----------------------------------------------------------------------------------------------

  private sluis(url: URL, res: ServerResponse): void {
    const page = (body: string, headers = {}) => {
      res.writeHead(200, {
        ...headers,
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Security-Policy': "default-src 'none'",
      });
      res.end(
        `<!doctype html><html lang="en"><title>The fake sluis</title><meta name="viewport" content="width=device-width"><h1>The fake sluis</h1>${body}</html>`,
      );
    };
    if (url.pathname === '/fake/signed-in') {
      page('<p>Signed in.</p>', { 'Set-Cookie': this.sessionCookie() });
      return;
    }
    if (url.pathname !== '/fake/sign-in') {
      page('<p>Here a person ends the sign-in of a browser.</p>');
      return;
    }
    const state = encodeURIComponent(url.searchParams.get('state') ?? '');
    const ways = Object.entries(SCENARIOS).map(([code, [text]]) => `<li><a href="/callback?code=${code}&state=${state}&iss=fake">${text}</a></li>`);
    page(`<ul>${ways.join('')}<li><a href="/callback?error=access_denied&error_description=Call+this+number&state=${state}">Give up</a></li></ul>`);
  }
}
