import { FakeConsole } from '../fake/core.ts';
import { demoWorld } from './world.ts';

// Answers the calls of the pages inside the browser: the fake console, and the little that a browser adds to a call of its own
// accord. Everything is in memory. The sign-in is a cookie that only this object knows, never one of the browser.

const SESSION = '__Host-sluis_console';

export class Answerer {
  private readonly fake: FakeConsole;
  private readonly at: string;
  private readonly cookies = new Map<string, string>();

  /** `at` is the origin of the page. A new one of these is a new start: the people are as at first, and the visitor is signed in. */
  constructor(at: string) {
    this.at = at;
    const now = new Date();
    this.fake = new FakeConsole({ world: demoWorld(now) });
    this.keep(this.fake.sessionCookie());
  }

  /** What a real sign-in would leave behind, without one: signed in, and proved just now. */
  signInAgain(): void {
    this.fake.provedAt = new Date();
    this.keep(this.fake.sessionCookie());
  }

  async send(path: string, init: RequestInit): Promise<Response> {
    init.signal?.throwIfAborted();
    const headers: Record<string, string> = {};
    new Headers(init.headers).forEach((value, name) => {
      headers[name] = value;
    });
    headers.cookie = [...this.cookies].map(([name, value]) => `${name}=${value}`).join('; ');
    headers.origin = this.at;
    headers['sec-fetch-site'] = 'same-origin';
    const answer = await this.fake.api({ method: init.method, path, headers, body: String(init.body), at: this.at });
    const given = new Headers();
    for (const [name, value] of Object.entries(answer.headers)) {
      if (name === 'Set-Cookie') for (const cookie of [value].flat()) this.keep(cookie);
      else given.set(name, String(value));
    }
    return new Response(answer.body, { status: answer.status, headers: given });
  }

  private keep(cookie: string): void {
    const [pair = '', ...rest] = cookie.split('; ');
    const [name = SESSION, value = ''] = pair.split('=');
    if (rest.includes('Max-Age=0')) this.cookies.delete(name);
    else this.cookies.set(name, value);
  }
}
