import {
  create,
  type DescMessage,
  type DescMethodUnary,
  fromJson,
  getOption,
  type JsonValue,
  type MessageInitShape,
  type MessageShape,
  toJson,
} from '@bufbuild/protobuf';
import { durationFromMs, timestampFromDate } from '@bufbuild/protobuf/wkt';
import { call as callOption } from '../src/gen/sluis/console/v2alpha1/call_pb.js';
import { Blocked, OperatorService, PeopleService, type PersonSchema, ProblemSchema, Reason, Told } from '../src/gen/sluis/console/v2alpha1/console_pb.js';
import { type FakePerson, programs, type World } from './world.ts';

// A stand-in for the actor `console` and what is behind it: the API as a function of a request, with the rules of
// proto/sluis/console/v2alpha1/console.proto that a page can meet: the header, the origin, the cookies, the 15 minutes, handles that
// work once. It decides nothing about security. It needs nothing of Node, so that it runs behind a server (server.ts) and inside a
// browser (console/demo). It is not in the bundle of the product and in no package.

const PROBLEMS: Record<number, [type: string, title: string, code: string]> = {
  400: ['invalid-request', 'Invalid request', 'invalid_argument'],
  401: ['unauthenticated', 'Unauthenticated', 'unauthenticated'],
  403: ['forbidden', 'Forbidden', 'permission_denied'],
  404: ['not-found', 'Not found', 'not_found'],
  405: ['method-not-allowed', 'Method not allowed', 'unimplemented'],
  415: ['unsupported-media-type', 'Unsupported media type', 'invalid_argument'],
  429: ['rate-limited', 'Too many requests', 'resource_exhausted'],
  500: ['server-error', 'Server error', 'internal'],
  503: ['unavailable', 'Unavailable', 'unavailable'],
};

const STATUS: Record<Reason, number> = {
  [Reason.UNSPECIFIED]: 500,
  [Reason.SIGNED_OUT]: 401,
  [Reason.SIGN_IN_AGAIN]: 403,
  [Reason.NOT_ALLOWED]: 403,
  [Reason.GONE]: 404,
  [Reason.OUTDATED]: 400,
  [Reason.SELF]: 400,
  [Reason.INVALID]: 400,
  [Reason.REFRESH]: 400,
  [Reason.SIGN_IN_FAILED]: 403,
  [Reason.BUSY]: 429,
  [Reason.UNAVAILABLE]: 503,
  [Reason.FAILED]: 500,
};

class Refused extends Error {
  readonly reason: Reason;
  readonly wait: number;
  constructor(reason: Reason, wait = 0) {
    super(Reason[reason]);
    this.reason = reason;
    this.wait = wait;
  }
}

type AnyMethod = DescMethodUnary<DescMessage, DescMessage>;
export type Name = keyof typeof PeopleService.method | keyof typeof OperatorService.method;

interface Rule {
  reason: Reason;
  times: number;
  wait: number;
  /** The work is done, and only the answer is lost. */
  done: boolean;
}

const METHODS = new Map<string, [Name, AnyMethod]>(
  [OperatorService, PeopleService].flatMap((s) =>
    Object.entries(s.method).map(([local, m]): [string, [Name, AnyMethod]] => [`/api/${s.typeName}/${m.name}`, [local as Name, m as unknown as AnyMethod]]),
  ),
);

const COOKIE = 'Path=/; Secure; HttpOnly; SameSite=Strict';
const FRESH_MS = 15 * 60_000;
const HANDLE_MS = 5 * 60_000;

/** The ways through a sign-in: what each code that the sign-in page can give does to the fake. */
export type Ways = Record<string, [text: string, set: (f: FakeConsole) => void]>;

/** A call of the API as it arrived. */
export interface Asked {
  method: string | undefined;
  /** The path, without a query. */
  path: string;
  /** The names are in lower case. */
  headers: Record<string, string | undefined>;
  body: string;
  /** The origin that this console is at. A call from any other is refused. */
  at: string;
}

export interface Answer {
  status: number;
  headers: Record<string, string | string[]>;
  body: string;
}

export class FakeConsole {
  world: World;
  readonly now: () => Date;
  provedAt: Date;
  /** Whether the operator may see by whom and why somebody is blocked. */
  holds = true;
  /** WhoAmI says nothing about the operator: every field of its answer can be absent, and that means unknown. */
  operatorUnknown = false;
  /** Who is signed in at the console. */
  operator = { account: 'corp/1001', name: 'Alice Example' };
  /** What the next ConfirmEnd says besides what it did. */
  afterEnd: { left?: number; incomplete?: boolean; sessionsNotShown?: number } = {};
  recordMissing = false;
  /** How many sign-ins, and how many agents, one list shows and one handle takes. */
  takes = 50;
  /** Set on the answers of Prepare calls: there is more than was read. */
  moreEnds = false;
  /** Every call that came in, in order. */
  readonly calls: { name: Name; body: JsonValue }[] = [];

  private readonly ways: Ways;
  private readonly rules = new Map<Name, Rule>();
  private readonly gates = new Map<Name, Promise<void>>();
  private readonly handles = new Map<string, { until: number; run?: () => unknown; list?: FakePerson }>();
  private readonly sessions = new Set<string>();
  private readonly pending = new Set<string>();
  private readonly used = new Set<string>();

  constructor(options: { world: World; now?: () => Date; ways?: Ways }) {
    this.now = options.now ?? (() => new Date());
    this.world = options.world;
    this.ways = options.ways ?? {};
    this.provedAt = new Date(this.now().getTime() - 4 * 60_000);
  }

  /** The next calls of a method are refused: `times` of them, or all. */
  refuse(name: Name, reason: Reason, more: { times?: number; wait?: number; done?: boolean } = {}): this {
    this.rules.set(name, { reason, times: more.times ?? Number.POSITIVE_INFINITY, wait: more.wait ?? 0, done: more.done ?? false });
    return this;
  }

  allow(name: Name): this {
    this.rules.delete(name);
    return this;
  }

  /** Calls of a method wait until the function that this gives is called. */
  hold(name: Name): () => void {
    let open = () => {};
    this.gates.set(name, new Promise((r) => (open = r)));
    return () => {
      this.gates.delete(name);
      open();
    };
  }

  /** A new sign-in at the console: the value of its cookie. */
  signedIn(): string {
    const id = crypto.randomUUID();
    this.sessions.add(id);
    return id;
  }

  /** The header that gives a browser the sign-in at the console. */
  sessionCookie(): string {
    return `__Host-sluis_console=${this.signedIn()}; ${COOKIE}`;
  }

  signOutAll(): void {
    this.sessions.clear();
  }

  person(account: string): FakePerson {
    const p = this.world.people.find((x) => x.account === account);
    if (!p) throw new Refused(Reason.NOT_ALLOWED);
    return p;
  }

  async api(asked: Asked): Promise<Answer> {
    const id = crypto.randomUUID();
    const headers: Record<string, string | string[]> = { 'Atoom-Correlation-Id': id, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' };
    const refuse = (status: number, reason: Reason, wait = 0): Answer => {
      const [type, title, code] = PROBLEMS[status] ?? ['server-error', 'Server error', 'internal'];
      const problem = create(ProblemSchema, { type: `https://sluis.id/problems/${type}`, title, status, code, reason });
      if (wait) headers['Retry-After'] = String(wait);
      return { status, headers: { ...headers, 'Content-Type': 'application/problem+json' }, body: JSON.stringify(toJson(ProblemSchema, problem)) };
    };
    const [name, method] = METHODS.get(asked.path) ?? [];
    if (!name || !method) return refuse(404, Reason.FAILED);
    if (asked.method !== 'POST') return refuse(405, Reason.INVALID);
    if (asked.headers['content-type'] !== 'application/json') return refuse(415, Reason.INVALID);
    if (asked.headers.origin !== asked.at || asked.headers['sec-fetch-site'] !== 'same-origin') return refuse(403, Reason.NOT_ALLOWED);
    if (asked.headers['sluis-console-api'] !== '1') return refuse(400, Reason.REFRESH);
    const body = JSON.parse(asked.body) as JsonValue;
    this.calls.push({ name, body });
    await this.gates.get(name);
    try {
      const input = fromJson(method.input, body);
      const cookie = Object.fromEntries((asked.headers.cookie ?? '').split('; ').map((c) => c.split('=')));
      const own = method.parent === OperatorService;
      if (!own || name === 'whoAmI') if (!this.sessions.has(cookie['__Host-sluis_console'])) throw new Refused(Reason.SIGNED_OUT);
      const rule = this.rules.get(name);
      if (rule && --rule.times <= 0) this.rules.delete(name);
      if (rule && !rule.done) throw new Refused(rule.reason, rule.wait);
      if (getOption(method, callOption).fresh && this.now().getTime() - this.provedAt.getTime() > FRESH_MS) throw new Refused(Reason.SIGN_IN_AGAIN);
      const output = this.handle(name, input, headers, asked.at, cookie);
      if (rule) throw new Refused(rule.reason, rule.wait);
      return {
        status: 200,
        headers: { ...headers, 'Content-Type': 'application/json' },
        body: JSON.stringify(toJson(method.output, create(method.output, output as MessageInitShape<DescMessage>))),
      };
    } catch (e) {
      const r = e instanceof Refused ? e : new Refused(Reason.FAILED);
      if (!(e instanceof Refused)) console.error('fake:', e);
      return refuse(STATUS[r.reason], r.reason, r.wait);
    }
  }

  private handle(name: Name, input: unknown, headers: Record<string, string | string[]>, base: string, cookie: Record<string, string>): unknown {
    const p = PeopleService.method;
    const o = OperatorService.method;
    const as = <I extends DescMessage>(m: { input: I }) => input as MessageShape<I> & { $m?: typeof m };
    const asOf = timestampFromDate(this.now());
    switch (name) {
      case 'startSignIn': {
        const state = crypto.randomUUID();
        this.pending.add(state);
        headers['Set-Cookie'] = `__Host-sluis_console_start=${state}; Max-Age=600; ${COOKIE}`;
        return { url: `${base}/fake/sign-in?state=${state}` };
      }
      case 'finishSignIn': {
        const { code, state } = as(o.finishSignIn);
        // sluis takes a code that comes twice for a stolen one, and ends what the first one made.
        if (this.used.has(state)) this.signOutAll();
        this.used.add(state);
        if (!this.pending.delete(state) || cookie['__Host-sluis_console_start'] !== state || !(code in this.ways)) throw new Refused(Reason.SIGN_IN_FAILED);
        this.provedAt = this.now();
        this.ways[code]?.[1](this);
        headers['Set-Cookie'] = [this.sessionCookie(), `__Host-sluis_console_start=; Max-Age=0; ${COOKIE}`];
        return {};
      }
      case 'whoAmI': {
        if (this.operatorUnknown) return { installation: 'sluis.example.org' };
        const fresh = new Date(this.provedAt.getTime() + FRESH_MS);
        return {
          accounts: [this.operator.account],
          name: this.operator.name,
          email: this.operator.account === 'corp/1001' ? 'alice@example.org' : 'ivan@example.org',
          provedAt: timestampFromDate(this.provedAt),
          freshUntil: fresh > this.now() ? timestampFromDate(fresh) : undefined,
          endsAt: timestampFromDate(new Date(this.now().getTime() + 7 * 3_600_000)),
          installation: 'sluis.example.org',
        };
      }
      case 'signOut':
        this.sessions.delete(cookie['__Host-sluis_console'] ?? '');
        headers['Set-Cookie'] = `__Host-sluis_console=; Max-Age=0; ${COOKIE}`;
        return { url: `${base}/fake/end` };
      case 'listPeople':
        return {
          people: this.world.people.map((x) => ({ ...this.shown(x), ...(x.uncounted ? {} : { signIns: x.signIns.length, agents: x.agents.length }) })),
          more: this.world.more,
          unnamed: this.world.unnamed,
          unreadable: this.world.unreadable,
          asOf,
        };
      case 'getPerson':
        return { person: this.shown(this.person(as(p.getPerson).person)), asOf };
      case 'listSignIns': {
        const x = this.person(as(p.listSignIns).person);
        return {
          signIns: x.signIns.slice(0, this.takes).map((s, i) => ({ ...s, number: i + 1 })),
          agents: x.agents.slice(0, this.takes).map((a, i) => ({ ...a, number: i + 1 })),
          list: this.give({ list: { ...x, signIns: [...x.signIns], agents: [...x.agents] } }),
          moreSignIns: x.cutOff || x.signIns.length > this.takes,
          morePrograms: x.cutOff,
          moreAgents: x.cutOff || x.agents.length > this.takes,
          unreadable: x.unreadable,
          asOf,
        };
      }
      case 'listPasskeys':
        return { passkeys: this.person(as(p.listPasskeys).person).passkeys, asOf };
      case 'listLogouts': {
        const x = this.person(as(p.listLogouts).person);
        return { logouts: x.logouts, more: x.cutOff, asOf };
      }
      case 'prepareEnd':
        return this.prepareEnd(as(p.prepareEnd));
      case 'prepareHold': {
        const { person, reason } = as(p.prepareHold);
        const x = this.person(person);
        if (x.you) throw new Refused(Reason.SELF);
        if (reason === '' || new TextEncoder().encode(reason).length > 256 || /[\p{Cc}\p{Cf}]/u.test(reason)) throw new Refused(Reason.INVALID);
        const run = () => {
          const alreadyHeld = x.blocked === Blocked.YES;
          if (!alreadyHeld) x.hold = { heldAt: timestampFromDate(this.now()), reason, heldBy: ['corp/1001'], heldByName: 'Alice Example' };
          x.blocked = Blocked.YES;
          return { alreadyHeld, recordMissing: this.recordMissing };
        };
        return { handle: this.give({ run }), expiresAt: this.expiry() };
      }
      case 'prepareRemovePasskey': {
        const { person, passkey } = as(p.prepareRemovePasskey);
        const x = this.person(person);
        if (x.you) throw new Refused(Reason.SELF);
        const found = x.passkeys.find((k) => k.id === passkey);
        if (!found) throw new Refused(Reason.GONE);
        const run = () => {
          if (this.afterEnd.incomplete) return { incomplete: true, passkeysLeft: x.passkeys.length - 1 };
          x.passkeys = x.passkeys.filter((k) => k !== found);
          return { passkeysLeft: x.passkeys.length };
        };
        return { handle: this.give({ run }), expiresAt: this.expiry(), passkey: found, passkeysStay: x.passkeys.length - 1 };
      }
      case 'confirmEnd':
        return this.take(as(p.confirmEnd).handle).run?.();
      case 'confirmHold':
        return this.take(as(p.confirmHold).handle).run?.();
      case 'confirmRemovePasskey':
        return this.take(as(p.confirmRemovePasskey).handle).run?.();
      case 'release': {
        const x = this.person(as(p.release).person);
        const notHeld = x.blocked !== Blocked.YES;
        x.blocked = Blocked.NO;
        x.hold = undefined;
        return { notHeld };
      }
    }
  }

  private shown(x: FakePerson): MessageInitShape<typeof PersonSchema> {
    return {
      account: x.account,
      name: x.name,
      email: x.email,
      seenAt: x.seenAt && timestampFromDate(x.seenAt),
      you: x.you ?? false,
      blocked: x.blocked,
      hold: this.holds ? x.hold : undefined,
    };
  }

  private expiry() {
    return timestampFromDate(new Date(this.now().getTime() + HANDLE_MS));
  }

  private give(what: { run?: () => unknown; list?: FakePerson }): string {
    const handle = crypto.randomUUID();
    this.handles.set(handle, { ...what, until: this.now().getTime() + HANDLE_MS });
    return handle;
  }

  /** The time runs out for every list and handle that is out. */
  expireHandles(): void {
    for (const h of this.handles.values()) h.until = 0;
  }

  private take(handle: string, keep = false) {
    const h = this.handles.get(handle);
    if (!keep) this.handles.delete(handle);
    if (!h || h.until <= this.now().getTime()) throw new Refused(Reason.OUTDATED);
    return h;
  }

  private prepareEnd(input: MessageShape<typeof PeopleService.method.prepareEnd.input>) {
    const x = this.person(input.person);
    // What does not fit is only in the numbers of what stays: `more` is for what could not be read.
    let signIns = x.signIns.slice(0, this.takes);
    let agents = x.agents.slice(0, this.takes);
    if (input.target.case !== 'all') {
      const { list } = this.take(input.list, true);
      const at = (input.target.value ?? 0) - 1;
      signIns = input.target.case === 'signIn' ? [list?.signIns[at] ?? {}] : [];
      agents = input.target.case === 'agent' ? [list?.agents[at] ?? {}] : [];
      if (!signIns.some((e) => x.signIns.includes(e)) && !agents.some((e) => x.agents.includes(e))) throw new Refused(Reason.GONE);
    }
    const used = signIns.flatMap((s) => s.programs ?? []).map((u) => u.program?.client);
    const sessions = signIns.reduce((n, s) => n + (s.sessions ?? 0), 0);
    const run = () => {
      if (!this.afterEnd.incomplete) {
        x.signIns = x.signIns.filter((s) => !signIns.includes(s));
        x.agents = x.agents.filter((a) => !agents.includes(a));
        if (this.afterEnd.left) x.signIns.push({ ended: true, programs: [{ program: programs.photos }], sessions: this.afterEnd.left });
        const endedAt = timestampFromDate(this.now());
        const programsOf = signIns.flatMap((s) => s.programs ?? []).map((u) => u.program ?? programs.wiki);
        const told = [Told.YES, Told.NOT_YET, Told.NO_ADDRESS, Told.GIVEN_UP];
        const more = programsOf.length > 1 ? [programs.photos] : [];
        x.logouts = [
          ...[...programsOf, ...more].map((program, i) => ({
            program,
            told: told[i % told.length] ?? Told.YES,
            endedAt,
            decidedAt: endedAt,
            nextAt: timestampFromDate(new Date(this.now().getTime() + 2 * 60_000)),
            attempts: i,
          })),
          ...x.logouts,
        ];
      }
      const done = this.afterEnd.incomplete ? 0 : 1;
      const left = input.target.case === 'all' ? x.signIns.length + x.agents.length : 0;
      return { signInsEnded: signIns.length * done, agentsEnded: agents.length * done, sessionsEnded: sessions * done, left, ...this.afterEnd };
    };
    return {
      handle: this.give({ run }),
      expiresAt: this.expiry(),
      signIns,
      agents,
      programsEnd: new Set(used).size,
      sessionsEnd: sessions,
      signInsStay: x.signIns.length - signIns.length,
      agentsStay: x.agents.length - agents.length,
      sessionsStay: 0,
      more: this.moreEnds,
      // Where nothing ends there is no token to speak of.
      tokensWorkFor: signIns.length + agents.length > 0 ? durationFromMs(10 * 60_000) : undefined,
    };
  }
}
