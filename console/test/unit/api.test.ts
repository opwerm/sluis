import assert from 'node:assert/strict';
import { afterEach, test } from 'node:test';
import { API_VERSION, call, mayHaveHappened, Refusal } from '../../src/api.ts';
import { Blocked, PeopleService, Reason } from '../../src/gen/sluis/console/v2alpha1/console_pb.js';
import { sayingOf } from '../../src/reasons.ts';

const real = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = real;
});

const { getPerson } = PeopleService.method;

/** Answers every call with this, and keeps what was asked. */
function answers(status: number, body: string, headers: Record<string, string>) {
  const asked: { url: string; init: RequestInit }[] = [];
  globalThis.fetch = async (url, init) => {
    asked.push({ url: String(url), init: init ?? {} });
    return new Response(body, { status, headers });
  };
  return asked;
}

async function refusal(of: Promise<unknown>): Promise<Refusal> {
  try {
    await of;
  } catch (e) {
    assert.ok(e instanceof Refusal, String(e));
    return e;
  }
  throw new Error('it was not refused');
}

const problem = (reason: unknown) => JSON.stringify({ type: 'about:blank', title: 'No', status: 403, code: 'permission_denied', reason });
const PROBLEM = { 'Content-Type': 'application/problem+json', 'Atoom-Correlation-Id': 'request-1' };

test('a call goes to the path of the method, with the version and the body as JSON', async () => {
  const asked = answers(200, '{}', { 'Content-Type': 'application/json' });
  await call(getPerson, { person: 'corp/1042' });
  assert.equal(asked[0]?.url, '/api/sluis.console.v2alpha1.PeopleService/GetPerson');
  const { method, headers, body, cache, redirect } = asked[0].init;
  assert.deepEqual({ method, body, cache, redirect }, { method: 'POST', body: '{"person":"corp/1042"}', cache: 'no-store', redirect: 'error' });
  assert.deepEqual(headers, { 'Content-Type': 'application/json', 'Sluis-Console-Api': API_VERSION });
});

test('an answer is read, and what a newer console adds is unknown and no error', async () => {
  const person = { account: 'corp/1042', blocked: 'BLOCKED_ON_TUESDAYS', shoeSize: 43 };
  answers(200, JSON.stringify({ person, news: true }), { 'Content-Type': 'application/json; charset=utf-8' });
  const got = await call(getPerson, { person: 'corp/1042' });
  assert.equal(got.person?.account, 'corp/1042');
  assert.equal(got.person?.blocked, Blocked.UNSPECIFIED);
  assert.equal(got.person?.signIns, undefined);
});

test('every reason of the contract arrives, with the id of the request, and has a text of its own', async () => {
  const titles = new Map<string, string>();
  for (const [name, value] of Object.entries(Reason).filter((e): e is [string, Reason] => typeof e[1] === 'number')) {
    if (value === Reason.UNSPECIFIED) continue;
    answers(403, problem(`REASON_${name}`), PROBLEM);
    const r = await refusal(call(getPerson, {}));
    assert.equal(r.reason, value, name);
    assert.equal(r.requestId, 'request-1');
    const said = sayingOf(r);
    assert.ok(said.text, name);
    assert.equal(titles.get(said.title), undefined, `${name} has the title of ${titles.get(said.title)}`);
    titles.set(said.title, name);
  }
  assert.equal(titles.size, 12);
});

test('a refusal without a reason that is known is a failure', async () => {
  for (const body of [problem('REASON_FROM_LATER'), problem(99), problem('REASON_UNSPECIFIED'), problem(undefined), '{}', '[]', 'null', 'no JSON', '']) {
    answers(403, body, PROBLEM);
    assert.equal((await refusal(call(getPerson, {}))).reason, Reason.FAILED, body);
  }
});

test('a page of a proxy is a failure, also when it looks like a success', async () => {
  answers(502, '<h1>Bad gateway</h1>', { 'Content-Type': 'text/html' });
  assert.deepEqual({ ...(await refusal(call(getPerson, {}))) }, { ...new Refusal(Reason.FAILED), requestId: '' });
  answers(200, '<h1>Hello</h1>', { 'Content-Type': 'text/html', 'Atoom-Correlation-Id': 'request-2' });
  const r = await refusal(call(getPerson, {}));
  assert.equal(r.reason, Reason.FAILED);
  assert.equal(r.requestId, 'request-2');
});

test('an answer that is not of the contract is a failure', async () => {
  for (const body of ['', '{', '[]', '{"person":7}', '{"asOf":"yesterday"}']) {
    answers(200, body, { 'Content-Type': 'application/json' });
    assert.equal((await refusal(call(getPerson, {}))).reason, Reason.FAILED, body);
  }
});

test('no answer at all is "not known", and says to look at the network', async () => {
  globalThis.fetch = () => Promise.reject(new TypeError('Failed to fetch'));
  const r = await refusal(call(getPerson, {}));
  assert.equal(r.reason, Reason.UNAVAILABLE);
  assert.equal(r.silent, true);
  assert.equal(sayingOf(r).state, 'unknown');
  assert.match(sayingOf(r).text, /network/);
});

test('a call that the page itself stops is no refusal', async () => {
  const stop = new AbortController();
  globalThis.fetch = (_, init) => new Promise((_ok, no) => init?.signal?.addEventListener('abort', () => no(init.signal?.reason)));
  const going = call(getPerson, {}, stop.signal);
  stop.abort();
  await assert.rejects(going, { name: 'AbortError' });
});

test('the time to wait is taken from the header, within reason', async () => {
  for (const [header, wait] of [
    ['7', 7],
    ['99999', 3600],
    ['soon', 0],
    ['-3', 0],
    ['', 0],
  ] as const) {
    answers(429, problem('REASON_BUSY'), { ...PROBLEM, 'Retry-After': header });
    assert.equal((await refusal(call(getPerson, {}))).wait, wait, header);
  }
  assert.match(sayingOf(new Refusal(Reason.BUSY, { wait: 7 })).text, /7 seconds/);
});

test('only a refusal that says nothing about the work leaves it open whether it was done', () => {
  const open = Object.values(Reason).filter((r): r is Reason => typeof r === 'number' && mayHaveHappened(new Refusal(r)));
  assert.deepEqual(open, [Reason.UNAVAILABLE, Reason.FAILED]);
});
