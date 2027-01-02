import assert from 'node:assert/strict';
import { test } from 'node:test';
import { create, type MessageInitShape } from '@bufbuild/protobuf';
import { durationFromMs, timestampFromDate } from '@bufbuild/protobuf/wkt';
import {
  Blocked,
  ConfirmEndResponseSchema,
  ConfirmHoldResponseSchema,
  ConfirmRemovePasskeyResponseSchema,
  LogoutSchema,
  PersonSchema,
  PrepareEndResponseSchema,
  ReleaseResponseSchema,
  Told,
} from '../../src/gen/sluis/console/v2alpha1/console_pb.js';
import { endedOutcome, heldOutcome, releasedOutcome, removedOutcome } from '../../src/outcome.ts';
import { cameBack, personAddress, rememberPlace, routeOf, safeAddress, takePlace, takeQuestion } from '../../src/route.ts';
import { called, cut, plain, program } from '../../src/text.ts';
import { after, dateOf, longer, moment, sentence } from '../../src/time.ts';
import {
  CHOICES,
  choicesOf,
  directory,
  endsWords,
  listAddress,
  logoutRows,
  matches,
  nothingOpen,
  openWords,
  programWords,
  reasonFault,
  restWords,
  shows,
  sorted,
  staysWords,
} from '../../src/words.ts';

test('characters that nobody sees, or that turn the line, become a mark', () => {
  assert.equal(plain('Alice\u202Ecod.exe'), 'Alice\uFFFDcod.exe');
  assert.equal(plain('a\u200Bb\u2066c\u00ADd\nd\u3164e\u{E0041}f'), 'a\uFFFDb\uFFFDc\uFFFDd\uFFFDd\uFFFDe\uFFFDf');
  // Code points that Unicode keeps for what is drawn as nothing, those without a character too, and the empty Braille cell.
  assert.equal(plain('a\u{E0000}b\u{1D173}c\u2065d\uFFF0e\u034Ff\uFE0Fg\u{E0FFF}h\u2800i'), 'a\uFFFDb\uFFFDc\uFFFDd\uFFFDe\uFFFDf\uFFFDg\uFFFDh\uFFFDi');
  assert.equal(plain('  a\u00A0\u3000 b '), 'a b');
  assert.equal(plain(`Z${'\u0351'.repeat(40)}`), `Z${'\u0351'.repeat(3)}`);
  assert.equal(plain('Zoë 山田 Ж <b>'), 'Zoë 山田 Ж <b>');
});

test('a long text is cut between letters: an identifier in the middle, a name at its end', () => {
  assert.equal(cut('corp/1234567890', 9, 'middle'), 'corp…7890');
  assert.equal(cut('Alice Example', 7), 'Alice…');
  assert.equal(cut('👩‍👩‍👧‍👦👩‍👩‍👧‍👦👩‍👩‍👧‍👦', 2), '👩‍👩‍👧‍👦…');
  assert.equal(cut('short', 5), 'short');
});

test('the sessions of one program that need the same are one row', () => {
  const one = (client: string, told: Told) => create(LogoutSchema, { program: { client }, told });
  const rows = logoutRows([
    one('cli', Told.NO_ADDRESS),
    one('wiki', Told.YES),
    one('cli', Told.NO_ADDRESS),
    one('wiki', Told.YES),
    one('wiki', Told.GIVEN_UP),
    one('', Told.NO_ADDRESS),
    one('', Told.NO_ADDRESS),
  ]);
  assert.deepEqual(
    rows.map((r) => [r.logout.program?.client, r.logout.told, r.sessions]),
    [
      ['cli', Told.NO_ADDRESS, 2],
      ['wiki', Told.YES, 1],
      ['wiki', Told.YES, 1],
      ['wiki', Told.GIVEN_UP, 1],
      ['', Told.NO_ADDRESS, 1],
      ['', Told.NO_ADDRESS, 1],
    ],
  );
  assert.equal(new Set(rows.map((r) => r.key)).size, rows.length);
});

test('a person without a name is called by the address, and then by the account', () => {
  assert.equal(called({ name: ' ', email: 'bob@example.org', account: 'corp/1' }), 'bob@example.org');
  assert.equal(called({ name: '', email: '', account: 'corp/1' }), 'corp/1');
  assert.equal(called({ name: '', email: '', account: '' }), 'Somebody without an account');
  assert.equal(program({ client: 'wiki', name: '' }), 'wiki');
  assert.equal(program(undefined), 'a program that is not known');
});

test('times: words for the days beside today, and no invalid date ever', () => {
  const now = new Date(2026, 11, 30, 10, 24);
  assert.equal(moment(new Date(2026, 11, 30, 9, 12), now), 'today, 09:12');
  assert.equal(moment(new Date(2026, 11, 29, 23, 59), now), 'yesterday, 23:59');
  assert.equal(moment(new Date(2026, 11, 31, 0, 0), now), 'tomorrow, 00:00');
  assert.equal(moment(new Date(2026, 11, 3, 8, 5), now), '3 December, 08:05');
  assert.equal(moment(new Date(2027, 0, 3, 8, 5), now), '3 January 2027, 08:05');
  assert.equal(sentence(new Date(2026, 11, 27, 10, 21), now), 'on 27 December at 10:21');
  assert.equal(dateOf(undefined), undefined);
  assert.equal(dateOf({ ...timestampFromDate(now), seconds: 10n ** 15n }), undefined);
  assert.equal(dateOf({ ...timestampFromDate(now), seconds: 0n }), undefined);
  assert.equal(moment(after(new Date(2026, 11, 30, 10, 24, 30), durationFromMs(600_000)), now), 'today, 10:35');
  assert.equal(longer(durationFromMs(600_000)), '10 more minutes');
  assert.equal(longer(durationFromMs(60_500)), '2 more minutes');
  assert.equal(longer(durationFromMs(3 * 3_600_000 + 1)), '4 more hours');
});

test('the account is behind the # of the address, where no server sees it', () => {
  for (const account of ['corp/1042', 'corp/a b#c?d&e%', 'partner/erin@example.net', 'corp/ü/山']) {
    const url = new URL(personAddress(account), 'https://console.example.org');
    assert.equal(url.pathname + url.search, '/person');
    assert.deepEqual(routeOf(url), { page: 'person', account });
  }
  assert.deepEqual(routeOf({ pathname: '/person', hash: '' }), { page: 'unknown' });
  assert.deepEqual(routeOf({ pathname: '/person', hash: '#%zz' }), { page: 'unknown' });
  assert.deepEqual(routeOf({ pathname: '/person/corp', hash: '' }), { page: 'unknown' });
});

test('the place to go back to is a page of the console and nothing else, and is used once', () => {
  const kept = new Map<string, string>();
  const store = {
    getItem: (k: string) => kept.get(k) ?? null,
    setItem: (k: string, v: string) => kept.set(k, v),
    removeItem: (k: string) => kept.delete(k),
  } as unknown as Storage;
  rememberPlace({ pathname: '/person', hash: '#corp/1042' }, store);
  assert.deepEqual([...kept], [['sluis.return', '/person#corp/1042']]);
  assert.equal(takePlace(store), '/person#corp/1042');
  assert.equal(takePlace(store), '/');
  for (const bad of ['https://evil.example.com/', '//evil.example.com', 'javascript:alert(1)', '/person', '/person#', '/api/x']) {
    kept.set('sluis.return', bad);
    assert.equal(takePlace(store), '/', bad);
  }
  kept.set('sluis.return', 'left over');
  rememberPlace({ pathname: '/', hash: '' }, store);
  assert.equal(kept.size, 0);
});

test('what /callback brings, and where the browser may be sent', () => {
  assert.deepEqual(cameBack('?code=a&state=b&iss=c'), { code: 'a', state: 'b', iss: 'c' });
  assert.deepEqual(cameBack('?code=a&state=b'), { code: 'a', state: 'b', iss: '' });
  for (const bad of ['', '?code=a', '?state=b', '?error=access_denied&state=b', '?code=a&state=b&error=x']) assert.equal(cameBack(bad), undefined, bad);
  assert.equal(safeAddress('https://sluis.example.org/authorize', 'https:'), 'https://sluis.example.org/authorize');
  assert.equal(safeAddress('http://localhost:1/x', 'http:'), 'http://localhost:1/x');
  for (const bad of ['http://sluis.example.org/', 'javascript:alert(1)', 'data:text/html,x', '/authorize', '']) {
    assert.equal(safeAddress(bad, 'https:'), undefined, bad);
  }
});

const person = (p: MessageInitShape<typeof PersonSchema>) => create(PersonSchema, p);

test('the search looks at the name, the address and the account, without case and accents', () => {
  const zoe = person({ account: 'corp/7', name: 'Zoë Example', email: 'z@example.org', blocked: Blocked.NO });
  const words = (w: string) => matches(zoe, w);
  for (const w of ['', 'ZOE', 'exam zoë', 'corp/7', '@example.org']) assert.ok(words(w), w);
  assert.ok(!words('zoe corp/8'));
  assert.ok(!shows(zoe, 'blocked', NOW));
  // Not known is not "no": it stays in the list of who is blocked.
  assert.ok(shows(person({ account: 'corp/8' }), 'blocked', NOW));
});

test('the address of the list holds closed choices and nothing else', () => {
  assert.deepEqual(choicesOf(''), CHOICES);
  assert.equal(listAddress(CHOICES), '/');
  const chosen = { show: 'blocked', from: 'corp', sort: 'seen', desc: true } as const;
  assert.equal(listAddress(chosen), '/?show=blocked&from=corp&sort=seen&dir=desc');
  assert.deepEqual(choicesOf('?show=blocked&from=corp&sort=seen&dir=desc'), chosen);
  assert.deepEqual(choicesOf('?show=bob&from=bob%40example.org&sort=bob&q=bob&dir=up'), CHOICES);
  assert.equal(listAddress(choicesOf('?from=Bob Example&words=bob')), '/');
  assert.equal(directory('corp/1042'), 'corp');
  for (const account of ['1042', '/1042', 'bob@example.org/1']) assert.equal(directory(account), '', account);
});

test('a filter takes nobody of whom it is not known, and an order puts them last', () => {
  const [a, b, c] = [person({ account: 'a', signIns: 1 }), person({ account: 'b' }), person({ account: 'c', signIns: 3 })];
  assert.deepEqual(
    [a, b, c].map((p) => shows(p, 'in', NOW)),
    [true, false, true],
  );
  assert.equal(shows(b, 'quiet', NOW), false);
  for (const desc of [true, false])
    assert.deepEqual(
      sorted([a, b, c], 'signins', desc).map((p) => p.account),
      desc ? ['c', 'a', 'b'] : ['a', 'c', 'b'],
    );
});

test('the question to come back to is its kind and nothing that was typed, and is used once', () => {
  const kept = new Map<string, string>();
  const store = {
    getItem: (k: string) => kept.get(k) ?? null,
    setItem: (k: string, v: string) => kept.set(k, v),
    removeItem: (k: string) => kept.delete(k),
  } as unknown as Storage;
  const at = { pathname: '/person', hash: '#corp/1042' };
  rememberPlace(at, store, 'block');
  assert.equal(takeQuestion(store), 'block');
  assert.equal(takeQuestion(store), undefined);
  for (const bad of ['block:Laptop stolen', 'confirm', 'end-sign-in:x', 'remove-passkey:a b']) {
    rememberPlace(at, store, bad);
    assert.equal(takeQuestion(store), undefined, bad);
  }
  rememberPlace({ pathname: '/', hash: '', search: '?show=blocked&words=bob' }, store, 'block');
  assert.deepEqual([...kept], [['sluis.return', '/?show=blocked']]);
  assert.equal(takePlace(store), '/?show=blocked');
});

test('what is not known of a person is never 0', () => {
  assert.equal(openWords(person({})), '');
  assert.equal(openWords(person({ signIns: 0 })), 'No sign-ins, agents not known');
  assert.equal(openWords(person({ agents: 2 })), 'Sign-ins not known, 2 agents');
  assert.equal(openWords(person({ signIns: 0, agents: 0 })), 'No sign-ins');
  assert.equal(openWords(person({ signIns: 2, agents: 1 })), '2 sign-ins, 1 agent');
  assert.equal(openWords(person({ signIns: 0, agents: 1 })), 'No sign-ins, 1 agent');
});

const plan = (p: MessageInitShape<typeof PrepareEndResponseSchema>) => create(PrepareEndResponseSchema, p);

test('what would end is said with everything under it, and "at least" when there is more', () => {
  assert.equal(endsWords(plan({ signIns: [{}, {}], agents: [{}], programsEnd: 2 })), '2 sign-ins with everything under them, 2 programs, 1 agent');
  assert.equal(endsWords(plan({ signIns: [{}], more: true })), 'At least 1 sign-in with everything under it');
  assert.equal(endsWords(plan({ more: true })), 'More than could be read');
  assert.equal(endsWords(plan({ sessionsEnd: 1 })), '1 session of a program');
  assert.equal(staysWords(plan({ signInsStay: 1 }), false), '1 other sign-in and no other agents');
  assert.equal(programWords({ programs: [], sessions: 0 } as never), 'None');
  assert.equal(programWords({ programs: [], sessions: 2 } as never), '2 sessions of programs that are not known');
});

test('what one step for everything leaves open is said, and is never "nothing is open"', () => {
  assert.equal(restWords(plan({ signIns: [{}] })), '');
  assert.equal(restWords(plan({ signInsStay: 1, agentsStay: 10, sessionsStay: 2 })), '1 sign-in, 10 agents, 2 sessions of programs');
  assert.ok(nothingOpen(plan({})));
  for (const open of [{ signIns: [{}] }, { agents: [{}] }, { sessionsEnd: 1 }, { more: true }, { agentsStay: 1 }, { sessionsStay: 1 }])
    assert.ok(!nothingOpen(plan(open)), Object.keys(open).join());
});

const NOW = new Date(2026, 11, 30, 10, 24);
const ended = (target: 'all' | 'sign-in' | 'agent', r: MessageInitShape<typeof ConfirmEndResponseSchema>, tokens = 600_000) =>
  endedOutcome(target, create(ConfirmEndResponseSchema, r), durationFromMs(tokens), NOW);

test('the outcome says that nothing is left only when that is so', () => {
  assert.deepEqual(ended('all', { signInsEnded: 2, agentsEnded: 1, sessionsEnded: 3 }), {
    complete: true,
    lines: [
      'Ended: 2 sign-ins, 1 agent, 3 sessions of programs.',
      'Nothing is left that sluis knows of.',
      'Tokens that are out already work until today at 10:34 at the latest.',
    ],
    tell: true,
  });
  assert.equal(ended('sign-in', { signInsEnded: 1, sessionsEnded: 3 }).lines[0], 'The sign-in has ended, with everything under it: 3 sessions of programs.');
  // Of an agent no program is told, no token works for no time, and where nothing ended there is nothing to add.
  assert.deepEqual(ended('agent', { agentsEnded: 1 }, 0).lines, ['The agent has ended.']);
  assert.deepEqual(ended('all', {}).lines, ['Nothing was open, so nothing ended.']);
  const unknown = endedOutcome('agent', create(ConfirmEndResponseSchema, { agentsEnded: 1 }), undefined, NOW);
  assert.match(unknown.lines.join(' '), /It is not known how long tokens/);
  for (const target of ['all', 'sign-in', 'agent'] as const) {
    for (const r of [{ incomplete: true }, { left: 1 }, { left: 2, incomplete: true, signInsEnded: 1 }]) {
      const o = ended(target, r);
      assert.equal(o.complete, false);
      assert.doesNotMatch(o.lines.join(' '), /Nothing is left|has ended, with|agent has ended\./);
    }
  }
  assert.match(ended('all', { left: 2, signInsEnded: 1 }).lines.join(' '), /2 things are still open/);
  assert.match(ended('all', { sessionsNotShown: 1, sessionsEnded: 1 }).lines.join(' '), /At least 1 session of these was not shown before/);
});

test('the outcomes of a block, its end, and a passkey', () => {
  assert.deepEqual(heldOutcome(create(ConfirmHoldResponseSchema, {})), { complete: true, lines: [] });
  assert.match(heldOutcome(create(ConfirmHoldResponseSchema, { alreadyHeld: true })).lines[0] ?? '', /first reason/);
  const missing = heldOutcome(create(ConfirmHoldResponseSchema, { recordMissing: true }));
  assert.equal(missing.complete, false);
  assert.match(missing.lines[0] ?? '', /audit log has no complete record/);
  assert.match(releasedOutcome(create(ReleaseResponseSchema, { notHeld: true })).lines[0] ?? '', /no block/);
  assert.match(removedOutcome(create(ConfirmRemovePasskeyResponseSchema, { passkeysLeft: 1 })).lines[0] ?? '', /1 other passkey is left/);
  assert.match(removedOutcome(create(ConfirmRemovePasskeyResponseSchema, { incomplete: true })).lines[0] ?? '', /still there/);
});

test('the reason of a block follows the rule of the contract', () => {
  assert.equal(reasonFault('Laptop stolen'), undefined);
  assert.equal(reasonFault(' Zoë’s laptop '), undefined);
  assert.equal(reasonFault('a'.repeat(256)), undefined);
  assert.match(reasonFault('é'.repeat(129)) ?? '', /too long/);
  assert.match(reasonFault('  ') ?? '', /Write why/);
  assert.match(reasonFault('stolen\u200B') ?? '', /nobody can see/);
});
