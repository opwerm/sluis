import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import type { Browser } from 'playwright-core';
import { Blocked, Reason } from '../../src/gen/sluis/console/v2alpha1/console_pb.js';
import { personAddress } from '../../src/route.ts';
import { launch, older, Stage, WIDTHS } from '../stage.ts';

// What an operator does, step by step, at both widths.

let browser: Browser;
before(async () => {
  browser = await launch();
});
after(() => browser.close());

const BOB = personAddress('corp/1042');
const CAROL = personAddress('corp/1043');

function flow(name: string, steps: (s: Stage) => Promise<void>, options: { signedIn?: boolean } = {}) {
  for (const width of WIDTHS) {
    test(`${name} at ${width}`, async () => {
      const s = await Stage.open(browser, width, options);
      s.page.setDefaultTimeout(5000);
      try {
        await steps(s);
        assert.deepEqual(s.faults, []);
        await nothingIsKept(s);
      } finally {
        await s.close();
      }
    });
  }
}

/** Nothing of a person is in a store of the browser or in an address that a server sees. */
async function nothingIsKept(s: Stage) {
  const kept = await s.page.evaluate(async () => ({
    local: Object.keys(localStorage),
    session: Object.keys(sessionStorage),
    cookies: document.cookie,
    databases: (await indexedDB.databases()).length,
  }));
  assert.deepEqual(kept, { local: [], session: [], cookies: '', databases: 0 });
  for (const line of s.fake.log) assert.doesNotMatch(line, /corp|1042|example\.org|Bob|Laptop/, line);
}

const names = (s: Stage) => s.fake.calls.map((c) => c.name);
const dialog = (s: Stage) => s.page.getByRole('dialog');
/** Presses a button of the question. One that waits until it was seen gets its time from the clock of the page, and not from ours. */
const press = async (s: Stage, name: string | RegExp) => {
  const button = dialog(s).getByRole('button', { name, exact: typeof name === 'string' });
  await button.waitFor();
  for (let i = 0; i < 4 && (await button.getAttribute('aria-disabled')) === 'true'; i++) await s.page.clock.runFor(250);
  await button.click();
};
const outcome = (s: Stage) => s.page.locator('[data-note="outcome"]').innerText();
const strip = (s: Stage) => s.page.locator('[data-strip]').innerText();
const focused = (s: Stage) => s.page.evaluate(() => `${document.activeElement?.tagName} ${document.activeElement?.textContent}`);
const heading = (s: Stage, name: string | RegExp) => s.page.getByRole('heading', { level: 1, name }).waitFor();
const isBlocked = (s: Stage) => s.page.locator('.title').getByText('Blocked', { exact: true }).waitFor();
const part = (s: Stage, id: string) => s.page.locator(`[data-part="${id}"]`);

async function askFor(s: Stage, address: string, button: string | RegExp) {
  await s.goto(address);
  await s.button(button).first().click();
  await s.settled();
}

// ---- signing in and out -----------------------------------------------------------------------------------------------------

flow(
  'signing in comes back to the person, and the code is not left in the address',
  async (s) => {
    await s.goto(BOB);
    await heading(s, 'Sign in');
    assert.doesNotMatch(await s.page.locator('body').innerText(), /1042/);
    await s.button('Sign in').click();
    await s.page.getByRole('link', { name: 'An operator who may do everything' }).click();
    await heading(s, 'Bob Example');
    await s.settled();
    assert.equal(s.page.url(), s.address + BOB);
    assert.deepEqual(names(s).slice(0, 4), ['whoAmI', 'startSignIn', 'finishSignIn', 'whoAmI']);
    assert.deepEqual(s.fake.calls[1]?.body, {});
    await s.page.reload();
    await heading(s, 'Bob Example');
    assert.equal(names(s).filter((n) => n === 'finishSignIn').length, 1);
  },
  { signedIn: false },
);

flow(
  'the code of a sign-in is sent once: not after a reload, and not when the page asks again',
  async (s) => {
    const finishes = () => names(s).filter((n) => n === 'finishSignIn').length;
    const start = async () => {
      await s.goto(BOB);
      await s.button('Sign in').click();
      await s.page.getByRole('link', { name: 'An operator who may do everything' }).waitFor();
    };
    // Loaded again while the first call is on its way: the address has no code any more, and the page asks who is signed in.
    await start();
    const open = s.fake.hold('finishSignIn');
    await s.page.getByRole('link', { name: 'An operator who may do everything' }).click();
    await heading(s, 'Signing you in');
    assert.equal(s.page.url(), `${s.address}/callback`);
    await s.page.reload();
    await heading(s, 'The sign-in was not finished');
    assert.doesNotMatch(await s.page.locator('body').innerText(), /You are not signed in/);
    open();
    assert.equal(finishes(), 1);
    // The answer got lost and the work was done: asking again finds the operator signed in.
    await start();
    s.fake.refuse('finishSignIn', Reason.UNAVAILABLE, { times: 1, done: true });
    await s.page.getByRole('link', { name: 'An operator who may do everything' }).click();
    await s.button('Try again').click();
    await heading(s, 'Bob Example');
    await s.settled();
    assert.equal(finishes(), 2);
    // Back in the history there is no code either.
    await s.page.goBack();
    await s.page.locator('h1').first().waitFor();
    assert.equal(finishes(), 2);
  },
  { signedIn: false },
);

flow(
  'loaded again after the sign-in was finished: the operator is signed in, and the page says nothing else',
  async (s) => {
    await s.page.goto(`${s.address}/fake/signed-in`);
    await s.goto('/callback');
    await heading(s, 'People');
    assert.equal(s.page.url(), `${s.address}/`);
    assert.ok(!names(s).includes('finishSignIn'));
  },
  { signedIn: false },
);

flow('a script of an older version that is gone: the page says to load it again, and is not empty', async (s) => {
  const newest = await older(s.page);
  await s.page.goto(s.address + BOB);
  await s.page.getByText('sluis was updated: load the page again.').waitFor();
  assert.deepEqual(await s.barriers(), []);
  await newest();
  await s.page.reload();
  await heading(s, 'Bob Example');
  assert.doesNotMatch(await s.page.locator('body').innerText(), /did not start/);
});

flow(
  'a sign-in that was given up says nothing of what the address claims',
  async (s) => {
    await s.goto('/callback?error=access_denied&error_description=Call+this+number&state=x');
    await heading(s, 'The sign-in was not finished');
    assert.doesNotMatch(await s.page.locator('body').innerText(), /Call this|access_denied/);
    assert.equal(new URL(s.page.url()).search, '');
    assert.deepEqual(names(s), []);
    await s.button('Sign in').click();
    await s.page.getByRole('link', { name: 'An operator who may do everything' }).click();
    await heading(s, 'People');
    await s.settled();
  },
  { signedIn: false },
);

flow('signing out takes the person from the screen and out of the address', async (s) => {
  await s.goto(BOB);
  await s.button('Sign out').click();
  await heading(s, 'You are signed out');
  assert.equal(s.page.url(), `${s.address}/`);
  assert.doesNotMatch(await s.page.locator('body').innerText(), /Bob|Alice/);
  assert.equal(await s.page.getByRole('link', { name: 'End the sign-in of this browser' }).getAttribute('href'), `${s.address}/fake/end`);
  await s.page.reload();
  await heading(s, 'Sign in');
});

flow('a sign-out that failed never says that it worked', async (s) => {
  await s.goto('/');
  // When `session` does not answer, the sign-in may go on, and the browser keeps its cookie.
  s.fake.refuse('signOut', Reason.UNAVAILABLE, { times: 2 });
  await s.button('Sign out').click();
  await s.page.getByText('You may still be signed in.').waitFor();
  await s.page.reload();
  await heading(s, 'People');
  await s.button('Sign out').click();
  await s.button('Try again').click();
  await heading(s, 'You are signed out');
  await s.page.reload();
  await heading(s, 'Sign in');
});

flow('when the sign-in at the console ends, nothing of a person stays, and the way back is kept', async (s) => {
  await s.goto(BOB);
  s.fake.signOutAll();
  await s.button('Read again').first().click();
  await heading(s, 'You are signed out');
  assert.doesNotMatch(await s.page.locator('body').innerText(), /Bob/);
  await s.button('Sign in').click();
  await s.page.getByRole('link', { name: 'An operator who may do everything' }).click();
  await heading(s, 'Bob Example');
  await s.settled();
});

const seen = (s: Stage, state: 'visible' | 'hidden') =>
  s.page.evaluate((now) => {
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => now });
    document.dispatchEvent(new Event('visibilitychange'));
  }, state);

flow('when the time of the sign-in at the console is over, nobody stays on the screen', async (s) => {
  await s.page.clock.install({ time: s.fake.now() });
  await s.goto('/');
  await s.page.getByLabel('Search').fill('Bob');
  await s.page.getByRole('link', { name: 'Bob Example' }).click();
  await s.settled();
  await s.page.clock.runFor(7 * 3_600_000 - 60_000);
  await heading(s, 'Bob Example');
  const before = names(s).length;
  await s.page.clock.runFor(2 * 60_000);
  await heading(s, 'You are signed out');
  assert.doesNotMatch(await s.page.locator('body').innerText(), /Bob|Alice|1042/);
  assert.match(await focused(s), /^H1 You are signed out/);
  assert.equal(names(s).length, before);
});

flow('a tab that is seen again asks whether the sign-in goes on, and not more often than once a minute', async (s) => {
  await s.page.clock.install({ time: s.fake.now() });
  await s.goto(BOB);
  const asked = () => names(s).filter((n) => n === 'whoAmI').length;
  await seen(s, 'hidden');
  await seen(s, 'visible');
  assert.equal(asked(), 1);
  await s.page.clock.runFor(61_000);
  await seen(s, 'hidden');
  assert.equal(asked(), 1);
  // Without an answer the page stays as it is.
  s.fake.refuse('whoAmI', Reason.UNAVAILABLE, { times: 1 });
  await Promise.all([s.page.waitForResponse(/WhoAmI$/), seen(s, 'visible')]);
  await seen(s, 'visible');
  assert.equal(asked(), 2);
  await heading(s, 'Bob Example');
  const before = names(s).length;
  await s.page.clock.runFor(61_000);
  await Promise.all([s.page.waitForResponse(/WhoAmI$/), seen(s, 'visible')]);
  await heading(s, 'Bob Example');
  // The people are not read again for it.
  assert.deepEqual(names(s).slice(before), ['whoAmI']);
  s.fake.signOutAll();
  await s.page.clock.runFor(61_000);
  await seen(s, 'visible');
  await heading(s, 'You are signed out');
  assert.doesNotMatch(await s.page.locator('body').innerText(), /Bob|1042/);
});

flow('a computer that slept with the page in front shows nobody any more, without a word from the browser', async (s) => {
  await s.page.clock.install({ time: s.fake.now() });
  await s.goto(BOB);
  // The clock goes on and the timers do not, as in a sleep.
  await s.page.clock.setSystemTime(new Date(s.fake.now().getTime() + 20 * 3_600_000));
  await s.page.clock.runFor(31_000);
  await heading(s, 'You are signed out');
  assert.doesNotMatch(await s.page.locator('body').innerText(), /Bob|1042/);
});

flow('the words of the search go when another operator has signed in', async (s) => {
  await s.page.clock.install({ time: s.fake.now() });
  await s.goto('/');
  const search = s.page.getByLabel('Search');
  await search.fill('Bob');
  const again = async () => {
    await s.page.clock.runFor(61_000);
    await Promise.all([s.page.waitForResponse(/WhoAmI$/), seen(s, 'visible')]);
    await s.settled();
  };
  await again();
  assert.equal(await search.inputValue(), 'Bob');
  s.fake.operator = { account: 'corp/1080', name: 'Ivan Example' };
  await again();
  await s.page.locator('footer').getByText('Ivan Example').waitFor();
  assert.equal(await search.inputValue(), '');
});

flow('a computer whose clock is far ahead does not sign the operator out', async (s) => {
  await s.page.clock.install({ time: new Date(s.fake.now().getTime() + 24 * 3_600_000) });
  await s.goto(BOB);
  await s.page.clock.runFor(10 * 60_000);
  await seen(s, 'visible');
  await heading(s, 'Bob Example');
});

flow('an action with an old proof asks for a new sign-in and comes back', async (s) => {
  s.fake.provedAt = new Date(s.fake.now().getTime() - 16 * 60_000);
  await askFor(s, BOB, 'Block Bob Example');
  await dialog(s).getByText('Sign in again first.').waitFor();
  assert.equal(await dialog(s).getByRole('button', { name: 'Block Bob Example' }).count(), 0);
  await press(s, 'Sign in again');
  await s.page.getByRole('link', { name: 'An operator who may do everything' }).click();
  await dialog(s).getByRole('heading', { name: 'Block Bob Example?' }).waitFor();
  assert.deepEqual(s.fake.calls.find((c) => c.name === 'startSignIn')?.body, { again: true });
  await dialog(s).getByRole('button', { name: 'Block Bob Example' }).waitFor();
  assert.equal(new URL(s.page.url()).search, '');
  // It is asked once: the page that is loaded again has no question.
  await s.page.reload();
  await heading(s, 'Bob Example');
  await s.settled();
  assert.equal(await dialog(s).count(), 0);
});

flow('after a new sign-in a numbered row is shown and not opened', async (s) => {
  await s.goto(BOB);
  s.fake.provedAt = new Date(s.fake.now().getTime() - 16 * 60_000);
  await s
    .button(/^End sign-in/)
    .first()
    .click();
  await press(s, 'Sign in again');
  await s.page.getByRole('link', { name: 'An operator who may do everything' }).click();
  await s.page.getByText('You signed in again. The page was read anew').waitFor();
  assert.equal(await dialog(s).count(), 0);
  assert.match(await focused(s), /^BUTTON End sign-in/);
});

flow('the filters and the order are in the address, and nothing that was typed is', async (s) => {
  await s.goto('/');
  await s.button(/^Blocked/).click();
  assert.equal(new URL(s.page.url()).search, '?show=blocked');
  await s.page.getByLabel('Search').fill('Example');
  await s.page.getByLabel('From').selectOption('partner');
  assert.equal(new URL(s.page.url()).search, '?show=blocked&from=partner');
  const order = s.page.getByLabel('Sort by');
  if (await order.isVisible()) await order.selectOption('seen true');
  else await s.page.getByRole('button', { name: /^Last at the identity provider/ }).click();
  assert.equal(new URL(s.page.url()).search, '?show=blocked&from=partner&sort=seen&dir=desc');
  await s.page.reload();
  await heading(s, 'People');
  await s.settled();
  assert.equal(await s.button(/^Blocked/).getAttribute('aria-pressed'), 'true');
  assert.equal(await s.page.getByLabel('Search').inputValue(), '');
  await s.button('Clear search and filters').click();
  assert.equal(new URL(s.page.url()).search, '?sort=seen&dir=desc');
});

flow('the menu marks the section, and on a narrow screen it is behind a button', async (s) => {
  await s.goto(BOB);
  const narrow = s.page.viewportSize()?.width === 390;
  const menu = s.button('Menu');
  assert.equal(await menu.isVisible(), narrow);
  if (narrow) await menu.click();
  const link = s.page.getByRole('navigation', { name: 'Sections' }).getByRole('link', { name: 'People' });
  assert.equal(await link.getAttribute('aria-current'), 'page');
  if (narrow) {
    await s.page.keyboard.press('Escape');
    await dialog(s).waitFor({ state: 'detached' });
    assert.match(await focused(s), /^BUTTON Menu/);
    await menu.click();
  }
  await link.click();
  await heading(s, 'People');
  await s.settled();
});

flow('a page of another version says so and offers to load it again', async (s) => {
  await s.goto('/');
  s.fake.refuse('listPeople', Reason.REFRESH, { times: 1 });
  await s.button('Read again').click();
  await s.page.getByText('This page is of another version than sluis.').waitFor();
  await s.button('Load the page again').click();
  await s.page.getByText('Everybody who has signed in here.').waitFor();
  await s.settled();
});

// ---- people -----------------------------------------------------------------------------------------------------------------

flow('the list: who is blocked, "You", the notes, and a search that asks nobody', async (s) => {
  s.fake.world.more = true;
  s.fake.world.unreadable = 1;
  await s.goto('/');
  const card = (name: string) => s.page.getByRole('row').filter({ hasText: name });
  assert.match(await card('Alice Example').first().innerText(), /You/);
  assert.match(await card('corp/1043').innerText(), /Blocked[\s\S]*by Alice Example \(corp\/1001\): "Laptop stolen"/);
  assert.match(await card('corp/1066').innerText(), /Not known if blocked/);
  assert.match(await card('partner/erin').innerText(), /by root on the node node-2/);
  // Somebody with a stolen passkey signs in without the identity provider, and this time does not move.
  assert.match(await card('corp/1057').innerText(), /18 December, 15:02/);
  // A phone shows no head, but a screen reader still gets it. The order is then chosen in a field, not in the head.
  const head = s.page.getByRole('columnheader', { name: /Last at the identity provider/ });
  assert.equal(await head.count(), 1);
  const wide = s.page.viewportSize()?.width === 1440;
  assert.equal(await head.getByRole('button').count(), wide ? 1 : 0);
  assert.equal(await s.page.getByLabel('Sort by').isVisible(), !wide);
  const text = await s.page.locator('main').innerText();
  assert.match(text, /Not everybody is in this list/);
  assert.match(text, /2 more people have signed in, and sluis knows no name of them/);
  assert.match(text, /1 entry could not be read/);
  await s.page.getByLabel('Search').fill('CAROL corp');
  assert.equal(await s.page.locator('tbody tr').count(), 1);
  assert.match(await s.page.getByRole('status').first().innerText(), /^1 of at least 9 people$/);
  await s.page.getByLabel('Search').fill('nobody like this');
  await s.page.getByText('Nobody who is listed fits this search. There are people who are not listed.').waitFor();
  assert.deepEqual(names(s), ['whoAmI', 'listPeople']);
  // The search is still there after a look at one person.
  await s.page.getByLabel('Search').fill('bob');
  await s.page.getByRole('link', { name: 'Bob Example' }).click();
  await heading(s, 'Bob Example');
  await s.page.goBack();
  await heading(s, 'People');
  assert.equal(await s.page.getByLabel('Search').inputValue(), 'bob');
  await s.settled();
});

flow('who may not use the console can sign out of it', async (s) => {
  s.fake.refuse('whoAmI', Reason.NOT_ALLOWED);
  await s.goto('/');
  await s.page.getByText('You may not do this, or there is no such person.').waitFor();
  await s.button('Sign out').click();
  await heading(s, 'You are signed out');
  assert.equal(await s.page.getByRole('link', { name: 'End the sign-in of this browser' }).getAttribute('href'), `${s.address}/fake/end`);
  assert.deepEqual(names(s), ['whoAmI', 'signOut']);
});

flow('a refused operator whose sign-out failed is told so, and can try again', async (s) => {
  s.fake.refuse('whoAmI', Reason.NOT_ALLOWED).refuse('signOut', Reason.UNAVAILABLE, { times: 1 });
  await s.goto('/');
  await s.button('Sign out').click();
  await s.page.getByText('You may still be signed in.').waitFor();
  await heading(s, 'The console of sluis');
  await s.button('Sign out').click();
  await heading(s, 'You are signed out');
});

flow('no other refusal of the first call offers a sign-out', async (s) => {
  for (const [reason, text] of [
    [Reason.UNAVAILABLE, 'Not known.'],
    [Reason.FAILED, 'Something is wrong in sluis.'],
    [Reason.BUSY, 'Too many calls.'],
    [Reason.REFRESH, 'This page is of another version than sluis.'],
  ] as const) {
    s.fake.refuse('whoAmI', reason);
    await s.goto('/');
    await s.page.getByText(text).waitFor();
    assert.equal(await s.button('Sign out').count(), 0, text);
  }
});

flow('a list that could not be read is never an empty list', async (s) => {
  for (const [reason, text] of [
    [Reason.UNAVAILABLE, 'Not known.'],
    [Reason.FAILED, 'Something is wrong in sluis.'],
    [Reason.NOT_ALLOWED, 'You may not do this, or there is no such person.'],
  ] as const) {
    s.fake.refuse('listPeople', reason);
    await s.goto('/');
    const main = await s.page.locator('main').innerText();
    assert.ok(main.includes(text), main);
    assert.match(main, /Id of the request: [0-9a-f-]{36}/);
    assert.doesNotMatch(main, /Nobody has signed in|no people|0 /i);
  }
  s.fake.allow('listPeople');
  s.fake.world = { people: [], more: false, unnamed: 0, unreadable: 0 };
  await s.goto('/');
  await s.page.getByText('Nobody has signed in here yet.').waitFor();
});

flow('counts that nobody gave are left out, and are never "No sign-ins"', async (s) => {
  for (const p of s.fake.world.people) p.uncounted = true;
  await s.goto('/');
  assert.match(await s.page.locator('table').innerText(), /Bob Example/);
  assert.doesNotMatch(await s.page.locator('table').innerText(), /sign-ins|agent|unknown/i);
  assert.equal(await s.button(/^(Signed in|With agents)/).count(), 0);
});

// ---- one person -------------------------------------------------------------------------------------------------------------

flow('one part that fails takes no other part with it, and each has its own state', async (s) => {
  s.fake.refuse('listSignIns', Reason.UNAVAILABLE).refuse('listLogouts', Reason.FAILED);
  await s.goto(BOB);
  const state = (id: string) => part(s, id).getAttribute('data-state');
  assert.deepEqual(
    [await state('person'), await state('sign-ins'), await state('agents'), await state('passkeys'), await state('told')],
    ['ok', 'unknown', 'unknown', 'ok', 'failed'],
  );
  const text = await part(s, 'sign-ins').innerText();
  assert.doesNotMatch(text, /No sign-ins/);
  assert.match(text, /Id of the request/);
  s.fake.allow('listSignIns');
  await part(s, 'sign-ins').getByRole('button', { name: 'Try again' }).click();
  await part(s, 'sign-ins').getByRole('heading', { name: 'Since yesterday, 21:40' }).waitFor();
  assert.equal(await state('agents'), 'ok');
  // Read before, and not again: old, and still there.
  s.fake.refuse('listSignIns', Reason.UNAVAILABLE);
  await s.button('Read again').first().click();
  await part(s, 'sign-ins').getByText('What you see here is from before.').waitFor();
  assert.equal(await state('sign-ins'), 'stale');
  assert.match(await part(s, 'sign-ins').innerText(), /Since yesterday, 21:40/);
});

flow('a reading grows old by itself, and nothing is read again unasked', async (s) => {
  await s.goto(BOB);
  const before = names(s).length;
  await s.page.clock.install({ time: s.fake.now() });
  await s.page.reload();
  await s.settled();
  await s.page.clock.runFor(6 * 60_000);
  assert.equal(await part(s, 'sign-ins').getAttribute('data-state'), 'stale');
  assert.equal(names(s).length, before * 2);
});

flow('a person who does not exist and one that is not allowed look the same', async (s) => {
  await s.goto(personAddress('corp/9999'));
  assert.match(await s.page.locator('main').innerText(), /You may not do this, or there is no such person\. sluis does not say which/);
  assert.equal(await s.page.locator('main section').count(), 0);
});

flow('text of other people stays text', async (s) => {
  const heidi = s.fake.world.people.find((p) => p.name.startsWith('Heidi'));
  await s.goto('/');
  await s.goto(personAddress(heidi?.account ?? ''));
  const main = s.page.locator('main');
  assert.equal(await main.locator('img, script, i, b').count(), 0);
  assert.deepEqual(await main.locator('a').evaluateAll((all) => all.map((a) => a.getAttribute('href'))), ['/']);
  const text = await s.page.locator('body').innerText();
  assert.doesNotMatch(text, /[\p{Cf}]/u);
  assert.match(text, /<script>alert\(1\)<\/script>/);
  assert.match(await s.page.title(), /^One person · /);
  await part(s, 'person').getByRole('button', { name: 'Show all' }).last().click();
  assert.match(await part(s, 'person').innerText(), /-end/);
});

flow('what sluis does not know of the operator is said, and everything asks for a new sign-in', async (s) => {
  s.fake.operatorUnknown = true;
  await s.goto(personAddress('corp/1001'));
  const said = await s.page.locator('footer').innerText();
  assert.match(said, /Signed in as somebody whose account is not known/);
  assert.match(said, /ends at a time that is not known/);
  assert.match(said, /Before you can end, block or remove something, sluis asks you to sign in again/);
  // Who the operator is among the people comes with the person.
  assert.equal(await s.button(/^Block/).count(), 0);
});

flow('a person without a name: the page promises none, because it can be there and not be read', async (s) => {
  Object.assign(s.fake.person('corp/1066'), { name: '', email: '', seenAt: undefined });
  await s.goto(personAddress('corp/1066'));
  await part(s, 'person').getByText('it keeps none of this person yet, or it cannot read it').waitFor();
});

flow('nothing that an operator does to others is offered for themselves', async (s) => {
  await s.goto(personAddress('corp/1001'));
  assert.equal(await s.button(/^Block/).count(), 0);
  assert.equal(await s.button(/^Remove passkey/).count(), 0);
  await s.button('End everything').click();
  await dialog(s).getByText('This can end your own sign-in at this console too.').waitFor();
});

flow('a sign-in that ended with something left says how much, and not why', async (s) => {
  const grace = s.fake.person('corp/1071');
  await s.goto(personAddress('corp/1071'));
  await s.page.getByText('This sign-in has ended, but 2 sessions of programs are left. They renew no more. End them too.').waitFor();
  Object.assign(grace.signIns[1] ?? {}, { sessions: 1 });
  await s.button('Read again').first().click();
  await s.page.getByText('This sign-in has ended, but 1 session of a program is left. It renews no more. End it too.').waitFor();
});

// ---- ending -----------------------------------------------------------------------------------------------------------------

flow('ending one sign-in: two steps, the handle of the first, and the page is read again', async (s) => {
  await askFor(s, BOB, /^End sign-in/);
  const asked = await dialog(s).innerText();
  assert.match(asked, /corp\/1042/);
  assert.match(asked, /The sign-in since yesterday, 21:40, with everything under it/);
  assert.match(asked, /Stays\s+1 other sign-in and 1 other agent\.\s+Still works\s+Tokens that are out already work for up to 10 more minutes/);
  assert.equal(s.fake.person('corp/1042').signIns.length, 2);
  await press(s, 'End this sign-in');
  await s.page.getByText('The sign-in has ended, with everything under it').waitFor();
  await s.settled();
  assert.equal(s.fake.person('corp/1042').signIns.length, 1);
  assert.equal(await part(s, 'sign-ins').locator('.rows > li').count(), 1);
  const [prepare, confirm] = s.fake.calls.filter((c) => /End$/.test(c.name));
  assert.deepEqual(Object.keys(prepare?.body as object).sort(), ['list', 'person', 'signIn']);
  assert.deepEqual(Object.keys(confirm?.body as object).sort(), ['handle', 'person']);
  assert.match(await focused(s), /^DIV The sign-in has ended/);
});

flow('ending one agent leaves the sign-ins', async (s) => {
  await askFor(s, BOB, /^End agent/);
  assert.match(await dialog(s).innerText(), /write drafts \(changes something\)/);
  await press(s, 'End this agent');
  await s.page.getByText('The agent has ended.').waitFor();
  await part(s, 'agents').getByText('No agents.').waitFor();
  assert.match(await part(s, 'told').innerText(), /An agent that ended and cannot be told is not listed here/);
  assert.equal(s.fake.person('corp/1042').signIns.length, 2);
});

flow('ending everything: what was told to the programs is there after it', async (s) => {
  await askFor(s, BOB, 'End everything');
  assert.match(await dialog(s).innerText(), /2 sign-ins with everything under them, 2 programs, 1 agent/);
  await press(s, 'End everything');
  await s.page.getByText('Nothing is left that sluis knows of.').waitFor();
  await s.settled();
  assert.match(await outcome(s), /Ended: 2 sign-ins, 1 agent, 3 sessions of programs/);
  assert.match(await outcome(s), /Tokens that are out already work until today at 10:35 at the latest\./);
  // The result itself names who was told and who was not.
  await s.page.locator('[data-told]').waitFor();
  assert.match(await outcome(s), /Told: [\s\S]*Not reached yet: [\s\S]*Not told: [\s\S]*Sign Bob Example out there by hand/);
  const told = await part(s, 'told').innerText();
  for (const word of ['Told', 'Not reached yet', 'Cannot be told', 'Next try 10:26', 'Sign Bob Example out there by hand'])
    assert.ok(told.includes(word), told);
  await s.button('End everything').click();
  await dialog(s).getByText('Nothing is open, so there is nothing to end.').waitFor();
  assert.deepEqual(await dialog(s).getByRole('button').allInnerTexts(), ['Close']);
  await press(s, 'Close');
  // A block goes on, and the time that sluis leaves out because nothing ends is not called unknown.
  await s.button('Block Bob Example').click();
  await dialog(s).getByText('Nothing, because nothing is open').waitFor();
  assert.doesNotMatch(await dialog(s).innerText(), /not known|[Tt]oken/);
});

flow('an ending that is not whole says so, and offers the two steps once more', async (s) => {
  s.fake.afterEnd = { left: 2, sessionsNotShown: 1 };
  await askFor(s, BOB, 'End everything');
  await press(s, 'End everything');
  await s.button('See what is left and end it').waitFor();
  const said = await outcome(s);
  assert.match(said, /2 things are still open/);
  assert.match(said, /At least 1 session of these was not shown before/);
  assert.doesNotMatch(said, /Nothing is left/);
  s.fake.afterEnd = { incomplete: true };
  await s.settled();
  await s.button('See what is left and end it').click();
  await s.settled();
  assert.equal(await dialog(s).getByRole('heading', { level: 1 }).innerText(), 'End everything?');
});

flow('an answer that got lost is "not known", and is looked up and not done again', async (s) => {
  await askFor(s, BOB, 'End everything');
  s.fake.refuse('confirmEnd', Reason.UNAVAILABLE, { done: true });
  await press(s, 'End everything');
  await s.page.getByText('sluis did not confirm this step.').waitFor();
  assert.match(await outcome(s), /All of it or a part of it may have happened[\s\S]*A part of sluis did not answer/);
  assert.match(await focused(s), /^DIV sluis did not confirm/);
  await part(s, 'sign-ins').getByText('No sign-ins.').waitFor();
  assert.equal(names(s).filter((n) => n === 'confirmEnd').length, 1);
});

// Whatever the answer says, sluis can have written before it: only the person, read again, tells what is true.
const refusals = [Reason.NOT_ALLOWED, Reason.OUTDATED, Reason.SIGN_IN_AGAIN, Reason.SELF, Reason.INVALID, Reason.GONE, Reason.BUSY, Reason.FAILED];
const second = [
  { call: 'confirmEnd', at: BOB, button: 'End everything', does: 'End everything', says: 'this step' },
  { call: 'confirmHold', at: BOB, button: 'Block Bob Example', does: 'Block Bob Example', says: 'the block' },
  { call: 'release', at: CAROL, button: 'Lift the block', does: 'Lift the block', says: 'the lifting of the block' },
  { call: 'confirmRemovePasskey', at: BOB, button: /^Remove passkey k7m2x9qa/, does: 'Remove this passkey', says: 'the removal of the passkey' },
] as const;
for (const step of second)
  flow(`${step.call} refused for any reason: it may have happened, and the person is read again`, async (s) => {
    for (const reason of refusals) {
      s.fake.refuse(step.call, reason, { times: 1 });
      await askFor(s, step.at, step.button);
      if (step.call === 'confirmHold') await s.page.getByLabel('Why? Other operators see this.').fill('Laptop stolen');
      const before = names(s).length;
      await press(s, step.does);
      await s.page.getByText(`sluis did not confirm ${step.says}. All of it or a part of it may have happened.`).waitFor();
      await s.settled();
      assert.equal(await dialog(s).count(), 0);
      assert.deepEqual(
        names(s)
          .slice(before)
          .filter((n) => /^(get|list)/.test(n))
          .sort(),
        ['getPerson', 'listLogouts', 'listPasskeys', 'listSignIns'],
        Reason[reason],
      );
      // The next round asks from a page that was opened anew.
      await s.page.goto(`${s.address}/fake/end`);
    }
  });

flow('signed out, or another version, in the middle of a step: the page says that the step may have happened', async (s) => {
  for (const reason of [Reason.REFRESH, Reason.SIGNED_OUT]) {
    s.fake.refuse('confirmEnd', reason, { times: 1 });
    await askFor(s, BOB, 'End everything');
    await press(s, 'End everything');
    await s.page.getByText('sluis did not confirm your last step. All of it or a part of it may have happened').waitFor();
    assert.doesNotMatch(await s.page.locator('body').innerText(), /Bob/);
    await s.page.goto(`${s.address}/fake/end`);
  }
  // A page that only read something says nothing of the kind.
  await s.goto(BOB);
  s.fake.signOutAll();
  await s.button('Read again').first().click();
  await heading(s, 'You are signed out');
  assert.doesNotMatch(await s.page.locator('body').innerText(), /did not confirm/);
});

const UNSURE = 'sluis did not confirm your last step.';

flow('when sluis says "signed out" to something else while a step is at work, the warning is there and stays', async (s) => {
  await s.page.clock.install({ time: s.fake.now() });
  await askFor(s, BOB, 'End everything');
  await s.page.clock.runFor(61_000);
  s.fake.refuse('confirmEnd', Reason.UNAVAILABLE, { done: true });
  const open = s.fake.hold('confirmEnd');
  await press(s, 'End everything');
  await dialog(s).getByText('Ending…').waitFor();
  s.fake.refuse('whoAmI', Reason.SIGNED_OUT);
  await seen(s, 'visible');
  await heading(s, 'You are signed out');
  await s.page.getByText(UNSURE).waitFor();
  await Promise.all([s.page.waitForResponse(/ConfirmEnd$/), open()]);
  await s.page.clock.runFor(100);
  await s.page.getByText(UNSURE).waitFor();
});

flow('a late "signed out" does not take the warning away', async (s) => {
  await s.page.clock.install({ time: s.fake.now() });
  await askFor(s, BOB, 'End everything');
  await s.page.clock.runFor(61_000);
  s.fake.refuse('confirmEnd', Reason.SIGNED_OUT, { done: true });
  const [confirm, who] = [s.fake.hold('confirmEnd'), s.fake.hold('whoAmI')];
  await press(s, 'End everything');
  await dialog(s).getByText('Ending…').waitFor();
  s.fake.refuse('whoAmI', Reason.SIGNED_OUT);
  await seen(s, 'visible');
  confirm();
  await s.page.getByText(UNSURE).waitFor();
  await Promise.all([s.page.waitForResponse(/WhoAmI$/), who()]);
  await s.page.clock.runFor(100);
  await s.page.getByText(UNSURE).waitFor();
});

flow('a late "signed out" does not take the page after a sign-out away', async (s) => {
  await s.page.clock.install({ time: s.fake.now() });
  await s.goto(BOB);
  await s.page.clock.runFor(61_000);
  const who = s.fake.hold('whoAmI');
  await seen(s, 'visible');
  await s.button('Sign out').click();
  const link = s.page.getByRole('link', { name: 'End the sign-in of this browser' });
  await link.waitFor();
  await Promise.all([s.page.waitForResponse(/WhoAmI$/), who()]);
  await s.page.clock.runFor(100);
  assert.equal(await link.count(), 1);
  assert.doesNotMatch(await s.page.locator('main').innerText(), /has ended|did not confirm/);
});

flow('a block that was confirmed goes on to its end when the sign-in at the console ends in the middle, and the page warns', async (s) => {
  await s.page.clock.install({ time: s.fake.now() });
  await s.goto(BOB);
  await s.page.clock.runFor(7 * 3_600_000 - 20_000);
  await s.button('Block Bob Example').click();
  await s.settled();
  await dialog(s).getByLabel('Why? Other operators see this.').fill('Laptop stolen');
  const open = s.fake.hold('prepareHold');
  await press(s, 'Block Bob Example');
  await dialog(s).getByText('Blocking, then ending…').waitFor();
  await s.page.clock.runFor(20_000);
  await heading(s, 'You are signed out');
  await s.page.getByText(UNSURE).waitFor();
  assert.doesNotMatch(await s.page.locator('body').innerText(), /Bob|1042/);
  await Promise.all([s.page.waitForResponse(/ConfirmEnd$/), open()]);
  const bob = s.fake.person('corp/1042');
  assert.equal(bob.blocked, Blocked.YES);
  assert.deepEqual([bob.signIns.length, bob.agents.length], [0, 0]);
  await s.page.getByText(UNSURE).waitFor();
});

flow('a block whose first call is refused with "signed out" has changed nothing, and the page does not say that it may have', async (s) => {
  await askFor(s, BOB, 'Block Bob Example');
  await dialog(s).getByLabel('Why? Other operators see this.').fill('Laptop stolen');
  s.fake.signOutAll();
  await press(s, 'Block Bob Example');
  await heading(s, 'You are signed out');
  assert.equal(await s.page.getByText(UNSURE).count(), 0);
  assert.equal(s.fake.person('corp/1042').blocked, Blocked.NO);
});

flow('a question that was open for too long is read again before anything ends', async (s) => {
  await askFor(s, BOB, 'End everything');
  s.fake.expireHandles();
  await press(s, 'End everything');
  await s.page.getByText('sluis answered: "This is too old".').waitFor();
  await s.button('See what is left and end it').click();
  await dialog(s).getByText('2 sign-ins with everything under them').waitFor();
  assert.equal(s.fake.person('corp/1042').signIns.length, 2);
});

flow('a list that is too old sends back to the page, which is read again', async (s) => {
  await s.goto(BOB);
  s.fake.expireHandles();
  await s
    .button(/^End sign-in/)
    .first()
    .click();
  await dialog(s).getByText('This is too old.').waitFor();
  await press(s, 'Read again');
  await s.settled();
  assert.equal(await dialog(s).count(), 0);
  assert.equal(names(s).filter((n) => n === 'listSignIns').length, 2);
});

flow('more than one step takes: the question says what stays open, and the page offers the next round', async (s) => {
  const bob = s.fake.person('corp/1042');
  bob.agents = Array.from({ length: 60 }, () => ({ ...bob.agents[0] }));
  await askFor(s, BOB, 'Block Bob Example');
  assert.match(await part(s, 'agents').innerText(), /"End everything" ends the agents that are not listed too, and can take more than one round/);
  const rest = /This is more than one round takes\. Still open after it: 10 agents\. The page then offers the next round/;
  assert.match(await dialog(s).innerText(), rest);
  await press(s, 'Cancel');
  await s.button('End everything').click();
  await s.settled();
  assert.match(await dialog(s).innerText(), /50 agents/);
  assert.match(await dialog(s).innerText(), rest);
  await press(s, 'End everything');
  await s.button('See what is left and end it').waitFor();
  assert.match(await outcome(s), /10 things are still open/);
  assert.doesNotMatch(await outcome(s), /Nothing is left/);
  await s.settled();
  await s.button('See what is left and end it').click();
  await s.settled();
  assert.doesNotMatch(await dialog(s).innerText(), /more than one round/);
  await press(s, 'End everything');
  await s.page.getByText('Nothing is left that sluis knows of.').waitFor();
  assert.equal(bob.agents.length, 0);
});

// The question opens where the finger is, and its button can be under it: at 390 pixels it was, for each of these.
const taps = [
  { call: 'release', at: CAROL, button: 'Lift the block', does: 'Lift the block' },
  { call: 'confirmEnd', at: BOB, button: 'End everything', does: 'End everything' },
  { call: 'confirmEnd', at: BOB, button: /^End sign-in/, does: 'End this sign-in' },
  { call: 'confirmEnd', at: BOB, button: /^End agent/, does: 'End this agent', key: true },
  { call: 'confirmRemovePasskey', at: BOB, button: /^Remove passkey/, does: 'Remove this passkey' },
  { call: 'confirmHold', at: BOB, button: 'Block Bob Example', does: 'Block Bob Example' },
] as const;
for (const tap of taps)
  flow(`the second tap of a double tap is no answer to "${tap.button}"`, async (s) => {
    // The time stands still but for what the test lets pass, so a slow machine changes nothing.
    await s.page.clock.install({ time: s.fake.now() });
    await s.goto(tap.at);
    await s.page.clock.pauseAt(new Date(s.fake.now().getTime() + 1000));
    await s.button(tap.button).first().click();
    await s.settled();
    // The reason stands there already, so that nothing else stops the block.
    if (tap.call === 'confirmHold') await s.page.getByLabel('Why? Other operators see this.').fill('Laptop stolen');
    const act = dialog(s).getByRole('button', { name: tap.does, exact: true });
    await act.scrollIntoViewIfNeeded();
    const box = await act.boundingBox();
    assert.ok(box);
    const [x, y] = [box.x + box.width / 2, box.y + box.height / 2];
    const steps = () => names(s).filter((n) => /^(confirm|release|prepareHold)/.test(n));
    for (const wait of [1, 119, 180, 390]) {
      await s.page.clock.runFor(wait);
      await s.page.mouse.click(x, y);
      await s.page.keyboard.press('Enter');
    }
    assert.equal(await act.getAttribute('aria-disabled'), 'true');
    assert.match(await focused(s), new RegExp(`^BUTTON ${tap.does}`));
    await s.page.clock.runFor(100);
    assert.equal(await act.getAttribute('aria-disabled'), 'false');
    assert.match(await focused(s), new RegExp(`^BUTTON ${tap.does}`));
    // The later clicks of a row.
    await s.page.mouse.move(x, y);
    for (const clickCount of [2, 3]) {
      await s.page.mouse.down({ clickCount });
      await s.page.mouse.up({ clickCount });
    }
    await s.page.waitForTimeout(50);
    assert.deepEqual(steps(), []);
    assert.equal(await dialog(s).count(), 1);
    // And now an answer.
    if ('key' in tap) await s.page.keyboard.press('Enter');
    else await s.page.mouse.click(x, y);
    await s.page.locator('[data-note="outcome"]').waitFor();
    await s.settled();
    assert.equal(steps().filter((n) => n === tap.call).length, 1);
  });

// ---- a block ----------------------------------------------------------------------------------------------------------------

flow('a block: first the block, then the ending, with a reason that must be there', async (s) => {
  await askFor(s, BOB, 'Block Bob Example');
  await press(s, 'Block Bob Example');
  await dialog(s).getByText('Write why.').waitFor();
  assert.match(await focused(s), /^INPUT/);
  assert.equal(s.fake.person('corp/1042').blocked, Blocked.NO);
  const why = s.page.getByLabel('Why? Other operators see this.');
  await why.fill('  Laptop stolen ');
  // Enter in the field is no answer to the question.
  await why.press('Enter');
  assert.ok(!names(s).includes('prepareHold'));
  await press(s, 'Block Bob Example');
  await isBlocked(s);
  await s.settled();
  assert.deepEqual(
    names(s).filter((n) => /^(prepare|confirm)/.test(n)),
    ['prepareEnd', 'prepareHold', 'confirmHold', 'confirmEnd'],
  );
  assert.match(await strip(s), /Bob Example is blocked\.[\s\S]*by Alice Example \(corp\/1001\): "Laptop stolen"/);
  assert.match(await outcome(s), /Ended: 2 sign-ins, 1 agent[\s\S]*Nothing is left/);
  assert.equal(await s.button('End everything that is still open').count(), 0);
  // The result of a block names the programs too.
  await s.page.locator('[data-told]').waitFor();
  await s.button('See the passkeys of Bob Example').click();
  assert.equal(await focused(s), 'H2 Passkeys');
});

flow('a block that the page cannot read back is still said', async (s) => {
  await askFor(s, BOB, 'Block Bob Example');
  s.fake.refuse('getPerson', Reason.UNAVAILABLE);
  await s.page.getByLabel('Why? Other operators see this.').fill('Laptop stolen');
  await press(s, 'Block Bob Example');
  await isBlocked(s);
  await s.settled();
  assert.match(await strip(s), /Blocked since a moment ago\./);
  assert.equal(await s.button('Block Bob Example').count(), 0);
});

flow('a block that was there already keeps its first reason, and the page says so', async (s) => {
  await askFor(s, BOB, 'Block Bob Example');
  Object.assign(s.fake.person('corp/1042'), { blocked: Blocked.YES, hold: { reason: 'Phone lost', heldBy: ['corp/1080'] } });
  s.fake.recordMissing = true;
  await s.page.getByLabel('Why? Other operators see this.').fill('Laptop stolen');
  await press(s, 'Block Bob Example');
  await isBlocked(s);
  await s.settled();
  assert.match(await strip(s), /"Phone lost"/);
  assert.match(await outcome(s), /There was a block already[\s\S]*audit log has no complete record/);
});

flow('when the ending fails after the block, the page says both, and asks for the ending again', async (s) => {
  await askFor(s, BOB, 'Block Bob Example');
  s.fake.refuse('confirmEnd', Reason.OUTDATED, { times: 1 });
  await s.page.getByLabel('Why? Other operators see this.').fill('Laptop stolen');
  await press(s, 'Block Bob Example');
  await dialog(s).getByRole('heading', { name: 'End everything?' }).waitFor();
  assert.match(
    await dialog(s).innerText(),
    /The block is set\. sluis did not confirm the ending of the sign-ins and agents\. All of it or a part of it may have happened/,
  );
  await s.settled();
  assert.match(await dialog(s).innerText(), /The block, the passkeys and the settings/);
  assert.doesNotMatch(await dialog(s).innerText(), /Signing in goes on working/);
  assert.equal(s.fake.person('corp/1042').signIns.length, 2);
  await press(s, 'End everything');
  await s.page.getByText('Nothing is left that sluis knows of.').waitFor();
  assert.equal(s.fake.person('corp/1042').signIns.length, 0);
});

flow('a block goes on when nobody can say what is open', async (s) => {
  s.fake.refuse('prepareEnd', Reason.UNAVAILABLE);
  await askFor(s, BOB, 'Block Bob Example');
  await dialog(s).getByText('It is not known what is open.').waitFor();
  assert.match(await dialog(s).locator('[data-field="ends"]').innerText(), /Nothing by itself/);
  await s.page.getByLabel('Why? Other operators see this.').fill('Laptop stolen');
  await press(s, 'Block Bob Example');
  await dialog(s).getByRole('heading', { name: 'End everything?' }).waitFor();
  assert.equal(s.fake.person('corp/1042').blocked, Blocked.YES);
  assert.match(await dialog(s).innerText(), /Nothing has ended yet/);
});

flow('a block that was refused before it began has changed nothing, and one that got lost is looked up', async (s) => {
  await askFor(s, BOB, 'Block Bob Example');
  s.fake.refuse('prepareHold', Reason.UNAVAILABLE, { times: 1 });
  await s.page.getByLabel('Why? Other operators see this.').fill('Laptop stolen');
  await press(s, 'Block Bob Example');
  await dialog(s).getByText('Not known.').waitFor();
  assert.doesNotMatch(await dialog(s).innerText(), /did not confirm/);
  await press(s, 'Try again');
  await s.settled();
  assert.equal(await s.page.getByLabel('Why? Other operators see this.').inputValue(), 'Laptop stolen');
  s.fake.refuse('confirmHold', Reason.UNAVAILABLE, { done: true });
  await press(s, 'Block Bob Example');
  await s.page.getByText('sluis did not confirm the block.').waitFor();
  assert.ok(!names(s).includes('confirmEnd'));
  await isBlocked(s);
});

flow('lifting a block asks once', async (s) => {
  await askFor(s, CAROL, 'Lift the block');
  assert.match(await dialog(s).innerText(), /corp\/1043[\s\S]*Laptop stolen[\s\S]*What has ended stays ended/);
  // The page cannot read the person again, and says what it knows and not what it read before.
  s.fake.refuse('getPerson', Reason.UNAVAILABLE);
  await press(s, 'Lift the block');
  await s.page.getByText('The block is lifted.').waitFor();
  await s.settled();
  assert.equal(await s.page.getByRole('heading', { level: 1 }).innerText(), 'Carol Example');
  assert.doesNotMatch(await outcome(s), /Blocked/);
  assert.equal(s.fake.person('corp/1043').blocked, Blocked.NO);
});

flow('the block is read again before it is lifted, and another one than the page showed is said', async (s) => {
  const carol = s.fake.person('corp/1043');
  await s.goto(CAROL);
  assert.match(await strip(s), /Laptop stolen/);
  Object.assign(carol, { hold: { reason: 'Seen in another country', heldBy: ['corp/1080'] } });
  await s.button('Lift the block').click();
  await s.settled();
  const asked = await dialog(s).innerText();
  assert.match(asked, /This is not the block that the page showed\.[\s\S]*by corp\/1080: "Seen in another country"/);
  assert.doesNotMatch(asked, /Laptop stolen/);
  await press(s, 'Cancel');
  await s.page.locator('[data-strip]').getByText('Seen in another country').waitFor();
  await s.settled();
  await s.button('Lift the block').click();
  await s.settled();
  assert.equal(await dialog(s).locator('[data-note="changed"]').count(), 0);
  await press(s, 'Cancel');
  // Somebody else has lifted it.
  Object.assign(carol, { blocked: Blocked.NO, hold: undefined });
  await s.button('Lift the block').click();
  await dialog(s).getByText('There is no block any more, so there is nothing to lift.').waitFor();
  assert.deepEqual(await dialog(s).getByRole('button').allInnerTexts(), ['Close']);
  await press(s, 'Close');
  await s.button('Block Carol Example').waitFor();
  assert.ok(!names(s).includes('release'));
});

flow('the question of a block grows old, and is read again before the block can be lifted', async (s) => {
  // By the clock of this computer: one that is wrong keeps no block.
  await s.page.clock.install({ time: new Date(s.fake.now().getTime() + 3_600_000) });
  await askFor(s, CAROL, 'Lift the block');
  const lift = dialog(s).getByRole('button', { name: 'Lift the block' });
  await s.page.clock.runFor(4 * 60_000);
  assert.equal(await lift.getAttribute('aria-disabled'), 'false');
  await lift.focus();
  Object.assign(s.fake.person('corp/1043'), { hold: { reason: 'Seen in another country', heldBy: ['corp/1080'] } });
  await s.page.clock.runFor(2 * 60_000);
  await dialog(s).getByText('This question was open for more than 5 minutes.').waitFor();
  assert.equal(await lift.count(), 0);
  assert.equal(await focused(s), 'H1 Lift the block?');
  assert.equal(await s.overflow(), 0);
  assert.deepEqual(await s.barriers(), []);
  await press(s, 'Read again');
  await dialog(s).getByText('Seen in another country').waitFor();
  await dialog(s).getByText('This is not the block that the page showed.').waitFor();
  assert.equal(await dialog(s).getByText('This question was open').count(), 0);
  // The computer sleeps, and the button is pressed before the page has looked at the clock.
  await s.page.clock.runFor(1000);
  Object.assign(s.fake.person('corp/1043'), { hold: { reason: 'Do not lift', heldBy: ['corp/1080'] } });
  await s.page.clock.setSystemTime(new Date(s.fake.now().getTime() + 3 * 3_600_000));
  await lift.click();
  await dialog(s).getByText('Do not lift').waitFor();
  assert.ok(!names(s).includes('release'));
  await press(s, 'Lift the block');
  await s.page.getByText('The block is lifted.').waitFor();
});

flow('a block that cannot be read is not lifted', async (s) => {
  await s.goto(CAROL);
  s.fake.refuse('getPerson', Reason.UNAVAILABLE, { times: 1 });
  await s.button('Lift the block').click();
  await dialog(s).getByRole('button', { name: 'Try again' }).waitFor();
  assert.equal(await dialog(s).getByRole('button', { name: 'Lift the block' }).count(), 0);
  await press(s, 'Try again');
  await dialog(s).getByText('Laptop stolen').waitFor();
});

flow('how old the name and the block are is said, and they can be read again alone', async (s) => {
  await s.page.clock.install({ time: s.fake.now() });
  await s.goto(BOB);
  const who = part(s, 'person');
  assert.match(await s.page.locator('.head').innerText(), /As of today, 10:24\. Read again/);
  await s.page.clock.runFor(6 * 60_000);
  assert.equal(await who.getAttribute('data-state'), 'stale');
  Object.assign(s.fake.person('corp/1042'), { blocked: Blocked.YES, hold: { reason: 'Phone lost', heldBy: ['corp/1080'] } });
  const before = names(s).length;
  await who.getByRole('button', { name: 'Read again' }).press('Enter');
  await isBlocked(s);
  assert.deepEqual(names(s).slice(before), ['getPerson']);
  assert.equal(await focused(s), 'H1 Bob Example');
});

flow('a name that says that somebody is blocked does not look like a block', async (s) => {
  Object.assign(s.fake.person('corp/1042'), { name: 'Bob Example is blocked' });
  await s.goto(BOB);
  assert.equal(await s.page.locator('.title').innerText(), 'Bob Example is blocked');
  assert.equal(await s.page.locator('.title .badge').count(), 0);
  await s.goto(CAROL);
  assert.equal(await s.page.getByRole('heading', { level: 1 }).innerText(), 'Carol Example');
  assert.equal(await s.page.locator('.title .badge').innerText(), 'Blocked');
});

// ---- a passkey --------------------------------------------------------------------------------------------------------------

flow('removing a passkey says what goes on, and one that is gone already is no error of the operator', async (s) => {
  await askFor(s, BOB, /^Remove passkey k7m2x9qa/);
  assert.match(await dialog(s).innerText(), /Hardware key[\s\S]*1 other passkey[\s\S]*Sign-ins and agents go on[\s\S]*k7m2x9qa/);
  await press(s, 'Remove this passkey');
  await s.page.getByText('The passkey is removed. 1 other passkey is left.').waitFor();
  await s.settled();
  assert.equal(await part(s, 'passkeys').locator('.rows > li').count(), 1);
  s.fake.person('corp/1042').passkeys = [];
  await s.button(/^Remove passkey/).click();
  await dialog(s).getByText('It is gone already.').waitFor();
  await press(s, 'Read again');
  await part(s, 'passkeys').getByText('No passkeys.').waitFor();
});

flow('a removal that was not finished offers the same passkey again', async (s) => {
  s.fake.afterEnd = { incomplete: true };
  await askFor(s, BOB, /^Remove passkey k7m2x9qa/);
  await press(s, 'Remove this passkey');
  await s.page.getByText('The passkey is still there.').waitFor();
  assert.doesNotMatch(await outcome(s), /is removed/);
});

// ---- the order --------------------------------------------------------------------------------------------------------------

flow('the button of a row stands in the document where it is seen: after what it ends, at every width', async (s) => {
  await s.goto(BOB);
  const rows = () =>
    s.page.locator('.rows > li:has(.act)').evaluateAll((all) =>
      all.map((row) => {
        const [what, act] = [row.firstElementChild, row.lastElementChild].map((e) => e?.getBoundingClientRect());
        return {
          last: row.lastElementChild?.matches('.act') ?? false,
          after: !!what && !!act && (what.bottom <= act.top || what.right <= act.left),
        };
      }),
    );
  const check = async () => {
    const all = await rows();
    assert.equal(all.length, 5);
    for (const row of all) assert.deepEqual(row, { last: true, after: true });
  };
  await check();
  // The window changes its width: the button keeps the focus.
  await s.button(/^End agent/).focus();
  await s.page.setViewportSize({ width: s.page.viewportSize()?.width === 390 ? 1440 : 390, height: 900 });
  await check();
  assert.match(await focused(s), /^BUTTON End agent/);
});

// ---- the keyboard -----------------------------------------------------------------------------------------------------------

flow('the keyboard is enough: the focus is in the question, never on the dangerous button, and goes back', async (s) => {
  await s.goto(BOB);
  const opener = s.button('End everything');
  await opener.focus();
  await s.page.keyboard.press('Enter');
  await s.settled();
  assert.equal(await focused(s), 'H1 End everything?');
  const seen: string[] = [];
  for (let i = 0; i < 6; i++) {
    await s.page.keyboard.press('Tab');
    seen.push(await focused(s));
  }
  assert.equal(seen[0], 'BUTTON Cancel');
  assert.equal(seen[1], 'BUTTON End everything');
  // Out of the page and back: the browser's own bar is between, and nothing behind the question is reached.
  for (const at of seen) assert.match(at, /^(BUTTON (Cancel|End everything)|BODY|DIALOG|H1)/);
  await s.page.keyboard.press('Escape');
  assert.equal(await dialog(s).count(), 0);
  assert.equal(await focused(s), 'BUTTON End everything');
  assert.ok(!names(s).includes('confirmEnd'));
});

flow('a question cannot be closed or pressed twice while it works', async (s) => {
  await askFor(s, BOB, 'End everything');
  const open = s.fake.hold('confirmEnd');
  await press(s, 'End everything');
  await dialog(s).getByText('Ending…').waitFor();
  await s.page.keyboard.press('Escape');
  await s.page.keyboard.press('Escape');
  for (const name of ['Cancel', 'End everything']) await dialog(s).getByRole('button', { name }).click({ force: true });
  assert.equal(await dialog(s).count(), 1);
  open();
  await s.page.getByText('Nothing is left that sluis knows of.').waitFor();
  assert.equal(names(s).filter((n) => n === 'confirmEnd').length, 1);
});

flow('a new page puts the focus on its heading', async (s) => {
  await s.goto('/');
  await s.page.getByRole('link', { name: 'Bob Example' }).click();
  await heading(s, 'Bob Example');
  await s.settled();
  assert.match(await focused(s), /^H1/);
  await s.page.getByRole('link', { name: 'All people' }).click();
  await heading(s, 'People');
  assert.equal(await focused(s), 'H1 People');
});
