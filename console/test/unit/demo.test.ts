import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Answerer } from '../../demo/answerer.ts';
import { demoWorld } from '../../demo/world.ts';

const ORIGIN = 'https://demo.example.com';

test('every person and program of the demo is invented: example names, example.org and example.com', () => {
  const { people } = demoWorld(new Date());
  assert.ok(people.length >= 5, String(people.length));
  for (const p of people) {
    assert.match(p.name, / Example$/, p.account);
    assert.match(p.email, /^[a-z]+@example\.(org|com)$/, p.account);
  }
  const text = JSON.stringify(people, (_, v: unknown) => (typeof v === 'bigint' ? String(v) : v));
  for (const [address] of text.matchAll(/[\w.+-]+@[\w.-]+/g)) assert.match(address, /@example\.(org|com)$/);
  for (const [, host = ''] of text.matchAll(/https?:\/\/([^/"]+)/g)) assert.match(host, /(^|\.)example\.(org|com)$/);
});

test('no time in the demo lies in the future where it says what happened', () => {
  const now = new Date();
  for (const p of demoWorld(now).people) assert.ok((p.seenAt?.getTime() ?? 0) <= now.getTime(), p.account);
});

const call = (answerer: Answerer, service: string, method: string) =>
  answerer.send(`/api/sluis.console.v2alpha1.${service}/${method}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Sluis-Console-Api': '1' },
    body: '{}',
  });

test('the demo starts signed in, a sign-out ends that, and a new sign-in of its own brings it back', async () => {
  const answerer = new Answerer(ORIGIN);
  assert.equal((await call(answerer, 'OperatorService', 'WhoAmI')).status, 200);
  assert.equal((await call(answerer, 'PeopleService', 'ListPeople')).status, 200);
  assert.equal((await call(answerer, 'OperatorService', 'SignOut')).status, 200);
  assert.equal((await call(answerer, 'PeopleService', 'ListPeople')).status, 401);
  answerer.signInAgain();
  assert.equal((await call(answerer, 'PeopleService', 'ListPeople')).status, 200);
});
