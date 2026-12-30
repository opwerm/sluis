import { Reason } from '../src/gen/sluis/console/v2alpha1/console_pb.js';
import { personAddress } from '../src/route.ts';
import type { Stage } from './stage.ts';

// Every screen of the console, once. The accessibility check and the pictures both go through this list.

export interface Scene {
  name: string;
  signedIn?: false;
  show: (s: Stage) => Promise<void>;
}

const ORDINARY = ['corp/1001', 'corp/1042', 'corp/1043', 'corp/1080'];
const BOB = personAddress('corp/1042');
const CAROL = personAddress('corp/1043');

const open = async (s: Stage, address: string, button: string | RegExp) => {
  await s.goto(address);
  await s.button(button).first().click();
  await s.settled();
};

const heidi = (s: Stage) => s.fake.world.people.find((p) => p.account.startsWith('corp/777'))?.account ?? '';

export const SCENES: Scene[] = [
  { name: '01-sign-in', signedIn: false, show: (s) => s.goto('/') },
  { name: '02-sign-in-not-finished', signedIn: false, show: (s) => s.goto('/callback?error=access_denied&state=x') },
  { name: '03-sign-in-not-accepted', signedIn: false, show: (s) => s.goto('/callback?code=old&state=old') },
  {
    name: '04-people',
    show: async (s) => {
      // The realistic list: the entries that are there to be difficult are in the next scenes.
      s.fake.world.people = s.fake.world.people.filter((p) => ORDINARY.includes(p.account));
      s.fake.world.unnamed = 0;
      await s.goto('/');
    },
  },
  {
    // As the first version of the console answers: it counts nothing.
    name: '04b-people-without-counts',
    show: async (s) => {
      s.fake.world.people = s.fake.world.people.filter((p) => ORDINARY.includes(p.account));
      for (const p of s.fake.world.people) p.uncounted = true;
      s.fake.world.unnamed = 0;
      await s.goto('/');
    },
  },
  {
    name: '05-people-search',
    show: async (s) => {
      await s.goto('/');
      await s.page.getByLabel('Only blocked people').check();
      await s.page.getByLabel('Search').fill('example.net');
    },
  },
  {
    name: '06-people-notes',
    show: async (s) => {
      s.fake.world.more = true;
      s.fake.world.unreadable = 1;
      await s.goto('/');
    },
  },
  {
    name: '07-people-empty',
    show: async (s) => {
      s.fake.world = { people: [], more: false, unnamed: 0, unreadable: 0 };
      await s.goto('/');
    },
  },
  {
    name: '08-people-unknown',
    show: async (s) => {
      s.fake.refuse('listPeople', Reason.UNAVAILABLE);
      await s.goto('/');
    },
  },
  {
    name: '09-people-forbidden',
    show: async (s) => {
      s.fake.refuse('listPeople', Reason.NOT_ALLOWED);
      await s.goto('/');
    },
  },
  { name: '10-person', show: (s) => s.goto(BOB) },
  { name: '11-person-yourself', show: (s) => s.goto(personAddress('corp/1001')) },
  { name: '12-person-little-known', show: (s) => s.goto(personAddress('corp/1066')) },
  { name: '13-person-cut-off', show: (s) => s.goto(personAddress('corp/1071')) },
  { name: '14-person-hostile-text', show: (s) => s.goto(personAddress(heidi(s))) },
  {
    name: '15-person-parts-not-read',
    show: async (s) => {
      s.fake.refuse('listSignIns', Reason.UNAVAILABLE).refuse('listPasskeys', Reason.FAILED).refuse('listLogouts', Reason.BUSY, { wait: 20 });
      await s.goto(BOB);
    },
  },
  {
    name: '16-person-old',
    show: async (s) => {
      await s.goto(BOB);
      s.fake.refuse('listSignIns', Reason.UNAVAILABLE);
      await s.page.locator('[data-part="sign-ins"]').getByRole('button', { name: 'Read again' }).click();
      await s.page.getByText('What you see here is from before.').first().waitFor();
    },
  },
  { name: '17-person-not-allowed', show: (s) => s.goto(personAddress('corp/9999')) },
  { name: '18-end-one-sign-in', show: (s) => open(s, BOB, /^End this sign-in/) },
  { name: '19-end-one-agent', show: (s) => open(s, BOB, /^End this agent/) },
  { name: '20-end-everything', show: (s) => open(s, BOB, 'End everything') },
  {
    name: '20b-end-more-than-one-round',
    show: async (s) => {
      s.fake.takes = 1;
      const bob = s.fake.person('corp/1042');
      bob.agents = [...bob.agents, ...bob.agents];
      await open(s, BOB, 'End everything');
    },
  },
  {
    name: '21-ended-with-something-left',
    show: async (s) => {
      s.fake.afterEnd = { left: 1, sessionsNotShown: 1 };
      await open(s, BOB, 'End everything');
      await s.page.getByRole('dialog').getByRole('button', { name: 'End everything' }).click();
      await s.button('See what is left and end it').waitFor();
      await s.settled();
    },
  },
  {
    name: '22-block',
    show: async (s) => {
      await open(s, BOB, 'Block Bob Example');
      await s.page.getByLabel('Why? Other operators see this.').fill('Laptop stolen');
    },
  },
  {
    name: '23-block-without-a-reason',
    show: async (s) => {
      await open(s, BOB, 'Block Bob Example');
      await s.page.getByRole('dialog').getByRole('button', { name: 'Block Bob Example' }).click();
    },
  },
  {
    name: '24-sign-in-again',
    show: async (s) => {
      s.fake.provedAt = new Date(s.fake.now().getTime() - 3_600_000);
      await open(s, BOB, 'Block Bob Example');
    },
  },
  {
    name: '25-blocked',
    show: async (s) => {
      await open(s, BOB, 'Block Bob Example');
      await s.page.getByLabel('Why? Other operators see this.').fill('Laptop stolen');
      await s.page.getByRole('dialog').getByRole('button', { name: 'Block Bob Example' }).click();
      await s.page.locator('.title').getByText('Blocked', { exact: true }).waitFor();
      await s.settled();
    },
  },
  {
    name: '26-blocked-and-nothing-ended',
    show: async (s) => {
      s.fake.refuse('confirmEnd', Reason.UNAVAILABLE);
      await open(s, BOB, 'Block Bob Example');
      await s.page.getByLabel('Why? Other operators see this.').fill('Laptop stolen');
      await s.page.getByRole('dialog').getByRole('button', { name: 'Block Bob Example' }).click();
      await s.page.getByRole('heading', { name: 'End everything?' }).waitFor();
      await s.settled();
    },
  },
  { name: '27-lift-the-block', show: (s) => open(s, CAROL, 'Lift the block') },
  {
    name: '27b-lift-another-block',
    show: async (s) => {
      await s.goto(CAROL);
      Object.assign(s.fake.person('corp/1043'), { hold: { reason: 'Phone stolen too, do not lift', heldBy: ['corp/1080'], heldByName: 'Ivan Example' } });
      await s.button('Lift the block').click();
      await s.settled();
    },
  },
  {
    name: '28-block-lifted',
    show: async (s) => {
      await open(s, CAROL, 'Lift the block');
      await s.page.getByRole('dialog').getByRole('button', { name: 'Lift the block' }).click();
      await s.page.getByText('The block is lifted.').waitFor();
      await s.settled();
    },
  },
  { name: '29-remove-passkey', show: (s) => open(s, BOB, /^Remove this passkey/) },
  {
    name: '30-not-known-if-it-happened',
    show: async (s) => {
      s.fake.refuse('confirmEnd', Reason.UNAVAILABLE);
      await open(s, BOB, 'End everything');
      await s.page.getByRole('dialog').getByRole('button', { name: 'End everything' }).click();
      await s.page.getByText('sluis did not confirm this step.').waitFor();
      await s.settled();
    },
  },
  {
    name: '31-signed-out',
    show: async (s) => {
      await s.goto('/');
      await s.button('Sign out').click();
      await s.page.getByRole('heading', { name: 'You are signed out' }).waitFor();
    },
  },
  {
    name: '32-another-version',
    show: async (s) => {
      s.fake.refuse('whoAmI', Reason.REFRESH);
      await s.goto('/');
    },
  },
  { name: '33-no-such-page', show: (s) => s.goto('/elsewhere') },
];
