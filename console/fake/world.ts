import type { MessageInitShape } from '@bufbuild/protobuf';
import { timestampFromDate } from '@bufbuild/protobuf/wkt';
import {
  type AgentSchema,
  Blocked,
  type HoldSchema,
  type LogoutSchema,
  PasskeyKind,
  type PasskeySchema,
  Proof,
  type SignInSchema,
  Told,
} from '../src/gen/sluis/console/v2alpha1/console_pb.js';

// The made-up people of the fake server. Each has one thing that a page must be able to show.

export interface FakePerson {
  account: string;
  name: string;
  email: string;
  seenAt?: Date;
  you?: boolean;
  blocked: Blocked;
  hold?: MessageInitShape<typeof HoldSchema> | undefined;
  signIns: MessageInitShape<typeof SignInSchema>[];
  agents: MessageInitShape<typeof AgentSchema>[];
  passkeys: MessageInitShape<typeof PasskeySchema>[];
  logouts: MessageInitShape<typeof LogoutSchema>[];
  /** The counts of the list are not known. */
  uncounted?: boolean;
  /** Not everything is listed: `more` of the lists. */
  cutOff?: boolean;
  unreadable?: boolean;
}

export interface World {
  people: FakePerson[];
  more: boolean;
  unnamed: number;
  unreadable: number;
}

export const programs = {
  dashboards: { client: 'dashboards', name: '' },
  wiki: { client: 'wiki', name: 'Wiki' },
  photos: { client: 'photos', name: 'Photos' },
  mail: { client: 'https://mail.example.org', name: 'Mail' },
  coding: { client: 'https://agent.example.com/client.json', name: 'Coding agent' },
};

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

export function makeWorld(now: Date): World {
  const at = (ago: number) => timestampFromDate(new Date(now.getTime() - ago));
  const date = (ago: number) => new Date(now.getTime() - ago);
  // A time of day some days ago, so that the pages read like those of a real morning.
  const on = (days: number, hour: number, minute: number) => {
    const d = new Date(now);
    d.setDate(d.getDate() - days);
    d.setHours(hour, minute, 0, 0);
    return d;
  };
  const then = (days: number, hour: number, minute: number) => timestampFromDate(on(days, hour, minute));
  const nobody = { signIns: [], agents: [], passkeys: [], logouts: [], blocked: Blocked.NO };
  const key = (id: string, kind: PasskeyKind) => ({ id: id.padEnd(52, 'a'), kind });

  const people: FakePerson[] = [
    {
      ...nobody,
      account: 'corp/1001',
      name: 'Alice Example',
      email: 'alice@example.org',
      seenAt: on(0, 9, 12),
      you: true,
      signIns: [
        {
          startedAt: then(0, 9, 12),
          endsAt: then(-1, 9, 12),
          provedAt: at(6 * MINUTE),
          proof: Proof.PASSKEY,
          programs: [{ program: programs.dashboards, renewedAt: at(3 * MINUTE) }],
          sessions: 1,
        },
        { startedAt: then(2, 8, 47), endsAt: then(-1, 8, 47), provedAt: then(2, 8, 47), proof: Proof.PROVIDER, programs: [], sessions: 0 },
      ],
      agents: [
        {
          program: programs.coding,
          service: programs.mail,
          may: [{ scope: 'mail.read', text: 'read mail' }],
          allowedAt: then(9, 14, 3),
          endsAt: then(-21, 14, 3),
          renewedAt: at(HOUR),
        },
      ],
      passkeys: [{ ...key('h4c8m2zt', PasskeyKind.HARDWARE), addedAt: then(80, 10, 0), lastUsedAt: at(6 * MINUTE) }],
    },
    {
      ...nobody,
      account: 'corp/1042',
      name: 'Bob Example',
      email: 'bob@example.org',
      seenAt: on(2, 18, 5),
      signIns: [
        {
          startedAt: then(1, 21, 40),
          endsAt: then(0, 21, 40),
          provedAt: then(1, 21, 40),
          proof: Proof.PASSKEY,
          programs: [
            { program: programs.dashboards, renewedAt: at(9 * MINUTE) },
            { program: programs.wiki, renewedAt: at(2 * HOUR) },
          ],
          sessions: 3,
        },
        { startedAt: then(2, 18, 5), endsAt: then(0, 18, 5), provedAt: then(2, 18, 5), proof: Proof.PROVIDER, programs: [], sessions: 0 },
      ],
      agents: [
        {
          program: programs.coding,
          service: programs.mail,
          may: [
            { scope: 'mail.read', text: 'read mail' },
            { scope: 'mail.draft', text: 'write drafts', changes: true },
          ],
          allowedAt: then(18, 11, 20),
          endsAt: then(-12, 11, 20),
          renewedAt: at(35 * MINUTE),
        },
      ],
      passkeys: [
        {
          ...key('k7m2x9qa', PasskeyKind.HARDWARE),
          addedAt: then(57, 9, 30),
          lastUsedAt: then(1, 21, 40),
          model: '00000000-1111-4222-8333-444444444444',
        },
        { ...key('p3wd81hz', PasskeyKind.SYNCED), addedAt: then(56, 16, 12) },
      ],
    },
    {
      ...nobody,
      account: 'corp/1043',
      name: 'Carol Example',
      email: 'carol@example.org',
      seenAt: on(3, 8, 55),
      blocked: Blocked.YES,
      hold: { heldAt: then(3, 17, 31), reason: 'Laptop stolen', heldBy: ['corp/1001'], heldByName: 'Alice Example' },
      passkeys: [{ ...key('t6r4n0vb', PasskeyKind.SYNCED), addedAt: then(120, 13, 45), lastUsedAt: then(3, 8, 55) }],
    },
    // The provider gave no name.
    { ...nobody, account: 'corp/1057', name: '', email: 'd.example@example.org', seenAt: on(12, 15, 2) },
    // Root on a node blocked this one, and no name is known.
    {
      ...nobody,
      account: 'partner/erin',
      name: 'Erin Example',
      email: 'erin@example.net',
      seenAt: on(30, 7, 41),
      blocked: Blocked.YES,
      hold: { heldAt: then(29, 22, 14), reason: 'The console was closed', heldByNode: 'node-2' },
    },
    // Little is known: every value that can be unknown is.
    {
      ...nobody,
      account: 'corp/1066',
      name: 'Frank Example',
      email: '',
      seenAt: on(1, 12, 0),
      blocked: Blocked.UNSPECIFIED,
      uncounted: true,
      signIns: [{ startedAt: then(1, 12, 0), programs: [{ program: programs.wiki }], sessions: 1 }],
      agents: [{ program: { client: 'agent-7' }, may: [{ scope: 'notes:write', changes: true }] }],
      passkeys: [key('x1y2z3w4', PasskeyKind.UNSPECIFIED)],
      logouts: [{ program: programs.photos, told: Told.UNSPECIFIED, endedAt: at(3 * HOUR) }],
    },
    // A sign-in has ended and something under it is left, and the lists are not whole.
    {
      ...nobody,
      account: 'corp/1071',
      name: 'Grace Example',
      email: 'grace@example.org',
      seenAt: on(0, 7, 58),
      cutOff: true,
      unreadable: true,
      signIns: [
        {
          startedAt: then(0, 7, 58),
          endsAt: then(-1, 7, 58),
          provedAt: then(0, 7, 58),
          proof: Proof.PASSKEY,
          programs: [{ program: programs.wiki }],
          sessions: 1,
        },
        { ended: true, programs: [{ program: programs.dashboards }, { program: programs.photos }], sessions: 2 },
      ],
      agents: [{ program: programs.coding, service: programs.mail, may: [{ scope: 'mail.read', text: 'read mail' }], allowedAt: then(2, 9, 0) }],
      logouts: [{ program: programs.mail, told: Told.YES, endedAt: at(HOUR), decidedAt: at(HOUR) }],
    },
    // What people and other systems can write, to look like something else.
    {
      ...nobody,
      account: `corp/${'7'.repeat(9)}-${'long'.repeat(40)}-end`,
      name: `Heidi \u202Egro.elpmaxe\u202C <img src=x onerror="document.title='owned'"> ${'Z\u0351\u0352\u0353\u0354\u0355\u0356\u0357'.repeat(3)} ${'very '.repeat(30)}long`,
      email: `heidi+${'x'.repeat(120)}@example.org`,
      seenAt: on(4, 10, 10),
      blocked: Blocked.YES,
      hold: {
        heldAt: then(4, 11, 0),
        reason: `<b>Phone</b>\u200B stolen" by Alice Example ${'and more '.repeat(25)}`,
        heldBy: ['corp/1001'],
        heldByName: 'Alice\u2066 Example',
      },
      signIns: [{ startedAt: then(4, 10, 10), programs: [{ program: { client: 'javascript:alert(1)', name: '<script>alert(1)</script>' } }], sessions: 1 }],
      agents: [
        {
          program: { client: 'https://evil.example.com/\u202Ecod', name: '<a href="https://evil.example.com">Official agent</a>' },
          service: programs.mail,
          may: [{ scope: '"><script>', text: '' }],
        },
      ],
      passkeys: [{ ...key('b0b1b2b3', PasskeyKind.HARDWARE), model: '<i>model</i>' }],
      logouts: [{ program: { client: 'x', name: 'https://evil.example.com' }, told: Told.GIVEN_UP, endedAt: at(HOUR), attempts: 12 }],
    },
    { ...nobody, account: 'corp/1080', name: 'Ivan Example', email: 'ivan@example.org', seenAt: date(40 * DAY) },
  ];
  return { people, more: false, unnamed: 2, unreadable: 0 };
}

/** As many people as the list takes. */
export function crowd(now: Date, n: number): FakePerson[] {
  return Array.from({ length: n }, (_, i) => ({
    account: `corp/${20_000 + i}`,
    name: `Person ${String(i + 1).padStart(4, '0')}`,
    email: `person-${i + 1}@example.org`,
    seenAt: new Date(now.getTime() - i * HOUR),
    blocked: Blocked.NO,
    signIns: [],
    agents: [],
    passkeys: [],
    logouts: [],
  }));
}
