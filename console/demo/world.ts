import type { MessageInitShape } from '@bufbuild/protobuf';
import { timestampFromDate } from '@bufbuild/protobuf/wkt';
import { programs, type World } from '../fake/world.ts';
import { Blocked, PasskeyKind, type PasskeySchema, Proof, Told } from '../src/gen/sluis/console/v2alpha1/console_pb.js';

// The people of the live demo on the site. All of them are invented: every name ends in "Example" and every address is one of
// example.org or example.com, which nobody can own. Every time is counted back from now, so that nothing lies in the future.

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

export function demoWorld(now: Date): World {
  const at = (ago: number) => timestampFromDate(new Date(now.getTime() - ago));
  const date = (ago: number) => new Date(now.getTime() - ago);
  const key = (id: string, kind: PasskeyKind, addedAgo: number): MessageInitShape<typeof PasskeySchema> => ({
    id: id.padEnd(52, 'a'),
    kind,
    addedAt: at(addedAgo),
  });
  const nobody = { signIns: [], agents: [], passkeys: [], logouts: [], blocked: Blocked.NO };

  return {
    more: false,
    unnamed: 0,
    unreadable: 0,
    people: [
      // The visitor: the console lets nobody block themselves.
      {
        ...nobody,
        account: 'corp/1001',
        name: 'Alice Example',
        email: 'alice@example.org',
        seenAt: date(6 * MINUTE),
        you: true,
        signIns: [
          {
            startedAt: at(2 * HOUR),
            endsAt: at(-22 * HOUR),
            provedAt: at(6 * MINUTE),
            proof: Proof.PASSKEY,
            programs: [{ program: programs.dashboards, renewedAt: at(3 * MINUTE) }],
            sessions: 1,
          },
        ],
        passkeys: [{ ...key('h4c8m2zt', PasskeyKind.HARDWARE, 80 * DAY), lastUsedAt: at(6 * MINUTE) }],
      },
      // A colleague at work, in two places and with an agent: the one to end something of.
      {
        ...nobody,
        account: 'corp/1042',
        name: 'Bob Example',
        email: 'bob@example.org',
        seenAt: date(35 * MINUTE),
        signIns: [
          {
            startedAt: at(3 * HOUR),
            endsAt: at(-21 * HOUR),
            provedAt: at(3 * HOUR),
            proof: Proof.PASSKEY,
            programs: [
              { program: programs.dashboards, renewedAt: at(9 * MINUTE) },
              { program: programs.wiki, renewedAt: at(2 * HOUR) },
            ],
            sessions: 3,
          },
          {
            startedAt: at(2 * DAY),
            endsAt: at(-4 * HOUR),
            provedAt: at(2 * DAY),
            proof: Proof.PROVIDER,
            programs: [{ program: programs.photos, renewedAt: at(20 * HOUR) }],
            sessions: 1,
          },
        ],
        agents: [
          {
            program: programs.coding,
            service: programs.mail,
            may: [
              { scope: 'mail.read', text: 'read mail' },
              { scope: 'mail.draft', text: 'write drafts', changes: true },
            ],
            allowedAt: at(18 * DAY),
            endsAt: at(-12 * DAY),
            renewedAt: at(35 * MINUTE),
          },
        ],
        passkeys: [{ ...key('k7m2x9qa', PasskeyKind.HARDWARE, 57 * DAY), lastUsedAt: at(3 * HOUR) }, key('p3wd81hz', PasskeyKind.SYNCED, 56 * DAY)],
      },
      {
        ...nobody,
        account: 'corp/1043',
        name: 'Carol Example',
        email: 'carol@example.org',
        seenAt: date(3 * DAY),
        blocked: Blocked.YES,
        hold: { heldAt: at(3 * DAY - HOUR), reason: 'Laptop stolen', heldBy: ['corp/1001'], heldByName: 'Alice Example' },
        passkeys: [{ ...key('t6r4n0vb', PasskeyKind.SYNCED, 120 * DAY), lastUsedAt: at(3 * DAY) }],
        logouts: [
          { program: programs.mail, told: Told.YES, endedAt: at(3 * DAY - HOUR), decidedAt: at(3 * DAY - HOUR) },
          { program: programs.wiki, told: Told.YES, endedAt: at(3 * DAY - HOUR), decidedAt: at(3 * DAY - HOUR) },
        ],
      },
      {
        ...nobody,
        account: 'partner/dan',
        name: 'Dan Example',
        email: 'dan@example.com',
        seenAt: date(26 * HOUR),
        signIns: [
          {
            startedAt: at(26 * HOUR),
            endsAt: at(-6 * DAY),
            provedAt: at(26 * HOUR),
            proof: Proof.PROVIDER,
            programs: [{ program: programs.wiki, renewedAt: at(5 * HOUR) }],
            sessions: 1,
          },
        ],
      },
      {
        ...nobody,
        account: 'corp/1071',
        name: 'Grace Example',
        email: 'grace@example.org',
        seenAt: date(4 * HOUR),
        signIns: [
          {
            startedAt: at(4 * HOUR),
            endsAt: at(-20 * HOUR),
            provedAt: at(4 * HOUR),
            proof: Proof.PASSKEY,
            programs: [{ program: programs.mail, renewedAt: at(12 * MINUTE) }],
            sessions: 2,
          },
        ],
        agents: [
          {
            program: programs.coding,
            service: programs.mail,
            may: [{ scope: 'mail.read', text: 'read mail' }],
            allowedAt: at(2 * DAY),
            endsAt: at(-28 * DAY),
          },
        ],
        passkeys: [{ ...key('w5q1z7ke', PasskeyKind.SYNCED, 30 * DAY), lastUsedAt: at(4 * HOUR) }],
      },
      { ...nobody, account: 'corp/1080', name: 'Ivan Example', email: 'ivan@example.org', seenAt: date(40 * DAY) },
    ],
  };
}
