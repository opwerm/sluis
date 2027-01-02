import { Blocked, type Logout, PasskeyKind, type Person, type PrepareEndResponse, Proof, type SignIn, Told } from './gen/sluis/console/v2alpha1/console_pb.js';
import { capital, count, counts, folded, plain, program } from './text.ts';
import { dateOf } from './time.ts';

// The words for what an answer says, without anything of a page.

/** Which people the list shows. "blocked" has those of whom it is not known, too: not known is never "no". */
export const SHOWS = ['all', 'in', 'agents', 'blocked', 'quiet', 'unknown'] as const;
export type Show = (typeof SHOWS)[number];
export const SORTS = ['name', 'signins', 'agents', 'seen'] as const;
export type Sort = (typeof SORTS)[number];

/**
 * The closed choices of the list. They stand in the address: none of them names a person. What the operator types does not, and is
 * kept in memory alone.
 */
export interface Choices {
  show: Show;
  /** The directory that an account comes from, or empty for every one. */
  from: string;
  sort: Sort;
  desc: boolean;
}

export const CHOICES: Choices = { show: 'all', from: '', sort: 'name', desc: false };

// The name of a directory in the configuration, and nothing that somebody could type a name into.
const DIRECTORY = /^[a-z0-9][a-z0-9_-]{0,31}$/;

/** The directory of an account, `corp` of `corp/1042`. Empty when the account has none that can stand in an address. */
export function directory(account: string): string {
  const at = account.indexOf('/');
  const name = at > 0 ? account.slice(0, at) : '';
  return DIRECTORY.test(name) ? name : '';
}

/** The choices of a query. Anything that is not one of them is left out. */
export function choicesOf(query: string): Choices {
  const q = new URLSearchParams(query);
  const show = SHOWS.find((s) => s === q.get('show')) ?? CHOICES.show;
  const sort = SORTS.find((s) => s === q.get('sort')) ?? CHOICES.sort;
  const from = q.get('from') ?? '';
  const dir = q.get('dir');
  return { show, sort, from: DIRECTORY.test(from) ? from : '', desc: dir === 'desc' || (dir !== 'asc' && sort !== 'name') };
}

/** The address of the list with these choices. The plain list is `/`. */
export function listAddress(c: Choices): string {
  const q = new URLSearchParams();
  if (c.show !== CHOICES.show) q.set('show', c.show);
  if (c.from) q.set('from', c.from);
  if (c.sort !== CHOICES.sort || c.desc) {
    q.set('sort', c.sort);
    q.set('dir', c.desc ? 'desc' : 'asc');
  }
  const query = q.toString();
  return query ? `/?${query}` : '/';
}

/** The words of the search: each one is in the name, the address or the account, whatever its case and accents. */
export function matches(p: Person, words: string): boolean {
  const all = folded(plain([p.name, p.email, p.account].join(' ')));
  return folded(words)
    .split(/\s+/)
    .every((w) => all.includes(w));
}

const QUIET_MS = 30 * 24 * 3_600_000;

/** Whether a person belongs to a filter. What is not known of them puts them into no filter but the ones that say so. */
export function shows(p: Person, show: Show, now: Date): boolean {
  switch (show) {
    case 'in':
      return p.signIns !== undefined && p.signIns > 0;
    case 'agents':
      return p.agents !== undefined && p.agents > 0;
    case 'blocked':
      return p.blocked !== Blocked.NO;
    case 'unknown':
      return p.blocked === Blocked.UNSPECIFIED;
    case 'quiet': {
      const seen = dateOf(p.seenAt);
      return seen !== undefined && now.getTime() - seen.getTime() > QUIET_MS;
    }
    default:
      return true;
  }
}

/** The list in the order that was chosen. What is not known comes last, whichever way round; equal ones go by name. */
export function sorted(people: Person[], sort: Sort, desc: boolean): Person[] {
  const turn = desc ? -1 : 1;
  if (sort === 'name') return desc ? [...people].reverse() : people;
  const value = (p: Person) => (sort === 'signins' ? p.signIns : sort === 'agents' ? p.agents : dateOf(p.seenAt)?.getTime());
  return [...people].sort((a, b) => {
    const [x, y] = [value(a), value(b)];
    if (x === undefined || y === undefined) return x === y ? 0 : x === undefined ? 1 : -1;
    return (x - y) * turn;
  });
}

/** What is open of a person, for the list. Empty when none of it is known: it would stand in every row. */
export function openWords(p: Person): string {
  if (p.signIns === undefined && p.agents === undefined) return '';
  if (p.signIns === 0 && !p.agents) return p.agents === undefined ? 'No sign-ins, agents not known' : 'No sign-ins';
  const signIns = p.signIns === undefined ? 'sign-ins not known' : count(p.signIns, 'sign-in');
  const agents = p.agents === undefined ? 'agents not known' : p.agents === 0 ? '' : count(p.agents, 'agent');
  return capital([signIns, agents].filter(Boolean).join(', '));
}

export function proofWords(p: Proof): string {
  if (p === Proof.PASSKEY) return 'Passkey';
  if (p === Proof.PROVIDER) return 'Identity provider';
  return 'Not known';
}

/** The programs under a sign-in in one line, with the number of their sessions where it says more. */
export function programWords(s: SignIn): string {
  if (s.programs.length === 0) return s.sessions > 0 ? `${capital(count(s.sessions, 'session'))} of programs that are not known` : 'None';
  const names = s.programs.map((u) => program(u.program)).join(', ');
  return s.sessions > s.programs.length ? `${names} (${count(s.sessions, 'session')})` : names;
}

export function kindWords(k: PasskeyKind): string {
  if (k === PasskeyKind.HARDWARE) return 'Hardware key';
  if (k === PasskeyKind.SYNCED) return 'Synced passkey';
  return 'Passkey of a kind that is not known';
}

/** Whether a whole answer about everything says that nothing is open. */
export function nothingOpen(d: PrepareEndResponse): boolean {
  return d.signIns.length + d.agents.length + d.sessionsEnd === 0 && restWords(d) === '' && !d.more;
}

/** "2 sign-ins with everything under them, 2 programs, 1 agent". */
export function endsWords(d: PrepareEndResponse): string {
  const parts: string[] = [];
  const n = d.signIns.length;
  if (n > 0) parts.push(`${count(n, 'sign-in')} with everything under ${n === 1 ? 'it' : 'them'}`);
  if (d.programsEnd > 0) parts.push(count(d.programsEnd, 'program'));
  else if (d.sessionsEnd > 0) parts.push(count(d.sessionsEnd, 'session of a program', 'sessions of programs'));
  if (d.agents.length > 0) parts.push(count(d.agents.length, 'agent'));
  const words = parts.join(', ') || (d.more ? 'more than could be read' : 'nothing, because nothing is open');
  return d.more && parts.length > 0 ? `At least ${words}` : capital(words);
}

/** What one step for everything leaves open, because it takes only so many: "1 sign-in, 10 agents". Empty when it takes all. */
export function restWords(d: PrepareEndResponse): string {
  return counts([d.signInsStay, 'sign-in'], [d.agentsStay, 'agent'], [d.sessionsStay, 'session of a program', 'sessions of programs']);
}

export function staysWords(d: PrepareEndResponse, inside: boolean): string {
  const words = `${count(d.signInsStay, 'other sign-in')} and ${count(d.agentsStay, 'other agent')}`;
  return inside ? words : capital(words);
}

/**
 * One row for each program that was or is still to be told, and one for all sessions of a program that need the same thing from the
 * operator: a person who used a command line for a month would otherwise fill the page with one sentence.
 */
export function logoutRows(logouts: Logout[]): { logout: Logout; sessions: number; key: string }[] {
  const rows = new Map<string, { logout: Logout; sessions: number; key: string }>();
  for (const [i, logout] of logouts.entries()) {
    const own = logout.told === Told.YES || logout.told === Told.NOT_YET || !logout.program?.client;
    const key = own ? `${i}` : JSON.stringify([logout.told, logout.program]);
    const row = rows.get(key);
    if (row) row.sessions += 1;
    else rows.set(key, { logout, sessions: 1, key });
  }
  return [...rows.values()];
}

export const REASON_BYTES = 256;

/** What is wrong with the reason of a block, by the rule of the contract, before anything is sent. */
export function reasonFault(reason: string): string | undefined {
  if (reason.trim() === '') return 'Write why. Other operators need it to know whether they can lift the block.';
  if (new TextEncoder().encode(reason.trim()).length > REASON_BYTES)
    return 'This is too long. Write at most 256 letters; accents and emoji count more than once.';
  if (
    plain(reason.trim()) !==
    reason
      .trim()
      .normalize('NFC')
      .replace(/\p{Zs}+/gu, ' ')
  )
    return 'There is a character in it that nobody can see. Write it again by hand.';
  return undefined;
}
