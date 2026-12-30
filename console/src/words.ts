import { Blocked, type Logout, PasskeyKind, type Person, type PrepareEndResponse, Proof, type SignIn, Told } from './gen/sluis/console/v2alpha1/console_pb.js';
import { capital, count, counts, folded, plain, program } from './text.ts';

// The words for what an answer says, without anything of a page.

/** What the operator looks for in the list. It is kept in memory alone: a name must not come into an address. */
export interface Search {
  words: string;
  blocked: boolean;
}

export function matches(p: Person, search: Search): boolean {
  if (search.blocked && p.blocked === Blocked.NO) return false;
  const all = folded(plain([p.name, p.email, p.account].join(' ')));
  return folded(search.words)
    .split(/\s+/)
    .every((w) => all.includes(w));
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
