// The addresses of the pages. A person is named after the `#`: a browser keeps that part and never sends it, so the account is in no
// log of a server or a proxy and in no Referer, and the page can still be loaded again, bookmarked and sent to a colleague. An
// account can hold a mail address, so it must not be in the path or the query.

import { host } from './host.ts';
import { type Choices, choicesOf, listAddress } from './words.ts';

export type Route = { page: 'people'; choices: Choices } | { page: 'person'; account: string } | { page: 'callback' } | { page: 'unknown' };

export function routeOf(at: { pathname: string; hash: string; search?: string }): Route {
  // The addresses here are without what stands before every page; `host.base` is put on where the browser gets one.
  const path = at.pathname.startsWith(`${host.base}/`) ? at.pathname.slice(host.base.length) : at.pathname;
  switch (path) {
    case '/':
      return { page: 'people', choices: choicesOf(at.search ?? '') };
    case '/callback':
      return { page: 'callback' };
    case '/person': {
      const account = decoded(at.hash.slice(1));
      return account ? { page: 'person', account } : { page: 'unknown' };
    }
    default:
      return { page: 'unknown' };
  }
}

export function personAddress(account: string): string {
  return `/person#${encodeURIComponent(account).replaceAll('%2F', '/')}`;
}

function decoded(part: string): string {
  try {
    return decodeURIComponent(part);
  } catch {
    return '';
  }
}

const KEY = 'sluis.return';
const QUESTION = 'sluis.question';
// A question is its kind, and for one thing of a list its number or the id of a passkey: never a handle, and never typed words.
const ASKED = /^(end-all|block|release|(end-sign-in|end-agent):\d{1,4}|remove-passkey:[\w-]{1,128})$/;

/**
 * Remembers in this tab where to go back to after a sign-in, and which question was open there. Nothing else is ever stored, and
 * both go when they are taken.
 */
export function rememberPlace(at: { pathname: string; hash: string; search?: string }, store: Storage | undefined = storage(), question?: string): void {
  const route = routeOf(at);
  try {
    const list = route.page === 'people' ? listAddress(route.choices) : '/';
    if (route.page === 'person') store?.setItem(KEY, personAddress(route.account));
    else if (list !== '/') store?.setItem(KEY, list);
    else store?.removeItem(KEY);
    if (route.page === 'person' && question && ASKED.test(question)) store?.setItem(QUESTION, question);
    else store?.removeItem(QUESTION);
  } catch {
    // Without a store the operator comes back to the list.
  }
}

function take(key: string, store: Storage | undefined): string | null {
  try {
    const kept = store?.getItem(key) ?? null;
    store?.removeItem(key);
    return kept;
  } catch {
    return null;
  }
}

/** Takes the place out of the store. Only an address of a page here is taken, so it leads nowhere else. */
export function takePlace(store: Storage | undefined = storage()): string {
  const kept = take(KEY, store);
  if (kept?.startsWith('/?')) return listAddress(choicesOf(kept.slice(1)));
  if (!kept?.startsWith('/person#')) return '/';
  const route = routeOf({ pathname: '/person', hash: kept.slice('/person'.length) });
  return route.page === 'person' ? personAddress(route.account) : '/';
}

/** Takes the question that was open, if one was. */
export function takeQuestion(store: Storage | undefined = storage()): string | undefined {
  const kept = take(QUESTION, store);
  return kept && ASKED.test(kept) ? kept : undefined;
}

function storage(): Storage | undefined {
  try {
    return globalThis.sessionStorage;
  } catch {
    return undefined;
  }
}

export interface CameBack {
  code: string;
  state: string;
  iss: string;
}

/** What the address of /callback brings. Nothing when it has an `error`, or not both of `code` and `state`. */
export function cameBack(search: string): CameBack | undefined {
  const q = new URLSearchParams(search);
  const [code, state] = [q.get('code'), q.get('state')];
  if (q.has('error') || !code || !state) return undefined;
  return { code, state, iss: q.get('iss') ?? '' };
}

/** An address from sluis that the browser may be sent to: https, or http when the page itself is, as in development. */
export function safeAddress(url: string, own: string): string | undefined {
  if (!URL.canParse(url)) return undefined;
  const { protocol } = new URL(url);
  return protocol === 'https:' || (protocol === 'http:' && own === 'http:') ? url : undefined;
}
