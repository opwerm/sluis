// The addresses of the pages. A person is named after the `#`: a browser keeps that part and never sends it, so the account is in no
// log of a server or a proxy and in no Referer, and the page can still be loaded again, bookmarked and sent to a colleague. An
// account can hold a mail address, so it must not be in the path or the query.

export type Route = { page: 'people' } | { page: 'person'; account: string } | { page: 'callback' } | { page: 'unknown' };

export function routeOf(at: { pathname: string; hash: string }): Route {
  switch (at.pathname) {
    case '/':
      return { page: 'people' };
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

/** Remembers in this tab where to go back to after a sign-in. Nothing else is ever stored. */
export function rememberPlace(at: { pathname: string; hash: string }, store: Storage | undefined = storage()): void {
  const route = routeOf(at);
  try {
    if (route.page === 'person') store?.setItem(KEY, personAddress(route.account));
    else store?.removeItem(KEY);
  } catch {
    // Without a store the operator comes back to the list.
  }
}

/** Takes the place out of the store. Only an address of a page here is taken, so it leads nowhere else. */
export function takePlace(store: Storage | undefined = storage()): string {
  let kept: string | null = null;
  try {
    kept = store?.getItem(KEY) ?? null;
    store?.removeItem(KEY);
  } catch {
    // As above.
  }
  if (!kept?.startsWith('/person#')) return '/';
  const route = routeOf({ pathname: '/person', hash: kept.slice('/person'.length) });
  return route.page === 'person' ? personAddress(route.account) : '/';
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
