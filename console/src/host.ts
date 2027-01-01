// Where these pages are and what answers them. The console keeps what is here: its pages are at the root of its host, they call that
// host, and they send the browser to the sign-in of sluis. A bundle with no server behind it (console/demo) changes it before it draws.

export const host: {
  /** What stands before the path of every page, without a slash at the end. Empty at the root. */
  base: string;
  /** Sends one call of the API. */
  send: (path: string, init: RequestInit) => Promise<Response>;
  /** Takes the place of the way to the sign-in of sluis. */
  signIn?: (again: boolean) => void;
} = {
  base: '',
  send: (path, init) => fetch(path, init),
};
