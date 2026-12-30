import type { Refusal } from './api.ts';
import { Reason } from './gen/sluis/console/v2alpha1/console_pb.js';

// The six states of a part of a page (0027, "States"), and what a page says for each reason.

export type State = 'ok' | 'waiting' | 'operator' | 'failed' | 'unknown' | 'stale';

/** How to go on: read or prepare it again, sign in, load the page, or nothing that a button can do. */
export type Way = 'again' | 'sign-in' | 'sign-in-again' | 'load' | 'none';

export interface Saying {
  state: State;
  title: string;
  text: string;
  way: Way;
  /** Whether the id of the request is worth showing: somebody has to look at sluis. */
  trace: boolean;
}

const SAYINGS: Record<Reason, Saying> = {
  [Reason.UNSPECIFIED]: failed(),
  [Reason.SIGNED_OUT]: {
    state: 'operator',
    title: 'You are signed out',
    text: 'Sign in to go on. You come back to this page.',
    way: 'sign-in',
    trace: false,
  },
  [Reason.SIGN_IN_AGAIN]: {
    state: 'operator',
    title: 'Sign in again first',
    text: 'For this, sluis must be sure that it is you. Sign in again, with a passkey or with a second factor. You come back to this page.',
    way: 'sign-in-again',
    trace: false,
  },
  [Reason.NOT_ALLOWED]: {
    state: 'operator',
    title: 'You may not do this, or there is no such person',
    text: 'sluis does not say which of the two it is. Somebody who writes the rules of this sluis can allow it.',
    way: 'none',
    trace: true,
  },
  [Reason.GONE]: {
    state: 'stale',
    title: 'It is gone already',
    text: 'It ended or was removed after this page was read. Read the page again.',
    way: 'again',
    trace: false,
  },
  [Reason.OUTDATED]: {
    state: 'stale',
    title: 'This is too old',
    text: 'It was open for too long, or it was used already. Read it again and look at what it says now.',
    way: 'again',
    trace: false,
  },
  [Reason.SELF]: {
    state: 'operator',
    title: 'Nobody does this to themselves',
    text: 'Ask another operator to do it.',
    way: 'none',
    trace: false,
  },
  [Reason.INVALID]: {
    state: 'failed',
    title: 'sluis did not accept this',
    text: 'A value was not right. Nothing was changed.',
    way: 'none',
    trace: true,
  },
  [Reason.REFRESH]: {
    state: 'operator',
    title: 'This page is of another version than sluis',
    text: 'Load it again. If this message stays, an update of sluis is not finished: try again in a few minutes.',
    way: 'load',
    trace: false,
  },
  [Reason.SIGN_IN_FAILED]: {
    state: 'operator',
    title: 'The sign-in was not accepted',
    text: 'It took too long, it was used already, or you may not use this console.',
    way: 'sign-in',
    trace: true,
  },
  [Reason.BUSY]: {
    state: 'waiting',
    title: 'Too many calls',
    text: 'Wait a little, then try again.',
    way: 'again',
    trace: false,
  },
  [Reason.UNAVAILABLE]: {
    state: 'unknown',
    title: 'Not known',
    text: 'A part of sluis does not answer. Try again in a moment.',
    way: 'again',
    trace: true,
  },
  [Reason.FAILED]: failed(),
};

function failed(): Saying {
  return {
    state: 'failed',
    title: 'Something is wrong in sluis',
    text: 'Try again. If it stays like this, somebody must look at sluis.',
    way: 'again',
    trace: true,
  };
}

export function sayingOf(r: Refusal): Saying {
  const said = SAYINGS[r.reason] ?? failed();
  if (r.silent) {
    return { ...said, title: 'Not known', text: 'The console does not answer. Look at your network, then try again.', trace: false };
  }
  if (r.reason === Reason.BUSY && r.wait > 0) {
    return { ...said, text: `Wait ${r.wait === 1 ? '1 second' : `${r.wait} seconds`}, then try again.` };
  }
  return said;
}
