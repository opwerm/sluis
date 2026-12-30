import type { Duration } from '@bufbuild/protobuf/wkt';
import type { Refusal } from './api.ts';
import {
  type ConfirmEndResponse,
  type ConfirmHoldResponse,
  type ConfirmRemovePasskeyResponse,
  Reason,
  type ReleaseResponse,
} from './gen/sluis/console/v2alpha1/console_pb.js';
import { sayingOf } from './reasons.ts';
import { capital, count, counts, plain } from './text.ts';
import { after, sentence } from './time.ts';

// What a page says after something was done. It never says more than the answer: only `left` 0 without `incomplete` means that
// nothing is left.

export type Target = 'all' | 'sign-in' | 'agent';

export interface Outcome {
  /** Everything is as it was asked for. */
  complete: boolean;
  lines: string[];
}

/**
 * The second call of an action was refused, or no answer came. Whatever the reason is, what came before it can be done: the page says
 * that, reads the person again, and never says only that it was refused.
 */
export function unsureOutcome(refusal: Refusal, step = 'this step'): Outcome {
  const { title, trace } = sayingOf(refusal);
  const why = refusal.silent ? 'No answer came' : refusal.reason === Reason.UNAVAILABLE ? 'A part of sluis did not answer' : `sluis answered: "${title}"`;
  return {
    complete: false,
    lines: [
      `sluis did not confirm ${step}. All of it or a part of it may have happened. The page was read again: look at it before you go on.`,
      `${why}.${trace && refusal.requestId ? ` For whoever looks after sluis, this is the request ${plain(refusal.requestId)}.` : ''}`,
    ],
  };
}

/** `tokens` is how long a token that is out still works, as the first step said it. */
export function endedOutcome(target: Target, r: ConfirmEndResponse, tokens: Duration | undefined, now = new Date()): Outcome {
  const complete = !r.incomplete && r.left === 0;
  const lines: string[] = [];
  const list = counts([r.signInsEnded, 'sign-in'], [r.agentsEnded, 'agent'], [r.sessionsEnded, 'session of a program', 'sessions of programs']);
  if (target === 'all') {
    if (list) lines.push(`Ended: ${list}.`);
    else lines.push(complete ? 'Nothing was open, so nothing ended.' : 'Nothing ended.');
  } else if (complete) {
    const what = target === 'agent' ? 'The agent' : 'The sign-in';
    const under = r.sessionsEnded > 0 && target === 'sign-in' ? `: ${count(r.sessionsEnded, 'session of a program', 'sessions of programs')}` : '';
    lines.push(target === 'agent' ? `${what} has ended.` : `${what} has ended, with everything under it${under}.`);
  } else {
    if (list) lines.push(`Ended: ${list}.`);
    lines.push(target === 'agent' ? 'The agent has not ended, or not with everything under it.' : 'The sign-in has not ended with everything under it.');
  }
  if (r.sessionsNotShown > 0) {
    const n = r.sessionsNotShown;
    lines.push(
      `At least ${count(n, 'session', 'sessions')} of these ${n === 1 ? 'was' : 'were'} not shown before: ${n === 1 ? 'it' : 'they'} began after you looked, or there were too many to show.`,
    );
  }
  if (r.incomplete) lines.push('Not everything that was shown has ended, or sluis does not know whether it has.');
  if (target === 'all' && r.left > 0) {
    lines.push(
      `${capital(count(r.left, 'thing is', 'things are'))} still open: sign-ins, agents or sessions of programs. Some can have begun after you looked.`,
    );
  }
  if (target === 'all' && complete && list) lines.push('Nothing is left that sluis knows of.');
  if (list) lines.push(...stillWorks(r, tokens, now));
  return { complete, lines };
}

/** What goes on after an ending: the tokens that are out, and the programs that have a sign-in of their own. */
function stillWorks(r: ConfirmEndResponse, tokens: Duration | undefined, now: Date): string[] {
  const lines: string[] = [];
  if (!tokens) lines.push('It is not known how long tokens that are out already go on working.');
  else if (tokens.seconds > 0n || tokens.nanos > 0) lines.push(`Tokens that are out already work until ${sentence(after(now, tokens), now)} at the latest.`);
  if (r.sessionsEnded > 0) lines.push('Look at "Were the programs told?" too: a program that was not told can go on with a sign-in of its own.');
  return lines;
}

export function heldOutcome(r: ConfirmHoldResponse): Outcome {
  const lines: string[] = [];
  if (r.alreadyHeld) lines.push('There was a block already. It stays as it was, with its first reason.');
  if (r.recordMissing) lines.push('The block works, but the audit log has no complete record of it. Tell whoever looks after the audit log.');
  return { complete: !r.recordMissing, lines };
}

export function releasedOutcome(r: ReleaseResponse): Outcome {
  return {
    complete: true,
    lines: [r.notHeld ? 'There was no block to lift.' : 'The block is lifted. Signing in works again, and nothing that ended comes back.'],
  };
}

export function removedOutcome(r: ConfirmRemovePasskeyResponse): Outcome {
  if (r.incomplete) {
    return { complete: false, lines: ['The passkey is still there. The removal is recorded and not finished: remove it once more.'] };
  }
  const left =
    r.passkeysLeft === 0 ? 'No other passkey is left.' : `${capital(count(r.passkeysLeft, 'other passkey'))} ${r.passkeysLeft === 1 ? 'is' : 'are'} left.`;
  return { complete: true, lines: [`The passkey is removed. ${left}`] };
}
