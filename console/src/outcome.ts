import type { ConfirmEndResponse, ConfirmHoldResponse, ConfirmRemovePasskeyResponse, ReleaseResponse } from './gen/sluis/console/v2alpha1/console_pb.js';
import { capital, count, counts } from './text.ts';

// What a page says after something was done. It never says more than the answer: only `left` 0 without `incomplete` means that
// nothing is left.

export type Target = 'all' | 'sign-in' | 'agent';

export interface Outcome {
  /** Everything is as it was asked for. */
  complete: boolean;
  lines: string[];
}

export function endedOutcome(target: Target, r: ConfirmEndResponse): Outcome {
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
  return { complete, lines };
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
