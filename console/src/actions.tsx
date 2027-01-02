import type { Duration } from '@bufbuild/protobuf/wkt';
import { type ReactNode, useCallback, useEffect, useId, useRef, useState } from 'react';
import { noAnswer, type Refusal } from './api.ts';
import { useConsole } from './console.ts';
import { AgentFacts, HoldLine, PasskeyFacts } from './facts.tsx';
import { Blocked, type Hold, PeopleService, type PrepareEndResponse, Reason } from './gen/sluis/console/v2alpha1/console_pb.js';
import { endedOutcome, heldOutcome, type Outcome, releasedOutcome, removedOutcome, type Target, unsureOutcome } from './outcome.ts';
import { Dialog, OLD_MS, RefusalNote, Waiting, When } from './parts.tsx';
import { type Reading, refusalOf, useReading, useStep } from './reading.ts';
import { sayingOf } from './reasons.ts';
import { capital, count, cut, plain, program } from './text.ts';
import { clock, dateOf, longer } from './time.ts';
import { endsWords, kindWords, nothingOpen, programWords, proofWords, REASON_BYTES, reasonFault, restWords, staysWords } from './words.ts';

// What ends, blocks or removes something: first what would happen, then the button that does it. A handle is in the memory of the
// open question and nowhere else, and it goes with the question.

/** What the operator asked for with a button of the page. */
export type Ask =
  | { kind: 'end-all'; after?: string }
  | { kind: 'end-sign-in'; number: number; list: string }
  | { kind: 'end-agent'; number: number; list: string }
  | { kind: 'block' }
  | { kind: 'release'; shown: Hold | undefined } // the block that the page shows
  | { kind: 'remove-passkey'; id: string };

/** The question as it is kept over a sign-in: its kind, and which row it was about. */
export function questionOf(ask: Ask): string {
  if (ask.kind === 'end-sign-in' || ask.kind === 'end-agent') return `${ask.kind}:${ask.number}`;
  return ask.kind === 'remove-passkey' ? `${ask.kind}:${ask.id}` : ask.kind;
}

export interface About {
  account: string;
  name: string;
  you: boolean;
  blocked: boolean;
}

interface Question<A extends Ask> {
  ask: A;
  about: About;
  onClose: () => void;
  /**
   * It was done: the page shows the outcome and reads again. `again` offers the two steps once more, `next` opens them at once,
   * `held` is whether the person is blocked now.
   */
  onDone: (o: Outcome, more?: { again?: Ask; next?: Ask; held?: boolean }) => void;
  /** The list is old: the page reads again. */
  onLook: () => void;
}

export function Asked(props: Question<Ask>) {
  const { ask, ...rest } = props;
  switch (ask.kind) {
    case 'block':
      return <BlockQuestion ask={ask} {...rest} />;
    case 'release':
      return <ReleaseQuestion ask={ask} {...rest} />;
    case 'remove-passkey':
      return <RemoveQuestion ask={ask} {...rest} />;
    default:
      return <EndQuestion ask={ask} {...rest} />;
  }
}

/** Whom it is about, under the heading: the account, because the name can be anybody's. */
function Whom({ about }: { about: About }) {
  return (
    <p className="lead">
      <bdi>{about.name}</bdi>, account{' '}
      <code>
        <bdi>{cut(plain(about.account), 80, 'middle')}</bdi>
      </code>
    </p>
  );
}

/** How long a button that does something is on the screen before it can be pressed. */
const GUARD_MS = 700;

/**
 * The question opens under the finger that asked for it, and its button can be where the first one was. The second tap of a double tap
 * is no answer: the button takes nothing until it was on the screen for a moment, and never the later clicks of a row. It is there for
 * the keyboard and for whoever has the page read out all the time, and says that it cannot be pressed yet. A key press has `detail` 0.
 */
function Act({ danger, working, run, children }: { danger: boolean; working: boolean; run: () => void; children: ReactNode }) {
  const [seen, setSeen] = useState(false);
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout>;
    // The first frame draws the button, and the second one begins after that. A tab that nobody sees draws none.
    let frame = requestAnimationFrame(() => {
      frame = requestAnimationFrame(() => {
        timer = setTimeout(() => setSeen(true), GUARD_MS);
      });
    });
    return () => {
      cancelAnimationFrame(frame);
      clearTimeout(timer);
    };
  }, []);
  const off = working || !seen;
  return (
    <button type="button" className={danger ? 'stop' : ''} aria-disabled={off} onClick={(e) => !off && e.detail <= 1 && run()}>
      <span>{children}</span>
    </button>
  );
}

/** "Cancel" and the button that does it. The button is never the first one, and never has the focus by itself. */
function Buttons(props: {
  onClose: () => void;
  cancel?: string;
  working: boolean;
  action?: { label: ReactNode; danger: boolean; run: () => void } | undefined;
}) {
  const { action, working } = props;
  return (
    <div className="pair">
      <button type="button" aria-disabled={working} onClick={() => !working && props.onClose()}>
        {props.cancel ?? 'Cancel'}
      </button>
      {action && (
        <Act danger={action.danger} working={working} run={action.run}>
          {action.label}
        </Act>
      )}
    </div>
  );
}

function usePrepared<T>(prepare: (signal: AbortSignal) => Promise<T>) {
  const prepared = useReading(prepare);
  return { prepared, step: useStep(useConsole().during), again: prepared.again };
}

/** Shows what a Prepare said, or why there is nothing to show. An answer from before is not shown while a new one is on its way. */
/** Until when the operator may confirm, and that a sign-in comes back to here. */
function useFresh(back: string): ReactNode {
  const { me, now } = useConsole();
  const fresh = dateOf(me.freshUntil);
  if (!fresh || fresh <= now) return undefined;
  return `You can end and block until ${clock(fresh)}. After that, sluis asks you to sign in again and brings you back to ${back}.`;
}

function Effect({ children }: { children: ReactNode }) {
  return <dl className="effect">{children}</dl>;
}

/** One row of the effect of a question. */
function Row({ term, field, children }: { term: string; field?: string; children: ReactNode }) {
  return (
    <div>
      <dt>{term}</dt>
      <dd data-field={field}>{children}</dd>
    </div>
  );
}

function Prepared<T>({ prepared, again, waiting, children }: { prepared: Reading<T>; again: () => void; waiting: string; children: (data: T) => ReactNode }) {
  if (prepared.busy) return <Waiting>{waiting}</Waiting>;
  if (prepared.refusal || !prepared.data) return prepared.refusal ? <RefusalNote refusal={prepared.refusal} again={again} /> : null;
  return children(prepared.data);
}

// ---- ending ---------------------------------------------------------------------------------------------------------------

const TARGETS: Record<'end-all' | 'end-sign-in' | 'end-agent', { target: Target; title: string; label: string }> = {
  'end-all': { target: 'all', title: 'End everything?', label: 'End everything' },
  'end-sign-in': { target: 'sign-in', title: 'End this sign-in?', label: 'End this sign-in' },
  'end-agent': { target: 'agent', title: 'End this agent?', label: 'End this agent' },
};

function EndQuestion({ ask, about, onClose, onDone, onLook }: Question<Extract<Ask, { kind: 'end-all' | 'end-sign-in' | 'end-agent' }>>) {
  const { call } = useConsole();
  const { target, title, label } = TARGETS[ask.kind];
  const number = ask.kind === 'end-all' ? 0 : ask.number;
  const list = ask.kind === 'end-all' ? '' : ask.list;
  const { prepared, step, again } = usePrepared(
    useCallback(
      (signal: AbortSignal) => {
        const what =
          target === 'all'
            ? ({ case: 'all', value: true } as const)
            : target === 'agent'
              ? ({ case: 'agent', value: number } as const)
              : ({ case: 'signIn', value: number } as const);
        return call(PeopleService.method.prepareEnd, { person: about.account, target: what, list }, signal);
      },
      [call, about.account, target, number, list],
    ),
  );
  const { data } = prepared;
  // A list that is too old, or an entry that is gone, cannot be prepared again: its numbers are those of the list.
  const old = prepared.refusal && target !== 'all' && sayingOf(prepared.refusal).state === 'stale';
  const nothing = target === 'all' && data !== undefined && nothingOpen(data);
  const ready = !prepared.busy && !prepared.refusal && data !== undefined && !nothing;
  const foot = useFresh(target === 'all' ? 'this question' : 'this row');

  const end = () =>
    step.run(async () => {
      if (!data) return;
      try {
        const answer = await call(PeopleService.method.confirmEnd, { person: about.account, handle: data.handle });
        const outcome = endedOutcome(target, answer, data.tokensWorkFor);
        onDone(outcome, outcome.complete ? {} : { again: ask.kind === 'end-all' ? { kind: 'end-all' } : ask });
      } catch (e) {
        // The numbers of the list are old now, so one entry is asked for from the page that was read again.
        onDone(unsureOutcome(refusalOf(e)), ask.kind === 'end-all' ? { again: { kind: 'end-all' } } : {});
      }
    });

  return (
    <Dialog title={title} under={<Whom about={about} />} foot={foot} working={step.working} onClose={onClose}>
      {ask.kind === 'end-all' && ask.after && <p className="note">{ask.after}</p>}
      <Prepared prepared={prepared} again={old ? onLook : again} waiting="Reading what would end…">
        {(d) => (nothing ? <p>Nothing is open, so there is nothing to end.</p> : <WhatEnds data={d} target={target} about={about} />)}
      </Prepared>
      {step.working && <Waiting>Ending…</Waiting>}
      <Buttons
        working={step.working}
        onClose={onClose}
        cancel={nothing || prepared.refusal ? 'Close' : 'Cancel'}
        action={ready ? { label, danger: true, run: end } : undefined}
      />
    </Dialog>
  );
}

function WhatEnds({ data, target, about }: { data: PrepareEndResponse; target: Target; about: About }) {
  const signIn = target === 'sign-in' ? data.signIns[0] : undefined;
  const agent = target === 'agent' ? data.agents[0] : undefined;
  const least = data.more ? 'At least ' : '';
  return (
    <>
      <Effect>
        <Row term="Ends at once" field={signIn || agent ? undefined : 'ends'}>
          {signIn && (
            <>
              <strong>
                The sign-in since <When at={signIn.startedAt} absent="a time that is not known" />, with everything under it
              </strong>
              <span className="more">
                Proved with: {proofWords(signIn.proof)}. Programs: <bdi>{programWords(signIn)}</bdi>
              </span>
            </>
          )}
          {agent && (
            <strong>
              <bdi>{program(agent.program)}</bdi>, with everything under it
            </strong>
          )}
          {!signIn && !agent && <strong>{endsWords(data)}</strong>}
        </Row>
        <Row term="Stays">
          {target === 'all'
            ? about.blocked
              ? 'The block, the passkeys and the settings.'
              : 'The passkeys and the settings. Signing in goes on working.'
            : `${least}${staysWords(data, least !== '')}.`}
        </Row>
        <Row term="Still works">
          <Tokens left={data.tokensWorkFor} />
        </Row>
      </Effect>
      {agent && <AgentFacts agent={agent} />}
      {target !== 'agent' && <p className="help">sluis tells each program. You see here if it was reached.</p>}
      {target === 'all' && about.you && <p>This can end your own sign-in at this console too.</p>}
      <More data={data} all={target === 'all'} />
    </>
  );
}

/** What this step does not take. One handle has a bound, and sluis says what is over it also when it has read everything. */
function More({ data, all }: { data: PrepareEndResponse; all: boolean }) {
  const rest = all ? restWords(data) : '';
  if (rest)
    return (
      <p className="note" data-note="more">
        This is more than one round takes. Still open after it: {data.more && 'at least '}
        {rest}. The page then offers the next round.
      </p>
    );
  if (!data.more) return null;
  return (
    <p className="note" data-note="more">
      There is more than is counted here. This step may not end all of it; the page then offers it again.
    </p>
  );
}

function Tokens({ left }: { left: Duration | undefined }) {
  if (!left) return 'It is not known how long tokens that are out already go on working.';
  if (left.seconds <= 0n && left.nanos <= 0) return 'No token that is out goes on working.';
  return `Tokens that are out already work for up to ${longer(left)}.`;
}

// ---- a block --------------------------------------------------------------------------------------------------------------

function BlockQuestion({ about, onClose, onDone }: Question<Extract<Ask, { kind: 'block' }>>) {
  const { call } = useConsole();
  const id = useId();
  const input = useRef<HTMLInputElement>(null);
  const [reason, setReason] = useState('');
  const [fault, setFault] = useState<string>();
  // Of the first of the calls, which changes nothing.
  const [refused, setRefused] = useState<Refusal>();
  const { prepared, step, again } = usePrepared(
    useCallback(
      (signal: AbortSignal) => call(PeopleService.method.prepareEnd, { person: about.account, target: { case: 'all', value: true } }, signal),
      [call, about.account],
    ),
  );
  const { data } = prepared;
  // A block helps also when nobody can say what would end: it is offered alone then.
  const alone = !prepared.busy && prepared.refusal && (prepared.refusal.reason === Reason.NOT_ALLOWED || noAnswer(prepared.refusal));
  const ready = !prepared.busy && !refused && (alone || (data !== undefined && !prepared.refusal));
  // Where nothing ends, sluis gives no time for the tokens, and that is not "unknown".
  const nothing = !alone && data !== undefined && nothingOpen(data);
  const foot = useFresh('this question');

  const wrong = (text: string) => {
    setFault(text);
    input.current?.focus();
  };

  const block = () => {
    const found = reasonFault(reason);
    if (found) return wrong(found);
    step.run(async () => {
      const person = about.account;
      let handle: string;
      try {
        ({ handle } = await call(PeopleService.method.prepareHold, { person, reason: reason.trim() }));
      } catch (e) {
        const r = refusalOf(e);
        if (r.reason === Reason.INVALID) wrong('sluis did not accept this reason. Write at most 256 letters, and nothing that cannot be seen.');
        else setRefused(r);
        return;
      }
      let held: Outcome;
      try {
        held = heldOutcome(await call(PeopleService.method.confirmHold, { person, handle }));
      } catch (e) {
        onDone(unsureOutcome(refusalOf(e), 'the block'));
        return;
      }
      if (!data || alone) {
        const allowed = prepared.refusal?.reason !== Reason.NOT_ALLOWED;
        const line = 'Nothing has ended yet: what was open can go on until its next renewal.';
        onDone(
          { complete: false, lines: [...held.lines, line] },
          allowed ? { again: { kind: 'end-all' }, next: { kind: 'end-all', after: blockedBut(line) }, held: true } : { held: true },
        );
        return;
      }
      try {
        const ended = endedOutcome('all', await call(PeopleService.method.confirmEnd, { person, handle: data.handle }), data.tokensWorkFor);
        const lines = [...held.lines, ...ended.lines];
        onDone(
          { complete: held.complete && ended.complete, lines, ...(ended.tell ? { tell: true } : {}) },
          ended.complete ? { held: true } : { again: { kind: 'end-all' }, held: true },
        );
      } catch (e) {
        const { lines } = unsureOutcome(refusalOf(e), 'the ending of the sign-ins and agents');
        const line = lines.join(' ');
        onDone(
          { complete: false, lines: [...held.lines, ...lines] },
          { again: { kind: 'end-all' }, next: { kind: 'end-all', after: blockedBut(line) }, held: true },
        );
      }
    });
  };

  return (
    <Dialog title={`Block ${about.name}?`} under={<Whom about={about} />} foot={foot} working={step.working} onClose={onClose}>
      {refused && (
        <RefusalNote
          refusal={refused}
          again={() => {
            setRefused(undefined);
            again();
          }}
        />
      )}
      {!refused && prepared.busy && <Waiting>Reading what would end…</Waiting>}
      {!refused && !prepared.busy && prepared.refusal && !alone && <RefusalNote refusal={prepared.refusal} again={again} />}
      {ready && (
        <>
          {prepared.refusal && (
            <RefusalNote
              refusal={prepared.refusal}
              again={again}
              title={prepared.refusal.reason === Reason.NOT_ALLOWED ? 'You may not end what is open' : 'It is not known what is open'}
              text="You can block all the same. The block refuses the next sign-in and the next renewal, and ends nothing by itself."
            />
          )}
          <Effect>
            <Row term="Ends at once" field="ends">
              <strong>{data && !alone ? endsWords(data) : 'Nothing by itself'}</strong>
            </Row>
            <Row term="From now on">
              Nobody can sign in as <bdi>{about.name}</bdi>, with a passkey either
            </Row>
            <Row term="Stays">
              The passkeys and the settings of <bdi>{about.name}</bdi>.
            </Row>
            {!nothing && (
              <Row term="Still works">
                <Tokens left={data?.tokensWorkFor} />
              </Row>
            )}
          </Effect>
          {data && !alone && <More data={data} all />}
          <label htmlFor={id}>Why? Other operators see this.</label>
          <input
            id={id}
            ref={input}
            type="text"
            autoComplete="off"
            maxLength={REASON_BYTES}
            value={reason}
            aria-invalid={fault !== undefined}
            aria-describedby={fault ? `${id}-fault` : undefined}
            onChange={(e) => {
              setReason(e.target.value);
              setFault(undefined);
            }}
          />
          {fault && (
            <p className="fault" id={`${id}-fault`} role="alert">
              {fault}
            </p>
          )}
        </>
      )}
      {step.working && <Waiting>Blocking, then ending…</Waiting>}
      <Buttons
        working={step.working}
        onClose={onClose}
        cancel={ready ? 'Cancel' : 'Close'}
        action={
          ready
            ? {
                label: (
                  <>
                    Block <bdi>{cut(about.name, 40)}</bdi>
                  </>
                ),
                danger: true,
                run: block,
              }
            : undefined
        }
      />
    </Dialog>
  );
}

function blockedBut(line: string): string {
  return `The block is set. ${line} You can end it here.`;
}

// ---- lifting a block ------------------------------------------------------------------------------------------------------

/** Whether both are the same block. The name of who set it is looked up each time, and says nothing here. */
function sameHold(a: Hold, b: Hold): boolean {
  const all = (h: Hold) => [`${h.heldAt?.seconds}.${h.heldAt?.nanos}`, h.reason, h.heldByNode, ...h.heldBy].join('\n');
  return all(a) === all(b);
}

/**
 * The block is read again when the question opens: the page can be old, and Release lifts whatever block is there then. It cannot name
 * the one that it means, so a block that is set while the question is open is lifted too. The question grows old for that reason, by
 * the clock of this computer alone: a clock that is wrong must not keep a block.
 */
function ReleaseQuestion({ ask, about, onClose, onDone, onLook }: Question<Extract<Ask, { kind: 'release' }>>) {
  const { call, now } = useConsole();
  const { prepared, step, again } = usePrepared(
    useCallback(
      async (signal: AbortSignal) => {
        const { person } = await call(PeopleService.method.getPerson, { person: about.account }, signal);
        return { person, readAt: Date.now() };
      },
      [call, about.account],
    ),
  );
  const { person, readAt = 0 } = prepared.data ?? {};
  const none = person?.blocked === Blocked.NO;
  const old = !prepared.busy && !prepared.refusal && !none && !step.working && now.getTime() - readAt > OLD_MS;
  const other = !none && ask.shown !== undefined && person?.hold !== undefined && !sameHold(ask.shown, person.hold);
  const ready = !prepared.busy && !prepared.refusal && person !== undefined && !none && !old;
  // What stands on the page is not true any more.
  const close = none || other ? onLook : onClose;
  const release = () => {
    // The computer slept, and the page does not know yet that the question is old.
    if (Date.now() - readAt > OLD_MS) return again();
    step.run(async () => {
      try {
        onDone(releasedOutcome(await call(PeopleService.method.release, { person: about.account })), { held: false });
      } catch (e) {
        onDone(unsureOutcome(refusalOf(e), 'the lifting of the block'));
      }
    });
  };
  return (
    <Dialog title="Lift the block?" under={<Whom about={about} />} working={step.working} onClose={close}>
      <Prepared prepared={prepared} again={again} waiting="Reading the block…">
        {() =>
          none ? (
            <p>There is no block any more, so there is nothing to lift.</p>
          ) : (
            <>
              {other && (
                <p className="note" data-note="changed">
                  <strong>This is not the block that the page showed.</strong> It was set after the page was read. Read it before you lift it.
                </p>
              )}
              <p>{person?.blocked === Blocked.YES ? <HoldLine hold={person.hold} /> : 'It is not known whether there is a block now.'}</p>
              <Effect>
                <Row term="From now on">
                  Whoever has a passkey of <bdi>{about.name}</bdi>, or can sign in at the identity provider as <bdi>{about.name}</bdi>, can sign in again
                </Row>
                <Row term="Stays">What has ended stays ended</Row>
              </Effect>
              <p>Was a passkey on a stolen device? Remove it first.</p>
              {old && (
                <div className="note stale" data-state="stale" role="status">
                  <p>
                    <strong>This question was open for more than 5 minutes.</strong> There can be another block by now: read it again before you lift it.
                  </p>
                  <button type="button" onClick={again}>
                    Read again
                  </button>
                </div>
              )}
            </>
          )
        }
      </Prepared>
      {step.working && <Waiting>Lifting the block…</Waiting>}
      <Buttons
        working={step.working}
        onClose={close}
        cancel={ready || old ? 'Cancel' : 'Close'}
        action={ready ? { label: 'Lift the block', danger: false, run: release } : undefined}
      />
    </Dialog>
  );
}

// ---- removing a passkey ---------------------------------------------------------------------------------------------------

function RemoveQuestion({ ask, about, onClose, onDone, onLook }: Question<Extract<Ask, { kind: 'remove-passkey' }>>) {
  const { call } = useConsole();
  const { prepared, step, again } = usePrepared(
    useCallback(
      (signal: AbortSignal) => call(PeopleService.method.prepareRemovePasskey, { person: about.account, passkey: ask.id }, signal),
      [call, about.account, ask.id],
    ),
  );
  const { data } = prepared;
  const ready = !prepared.busy && !prepared.refusal && data !== undefined;
  const remove = () =>
    step.run(async () => {
      if (!data) return;
      try {
        const outcome = removedOutcome(await call(PeopleService.method.confirmRemovePasskey, { person: about.account, handle: data.handle }));
        if (!outcome.complete) return onDone(outcome, { again: ask });
        onDone({ complete: true, lines: [...outcome.lines, 'Sign-ins that began with it go on. If it was stolen, end everything too.'] });
      } catch (e) {
        onDone(unsureOutcome(refusalOf(e), 'the removal of the passkey'));
      }
    });
  return (
    <Dialog title="Remove this passkey?" under={<Whom about={about} />} working={step.working} onClose={onClose}>
      <Prepared prepared={prepared} again={prepared.refusal?.reason === Reason.GONE ? onLook : again} waiting="Reading the passkey…">
        {(d) => (
          <>
            <Effect>
              <Row term="Ends at once">
                <strong>{d.passkey ? kindWords(d.passkey.kind) : 'The passkey'}. Nobody can sign in with it again, and it cannot be taken back</strong>
              </Row>
              <Row term="Stays">{capital(count(d.passkeysStay, 'other passkey'))}</Row>
              <Row term="Still works">Sign-ins and agents go on, also those that began with this passkey</Row>
            </Effect>
            {d.passkey && <PasskeyFacts passkey={d.passkey} />}
          </>
        )}
      </Prepared>
      {step.working && <Waiting>Removing…</Waiting>}
      <Buttons
        working={step.working}
        onClose={onClose}
        cancel={ready ? 'Cancel' : 'Close'}
        action={ready ? { label: 'Remove this passkey', danger: true, run: remove } : undefined}
      />
    </Dialog>
  );
}
