import type { Timestamp } from '@bufbuild/protobuf/wkt';
import { type MouseEvent, type ReactNode, type RefObject, useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import type { Refusal } from './api.ts';
import { useConsole } from './console.ts';
import { host } from './host.ts';
import { type Reading, refusalOf, useStep } from './reading.ts';
import { type State, sayingOf } from './reasons.ts';
import { cut, plain } from './text.ts';
import { clock, dateOf, moment, sentence } from './time.ts';

/** Text from people or other systems. A long one is cut, and a button beside it shows the rest. */
export function Value({ text, max = 120, where = 'end', code = false }: { text: string; max?: number; where?: 'end' | 'middle'; code?: boolean }) {
  const [whole, setWhole] = useState(false);
  const full = plain(text);
  const short = cut(full, max, where);
  const shown = <bdi>{whole ? full : short}</bdi>;
  return (
    <>
      {code ? <code>{shown}</code> : shown}
      {short !== full && (
        <>
          {' '}
          <button type="button" className="quiet" aria-expanded={whole} onClick={() => setWhole(!whole)}>
            {whole ? 'Show less' : 'Show all'}
          </button>
        </>
      )}
    </>
  );
}

/** A time in words, with the exact one for machines. Absent is "not known", unless the page knows better. */
export function When({ at, as = 'moment', absent = 'not known' }: { at: Timestamp | undefined; as?: 'moment' | 'sentence' | 'clock'; absent?: string }) {
  const { now } = useConsole();
  const date = dateOf(at);
  if (!date) return absent;
  const words = as === 'clock' ? clock(date) : as === 'sentence' ? sentence(date, now) : moment(date, now);
  return <time dateTime={date.toISOString()}>{words}</time>;
}

/** A link inside the bundle. */
export function Link(props: { to: string; current?: boolean; followed?: (() => void) | undefined; children: ReactNode }) {
  const { to, children } = props;
  const { go } = useConsole();
  const follow = (e: MouseEvent) => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    props.followed?.();
    go(to);
  };
  return (
    <a href={host.base + to} onClick={follow} aria-current={props.current ? 'page' : undefined}>
      {children}
    </a>
  );
}

const STATE_WORD: Record<State, string> = {
  ok: '',
  waiting: 'Waiting',
  operator: 'Needs an operator',
  failed: 'Failed',
  unknown: 'Unknown',
  stale: 'Old',
};

export function StateBadge({ state, word = STATE_WORD[state] }: { state: State; word?: string }) {
  return word ? <span className={`badge ${state}`}>{word}</span> : null;
}

/** What a refusal means and how to go on. */
export function RefusalNote({ refusal, again, title, text }: { refusal: Refusal; again?: (() => void) | undefined; title?: string; text?: string }) {
  const { signIn } = useConsole();
  return <RefusalBox refusal={refusal} again={again} title={title} text={text} signIn={signIn} />;
}

export function RefusalBox(props: {
  refusal: Refusal;
  again?: (() => void) | undefined;
  signIn: (again: boolean) => Promise<void>;
  title?: string | undefined;
  text?: string | undefined;
}) {
  const [next, setNext] = useState<Refusal>();
  const { working, run } = useStep();
  const refusal = next ?? props.refusal;
  const said = sayingOf(refusal);
  const waiting = useWait(refusal);
  const { again } = props;
  const start = (renew: boolean) => run(() => props.signIn(renew).catch((e: unknown) => setNext(refusalOf(e))));
  let button: ReactNode = null;
  if (said.way === 'load')
    button = (
      <button type="button" onClick={() => location.reload()}>
        Load the page again
      </button>
    );
  else if (said.way === 'sign-in' || said.way === 'sign-in-again') {
    button = (
      <button type="button" aria-disabled={working} onClick={() => start(said.way === 'sign-in-again')}>
        {said.way === 'sign-in' ? 'Sign in' : 'Sign in again'}
      </button>
    );
  } else if (said.way === 'again' && again) {
    button = (
      <button type="button" aria-disabled={waiting} onClick={() => !waiting && again()}>
        {said.state === 'stale' ? 'Read again' : 'Try again'}
      </button>
    );
  }
  return (
    <div className={`note ${said.state}`} data-state={said.state} role="alert">
      <p>
        {said.state === 'operator' && said.way !== 'none' ? <StateBadge state="operator" word="Needs you" /> : <StateBadge state={said.state} />}{' '}
        <strong>{next ? said.title : (props.title ?? said.title)}.</strong> {next ? said.text : (props.text ?? said.text)}
      </p>
      {said.trace && refusal.requestId && (
        <p className="help">
          Id of the request: <Value text={refusal.requestId} max={64} code />
        </p>
      )}
      {button}
    </div>
  );
}

function useWait(refusal: Refusal): boolean {
  const [over, setOver] = useState<Refusal>();
  useEffect(() => {
    const timer = setTimeout(() => setOver(refusal), refusal.wait * 1000);
    return () => clearTimeout(timer);
  }, [refusal]);
  return refusal.wait > 0 && over !== refusal;
}

/** After this time a reading is called old. The numbered list of the sign-ins works for about as long. */
export const OLD_MS = 5 * 60_000;

/** Readings of one page that are this close together have one age, which the head of the page says. */
const SAME_MS = 60_000;

/**
 * One part of a page: a box with a heading, and one of the six states under it. A part that could not be read says so, and never
 * looks like an empty one. It says how old it is when the head of the page does not say it for it.
 */
export function Part<T extends { asOf?: Timestamp }>(props: {
  id: string;
  title: ReactNode;
  reading: Reading<T>;
  /** When the head of the page was read. */
  pageAt: Timestamp | undefined;
  count?: ReactNode;
  hint?: ReactNode;
  children: (data: T) => ReactNode;
}) {
  const { reading, count, hint } = props;
  const { now } = useConsole();
  const heading = useRef<HTMLHeadingElement>(null);
  const box = useRef<HTMLElement>(null);
  useKeepFocus(box, heading, reading.data);
  const state = stateOf(reading, now);
  const [own, page] = [dateOf(reading.data?.asOf), dateOf(props.pageAt)];
  const apart = !own || !page || Math.abs(own.getTime() - page.getTime()) > SAME_MS;
  return (
    <section ref={box} className="box" aria-labelledby={props.id} data-part={props.id} data-state={state} aria-busy={reading.busy}>
      <div className="box-head">
        <h2 id={props.id} ref={heading} tabIndex={-1}>
          {props.title}
        </h2>
        {count !== undefined && <span className="count">{count}</span>}
        {hint && <span className="help">{hint}</span>}
      </div>
      <div className="box-body">
        <PartBody reading={reading} age={apart || reading.refusal !== undefined || state === 'stale'}>
          {props.children}
        </PartBody>
      </div>
    </section>
  );
}

function isOld(reading: Reading<{ asOf?: Timestamp }>, now: Date): boolean {
  const at = dateOf(reading.data?.asOf);
  return at !== undefined && now.getTime() - at.getTime() > OLD_MS;
}

export function stateOf(reading: Reading<{ asOf?: Timestamp }>, now: Date): State {
  if (reading.data) return reading.refusal || isOld(reading, now) ? 'stale' : 'ok';
  return reading.busy || !reading.refusal ? 'waiting' : sayingOf(reading.refusal).state;
}

export function PartBody<T extends { asOf?: Timestamp }>(props: { reading: Reading<T>; age: boolean; children: (data: T) => ReactNode }) {
  const { reading, children, age } = props;
  const { data, refusal, busy, again } = reading;
  if (!data) {
    if (busy || !refusal) return <Waiting>Reading…</Waiting>;
    return <RefusalNote refusal={refusal} again={again} />;
  }
  return (
    <>
      {refusal && !busy && <RefusalNote refusal={refusal} again={again} title="This could not be read again" text="What you see here is from before." />}
      {children(data)}
      {age && <AsOf reading={reading} />}
    </>
  );
}

/** How old a reading is, and the button that reads it again. */
export function AsOf({ reading, what = 'As of' }: { reading: Reading<{ asOf?: Timestamp }>; what?: string }) {
  const { now } = useConsole();
  const { data, refusal, busy, again } = reading;
  return (
    <p className="help asof">
      {!refusal && !busy && isOld(reading, now) && (
        <>
          <StateBadge state="stale" />{' '}
        </>
      )}
      {busy ? (
        <span role="status">Reading again…</span>
      ) : (
        <>
          {what} <When at={data?.asOf} absent="a time that is not known" />.{' '}
          <button type="button" className="quiet" onClick={again}>
            Read again
          </button>
        </>
      )}
    </p>
  );
}

export function Waiting({ children }: { children: ReactNode }) {
  return (
    <p className="help" role="status">
      {children}
    </p>
  );
}

/** When the thing that had the focus is gone after a new reading, the focus goes to the heading of its part and not to nowhere. */
export function useKeepFocus(box: RefObject<HTMLElement | null>, heading: RefObject<HTMLElement | null>, data: unknown) {
  const had = useRef(false);
  useEffect(() => {
    const inside = (e: FocusEvent) => {
      had.current = box.current?.contains(e.target as Node) ?? false;
    };
    document.addEventListener('focusin', inside);
    return () => document.removeEventListener('focusin', inside);
  }, [box]);
  // biome-ignore lint/correctness/useExhaustiveDependencies: it looks after each new reading
  useLayoutEffect(() => {
    if (had.current && document.activeElement === document.body) heading.current?.focus();
  }, [data]);
}

/**
 * A question over the dimmed page, and over the whole of a narrow screen. The browser keeps the focus inside, Escape is "Cancel", and the focus begins on the heading and
 * never on a button. While a step works the question stays: what it does cannot be taken back by closing it.
 */
export function Dialog(props: { title: string; under?: ReactNode; foot?: ReactNode; working: boolean; onClose: () => void; children: ReactNode }) {
  const box = useRef<HTMLDialogElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const id = useId();
  const { working, onClose } = props;
  const gone = useRef(false);
  useLayoutEffect(() => {
    gone.current = false;
    const dialog = box.current;
    const opener = document.activeElement;
    dialog?.showModal();
    heading.current?.focus();
    return () => {
      gone.current = true;
      dialog?.close();
      // A question that came back after a sign-in has no button that opened it.
      if (opener instanceof HTMLElement && opener !== document.body && opener.isConnected) opener.focus();
      else document.querySelector<HTMLElement>('main h1')?.focus({ preventScroll: true });
    };
  }, []);
  // A button that had the focus and is gone leaves it nowhere: back to the heading.
  useLayoutEffect(() => {
    if (document.activeElement === document.body) heading.current?.focus();
  });
  const closed = () => {
    if (gone.current) return;
    // The browser closes a dialog at a second Escape whatever the page says.
    if (working) box.current?.showModal();
    else onClose();
  };
  return (
    <dialog
      ref={box}
      className="question"
      aria-labelledby={id}
      onCancel={(e) => {
        e.preventDefault();
        if (!working) onClose();
      }}
      onClose={closed}
    >
      <div className="box">
        <h1 id={id} ref={heading} tabIndex={-1}>
          {props.title}
        </h1>
        {props.under}
        {props.children}
        {props.foot && <p className="foot">{props.foot}</p>}
      </div>
    </dialog>
  );
}
