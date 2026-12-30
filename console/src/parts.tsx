import type { Timestamp } from '@bufbuild/protobuf/wkt';
import { type MouseEvent, type ReactNode, type RefObject, useEffect, useId, useLayoutEffect, useRef, useState, useSyncExternalStore } from 'react';
import type { Refusal } from './api.ts';
import { useConsole } from './console.ts';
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
export function Link({ to, children }: { to: string; children: ReactNode }) {
  const { go } = useConsole();
  const follow = (e: MouseEvent) => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    go(to);
  };
  return (
    <a href={to} onClick={follow}>
      {children}
    </a>
  );
}

// The width at which style.css puts things under each other.
const narrow = matchMedia('(max-width: 599px)');
const onNarrow = (changed: () => void) => {
  narrow.addEventListener('change', changed);
  return () => narrow.removeEventListener('change', changed);
};

/**
 * One thing that can be ended or removed. The button is beside the title where there is room for it. On a narrow screen it comes
 * after the details, so that they are read before it is pressed. The order in the document is what is seen, at both widths: for the
 * keyboard, and for whoever has the page read out. The keys let a button that moves keep the focus.
 */
export function ActionCard({ title, action, children }: { title: ReactNode; action: ReactNode; children: ReactNode }) {
  const under = useSyncExternalStore(onNarrow, () => narrow.matches);
  const parts = [
    <h3 key="title">{title}</h3>,
    <div key="details" className="details">
      {children}
    </div>,
  ];
  if (action) {
    const button = (
      <div key="action" className="action">
        {action}
      </div>
    );
    parts.splice(under ? 2 : 1, 0, button);
  }
  return <li className="card acts">{parts}</li>;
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

/**
 * One part of a page: a heading, and one of the six states under it. A part that could not be read says so, and never looks like an
 * empty one.
 */
export function Part<T extends { asOf?: Timestamp }>(props: { id: string; title: ReactNode; reading: Reading<T>; children: (data: T) => ReactNode }) {
  const { reading } = props;
  const heading = useRef<HTMLHeadingElement>(null);
  const box = useRef<HTMLElement>(null);
  useKeepFocus(box, heading, reading.data);
  return (
    <section ref={box} aria-labelledby={props.id} data-part={props.id} data-state={stateOf(reading, useConsole().now)} aria-busy={reading.busy}>
      <h2 id={props.id} ref={heading} tabIndex={-1}>
        {props.title}
      </h2>
      <PartBody reading={reading}>{props.children}</PartBody>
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

export function PartBody<T extends { asOf?: Timestamp }>({ reading, children }: { reading: Reading<T>; children: (data: T) => ReactNode }) {
  const { data, refusal, busy, again } = reading;
  if (!data) {
    if (busy || !refusal) return <Waiting>Reading…</Waiting>;
    return <RefusalNote refusal={refusal} again={again} />;
  }
  return (
    <>
      {refusal && !busy && <RefusalNote refusal={refusal} again={again} title="This could not be read again" text="What you see here is from before." />}
      {children(data)}
      <AsOf reading={reading} />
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
 * A question over the whole page. The browser keeps the focus inside, Escape is "Cancel", and the focus begins on the heading and
 * never on a button. While a step works the question stays: what it does cannot be taken back by closing it.
 */
export function Dialog(props: { title: string; under?: ReactNode; working: boolean; onClose: () => void; children: ReactNode }) {
  const { me } = useConsole();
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
      if (opener instanceof HTMLElement && opener.isConnected) opener.focus();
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
      aria-labelledby={id}
      onCancel={(e) => {
        e.preventDefault();
        if (!working) onClose();
      }}
      onClose={closed}
    >
      <div className="bar" aria-hidden="true">
        sluis {me.installation && <span>{cut(plain(me.installation), 60)}</span>}
      </div>
      <div className="box">
        <h1 id={id} ref={heading} tabIndex={-1}>
          {props.title}
        </h1>
        {props.under}
        {props.children}
      </div>
    </dialog>
  );
}
