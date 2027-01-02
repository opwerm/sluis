import type { Timestamp } from '@bufbuild/protobuf/wkt';
import { type RefObject, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { type Ask, Asked, questionOf } from './actions.tsx';
import { useConsole } from './console.ts';
import { HoldLine } from './facts.tsx';
import {
  type Agent,
  Blocked,
  type ListLogoutsResponse,
  type ListPasskeysResponse,
  type ListSignInsResponse,
  type Logout,
  type Passkey,
  PeopleService,
  type Person,
  type SignIn,
  Told,
} from './gen/sluis/console/v2alpha1/console_pb.js';
import { Gate, Icon } from './icons.tsx';
import type { Outcome } from './outcome.ts';
import { AsOf, Link, Part, RefusalNote, stateOf, useKeepFocus, Value, When } from './parts.tsx';
import { type Reading, useReading } from './reading.ts';
import { sayingOf } from './reasons.ts';
import { called, capital, count, plain, program } from './text.ts';
import { dateOf, moment } from './time.ts';
import { directory, kindWords, logoutRows, programWords, proofWords } from './words.ts';

type Shown = Outcome & { again?: Ask | undefined };

/** Goes to a part of the page. Not by an address after the `#`: that part of the address names the person. */
function toPart(id: string) {
  const heading = document.getElementById(id);
  heading?.focus({ preventScroll: true });
  heading?.scrollIntoView();
}

/** One person. Each part is read by a call of its own, so one that fails takes nothing else away. */
export function PersonPage({ account, back, takeResume }: { account: string; back: string; takeResume: (account: string) => string | undefined }) {
  const { call, me, asking } = useConsole();
  const person = useReading(useCallback((signal: AbortSignal) => call(PeopleService.method.getPerson, { person: account }, signal), [call, account]));
  const signIns = useReading(useCallback((signal: AbortSignal) => call(PeopleService.method.listSignIns, { person: account }, signal), [call, account]));
  const passkeys = useReading(useCallback((signal: AbortSignal) => call(PeopleService.method.listPasskeys, { person: account }, signal), [call, account]));
  const logouts = useReading(useCallback((signal: AbortSignal) => call(PeopleService.method.listLogouts, { person: account }, signal), [call, account]));

  const [ask, setAsk] = useState<Ask>();
  useLayoutEffect(() => {
    asking(ask && questionOf(ask));
    return () => asking(undefined);
  }, [ask, asking]);
  const [outcome, setOutcome] = useState<Shown & { before: unknown }>();
  const heading = useRef<HTMLHeadingElement>(null);
  const note = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    if (outcome) note.current?.focus();
  }, [outcome]);

  const all = [person, signIns, passkeys, logouts];
  const readAll = () => {
    for (const part of all) part.again();
  };
  // What an action has just changed, until the page has read it: the reading from before must not say the opposite.
  const [changed, setChanged] = useState<{ held: boolean; over: unknown }>();
  const done = (o: Outcome, more: { again?: Ask | undefined; next?: Ask | undefined; held?: boolean | undefined } = {}) => {
    setAsk(more.next);
    if (more.held !== undefined) setChanged({ held: more.held, over: person.data });
    setOutcome({ ...o, again: more.again, before: logouts.data });
    readAll();
  };

  const who: Person | undefined = person.data?.person;
  const name = called(who ?? { name: '', email: '', account });
  const unread = changed !== undefined && changed.over === person.data;
  const blocked = unread ? changed.held : who?.blocked === Blocked.YES;
  const known = unread || (who !== undefined && who.blocked !== Blocked.UNSPECIFIED);
  const you = who?.you ?? me.accounts.includes(account);
  const about = { account, name, you, blocked };
  // Only a whole and new answer says that nothing is open.
  const open = signIns.data;
  const quiet =
    open !== undefined && !signIns.refusal && open.signIns.length + open.agents.length === 0 && !open.moreSignIns && !open.moreAgents && !open.unreadable;

  const refusal = person.refusal;
  // One answer for everything: "you may not" and "there is no such person" look the same, so there is no page to show.
  const nothing = refusal !== undefined && all.every((r) => !r.data && r.refusal?.reason === refusal.reason && sayingOf(r.refusal).way !== 'again');

  // The question that was open before a sign-in, once the page is read. A numbered row is only shown: numbers can have moved.
  const [resume, setResume] = useState(() => takeResume(account));
  const [returned, setReturned] = useState(false);
  const reading = person.busy || signIns.busy || passkeys.busy;
  // biome-ignore lint/correctness/useExhaustiveDependencies: it runs once, when what it needs is read
  useEffect(() => {
    if (!resume || reading) return;
    setResume(undefined);
    if (nothing) return;
    if (resume === 'end-all') setAsk({ kind: 'end-all' });
    else if (resume === 'block' && !you && !blocked) setAsk({ kind: 'block' });
    else if (resume === 'release' && !you && blocked) setAsk({ kind: 'release', shown: who?.hold });
    else if (resume.startsWith('remove-passkey:')) {
      const id = resume.slice('remove-passkey:'.length);
      if (!you && passkeys.data?.passkeys.some((k) => k.id === id)) setAsk({ kind: 'remove-passkey', id });
    } else if (resume.startsWith('end-')) {
      setReturned(true);
      const button = document.querySelector<HTMLElement>(`[data-row="${CSS.escape(resume)}"] button`);
      button?.focus();
      button?.scrollIntoView({ block: 'center' });
    }
  }, [resume, reading]);

  const pageAt = person.data?.asOf;
  const toldCount = logouts.data && !logouts.refusal ? logoutRows(logouts.data.logouts).length : undefined;
  const told = (
    <Part
      key="told"
      id="told"
      title="Programs told"
      reading={logouts}
      pageAt={pageAt}
      hint="what ended in the last 24 hours, and if each program knows it"
      count={toldCount}
    >
      {(d) => <Logouts list={d} name={name} />}
    </Part>
  );
  const signInCount = open && !signIns.refusal && !open.moreSignIns && !open.unreadable ? open.signIns.length : undefined;
  const agentCount = open && !signIns.refusal && !open.moreAgents && !open.unreadable ? open.agents.length : undefined;
  const passkeyCount = passkeys.data && !passkeys.refusal ? passkeys.data.passkeys.length : undefined;
  return (
    <main className="wide" id="main">
      {outcome && (outcome.lines.length > 0 || outcome.again) && (
        <div ref={note} tabIndex={-1} role="status" className={`note ${outcome.complete ? 'done' : ''}`} data-note="outcome">
          {outcome.lines.map((line) => (
            <p key={line}>{line}</p>
          ))}
          {outcome.tell && <WereTold reading={logouts} before={outcome.before} name={name} />}
          {outcome.again && (
            <button type="button" onClick={() => setAsk(outcome.again)}>
              See what is left and end it
            </button>
          )}
        </div>
      )}
      {returned && (
        <div className="note" role="status" data-note="returned">
          <p>You signed in again. The page was read anew: check that this is the row you meant, then press its button.</p>
        </div>
      )}
      <nav aria-label="Back">
        <Link to={back}>All people</Link>
      </nav>
      {/* Whether somebody is blocked is never said in the line of the name: a name can say it too. */}
      <div className="head">
        <div className="title">
          <h1 ref={heading} tabIndex={-1} aria-describedby={blocked ? 'state' : undefined}>
            <bdi>{name}</bdi>
          </h1>
          {blocked && (
            <span id="state" className="badge held">
              Blocked
            </span>
          )}
        </div>
        {!nothing && person.data && <AsOf reading={{ ...person, again: readAll }} />}
      </div>
      {nothing ? (
        <RefusalNote refusal={refusal} again={readAll} />
      ) : (
        <>
          <Who reading={person} account={account} heading={heading} />
          <State name={name} you={you} blocked={blocked} known={known} unread={unread} hold={who?.hold} open={signIns} quiet={quiet} onAsk={setAsk} />
          <ul className="jump" aria-label="On this page">
            {(
              [
                ['sign-ins', 'Sign-ins', signInCount],
                ['agents', 'Agents', agentCount],
                ['passkeys', 'Passkeys', passkeyCount],
                ['told', 'Programs told', toldCount],
              ] as const
            ).map(([id, label, n]) => (
              <li key={id}>
                <button type="button" className="quiet" onClick={() => toPart(id)}>
                  {label}
                  {n !== undefined && <span> {n}</span>}
                </button>
              </li>
            ))}
          </ul>
          {blocked && told}
          <Part id="sign-ins" title="Sign-ins" reading={signIns} pageAt={pageAt} count={signInCount} hint="ending one signs the person out of its programs">
            {(d) => <SignIns list={d} onAsk={setAsk} />}
          </Part>
          <Part id="agents" title="Agents" reading={signIns} pageAt={pageAt} count={agentCount} hint="an agent goes on when a sign-in ends">
            {(d) => <Agents list={d} name={name} onAsk={setAsk} />}
          </Part>
          <Part id="passkeys" title="Passkeys" reading={passkeys} pageAt={pageAt} count={passkeyCount}>
            {(d) => <Passkeys list={d} you={you} onAsk={setAsk} />}
          </Part>
          {!blocked && told}
        </>
      )}
      {ask && (
        <Asked
          key={JSON.stringify([ask.kind, 'number' in ask ? ask.number : 0])}
          ask={ask}
          about={about}
          onClose={() => setAsk(undefined)}
          onDone={done}
          onLook={() => {
            setAsk(undefined);
            readAll();
          }}
        />
      )}
    </main>
  );
}

/** The address and the account, with where they are from. The account is always there: a person can choose the name. */
function Who(props: { reading: Reading<{ person?: Person | undefined; asOf?: Timestamp }>; account: string; heading: RefObject<HTMLElement | null> }) {
  const { reading, account } = props;
  const { now } = useConsole();
  const box = useRef<HTMLDivElement>(null);
  useKeepFocus(box, props.heading, reading.data);
  const p = reading.data?.person;
  const from = directory(account);
  return (
    <div ref={box} className="who" data-part="person" data-state={p ? stateOf(reading, now) : reading.busy ? 'waiting' : 'unknown'}>
      <dl className="facts">
        {p && plain(p.email) && (
          <div>
            <dt>Address</dt>
            <dd>
              <Value text={p.email} max={80} where="middle" />
            </dd>
          </div>
        )}
        <div>
          <dt>Account</dt>
          <dd>
            <Value text={account} max={80} where="middle" code />
          </dd>
        </div>
        {from && (
          <div>
            <dt>From</dt>
            <dd>the directory {from}</dd>
          </div>
        )}
      </dl>
      {p && !p.seenAt && !p.name && !p.email && (
        <p>
          sluis has no name to show here: it keeps none of this person yet, or it cannot read it. A name that it does not keep yet comes with the next sign-in
          at the identity provider.
        </p>
      )}
      {p?.seenAt && (
        <p className="help">
          Name and address as the identity provider gave them at the last sign-in there, <When at={p.seenAt} />.
        </p>
      )}
      {p && stateOf(reading, now) === 'stale' && <AsOf reading={reading} what="Blocked or not, as of" />}
      {!p && reading.busy && <p role="status">Reading…</p>}
      {reading.refusal && !reading.busy && (
        <RefusalNote
          refusal={reading.refusal}
          again={reading.again}
          {...(p ? { title: 'This could not be read again', text: 'The name and the block that you see here are from before.' } : {})}
        />
      )}
    </div>
  );
}

/** Whether the person can sign in, in words, with what is open and the two actions. */
function State(props: {
  name: string;
  you: boolean;
  blocked: boolean;
  known: boolean;
  unread: boolean;
  hold: Person['hold'];
  open: Reading<ListSignInsResponse>;
  quiet: boolean;
  onAsk: (a: Ask) => void;
}) {
  const { name, you, blocked, known, onAsk } = props;
  const said = <bdi>{name}</bdi>;
  return (
    <section className={`strip ${blocked ? 'shut' : ''}`} aria-label="State" data-strip>
      {blocked || known ? <Gate open={!blocked} /> : <Icon name="alert" />}
      <div>
        <h2>{blocked ? <>{said} is blocked.</> : known ? <>{said} can sign in.</> : <>It is not known whether {said} is blocked.</>}</h2>
        {blocked ? (
          <>
            <p>{props.unread ? 'Blocked since a moment ago.' : <HoldLine hold={props.hold} />}</p>
            <p>Was a passkey on a stolen device? Remove it before you lift the block.</p>
          </>
        ) : (
          <p>{openSentence(props.open)}</p>
        )}
        {you && (
          <p>
            This is you. You can end everything of yours, and this can end your sign-in at this console too. Nobody blocks themselves or removes a passkey of
            their own here: ask another operator.
          </p>
        )}
      </div>
      <div className="actions">
        {blocked ? (
          <>
            <button type="button" onClick={() => toPart('passkeys')}>
              <span>
                See the passkeys of <bdi>{name}</bdi>
              </span>
            </button>
            {!props.quiet && (
              <button type="button" onClick={() => onAsk({ kind: 'end-all' })}>
                End everything that is still open
              </button>
            )}
            <button type="button" onClick={() => onAsk({ kind: 'release', shown: props.unread ? undefined : props.hold })}>
              Lift the block
            </button>
          </>
        ) : (
          <>
            <button type="button" onClick={() => onAsk({ kind: 'end-all' })}>
              End everything
            </button>
            {!you && (
              <button type="button" className="danger" onClick={() => onAsk({ kind: 'block' })}>
                Block
                <span className="hidden">
                  {' '}
                  <bdi>{name}</bdi>
                </span>
              </button>
            )}
          </>
        )}
      </div>
    </section>
  );
}

/** What is open, said only from an answer that is there and new. */
function openSentence({ data, refusal, busy }: Reading<ListSignInsResponse>): string {
  if (!data) return busy || !refusal ? 'Reading what is open…' : 'It is not known what is open.';
  if (refusal) return 'It is not known what is open now.';
  const least = data.moreSignIns || data.moreAgents || data.unreadable ? 'At least ' : '';
  const [s, a] = [data.signIns.length, data.agents.length];
  if (s + a === 0) return least ? 'It is not known what is open.' : 'Nothing is open.';
  const signIns = s === 0 ? 'no sign-in is open' : `${count(s, 'sign-in')} ${s === 1 ? 'is' : 'are'} open`;
  const agents = a === 0 ? 'no agent acts' : `${count(a, 'agent')} ${a === 1 ? 'acts' : 'act'}`;
  const words = `${signIns}, and ${agents} in that name.`;
  return least ? `${least}${words}` : capital(words);
}

function SignIns({ list, onAsk }: { list: ListSignInsResponse; onAsk: (a: Ask) => void }) {
  return (
    <>
      {list.signIns.length > 0 && (
        <ul className="rows">
          {list.signIns.map((s) => (
            <SignInRow key={s.number} signIn={s} onEnd={() => onAsk({ kind: 'end-sign-in', number: s.number, list: list.list })} />
          ))}
        </ul>
      )}
      {list.signIns.length === 0 && !list.moreSignIns && !list.unreadable && <p>No sign-ins.</p>}
      <Cut when={list.moreSignIns} what="sign-ins" />
      {list.morePrograms && (
        <p className="note" data-note="more">
          Not every program is listed here.
        </p>
      )}
      {list.unreadable && (
        <p className="note" data-note="unreadable">
          Some sign-ins could not be read and are not listed here. Somebody must look at sluis.
        </p>
      )}
    </>
  );
}

function SignInRow({ signIn: s, onEnd }: { signIn: SignIn; onEnd: () => void }) {
  const { now } = useConsole();
  const [started, proved] = [dateOf(s.startedAt), dateOf(s.provedAt)];
  const since = `since ${started ? moment(started, now) : 'a time that is not known'}`;
  return (
    <li data-row={`end-sign-in:${s.number}`}>
      <div>
        <h3>
          {capital(since)} {s.ended && <span className="badge operator">Ended, not finished</span>}
        </h3>
        <p className="sub">
          Proved with: {proofWords(s.proof)}
          {proved && started && proved.getTime() - started.getTime() > 60_000 && (
            <>
              , <When at={s.provedAt} />
            </>
          )}
        </p>
      </div>
      <div>
        <p>
          Programs: <bdi>{programWords(s)}</bdi>
        </p>
      </div>
      <div className="times">
        {s.ended ? (
          <p>
            This sign-in has ended, but {count(s.sessions, 'session of a program', 'sessions of programs')}{' '}
            {s.sessions === 1 ? 'is left. It renews no more. End it too.' : 'are left. They renew no more. End them too.'}
          </p>
        ) : (
          <p>
            Ends by itself <When at={s.endsAt} absent="at a time that is not known" />
          </p>
        )}
      </div>
      <div className="act">
        <button type="button" onClick={onEnd}>
          {s.ended ? 'End what is left' : 'End sign-in'}
          <span className="hidden"> {since}</span>
        </button>
      </div>
    </li>
  );
}

function Cut({ when, what }: { when: boolean; what: string }) {
  if (!when) return null;
  return (
    <p className="note" data-note="more">
      Not every one is listed here. "End everything" ends the {what} that are not listed too, and can take more than one round.
    </p>
  );
}

function Agents({ list, name, onAsk }: { list: ListSignInsResponse; name: string; onAsk: (a: Ask) => void }) {
  if (list.agents.length === 0 && !list.moreAgents) return <p>No agents.</p>;
  return (
    <>
      <p className="help">
        An agent is a program that <bdi>{name}</bdi> allowed to act for them.
      </p>
      <ul className="rows">
        {list.agents.map((a) => (
          <AgentRow key={a.number} agent={a} onEnd={() => onAsk({ kind: 'end-agent', number: a.number, list: list.list })} />
        ))}
      </ul>
      <Cut when={list.moreAgents} what="agents" />
    </>
  );
}

function AgentRow({ agent: a, onEnd }: { agent: Agent; onEnd: () => void }) {
  return (
    <li data-row={`end-agent:${a.number}`}>
      <div>
        <h3>
          <bdi>{program(a.program)}</bdi>
        </h3>
        <p className="sub">
          in <bdi>{program(a.service)}</bdi>
        </p>
        {a.program && plain(a.program.name) && (
          <p className="sub">
            Id <Value text={a.program.client} max={60} where="middle" code />
          </p>
        )}
      </div>
      <div>
        <p>
          May{' '}
          {a.may.length === 0
            ? 'do what is not known'
            : a.may.map((p, i) => {
                const text = <Value text={plain(p.text) || p.scope} max={100} />;
                return (
                  // biome-ignore lint/suspicious/noArrayIndexKey: the list of one answer does not change
                  <span key={i}>
                    {i > 0 && ', '}
                    {p.changes ? <span className="changes">{text} (changes something)</span> : text}
                  </span>
                );
              })}
        </p>
      </div>
      <div className="times">
        <p>
          Allowed <When at={a.allowedAt} />, renewed <When at={a.renewedAt} />
        </p>
        <p>
          Ends by itself <When at={a.endsAt} absent="at a time that is not known" />
        </p>
      </div>
      <div className="act">
        <button type="button" onClick={onEnd}>
          End agent
          <span className="hidden"> {program(a.program)}</span>
        </button>
      </div>
    </li>
  );
}

function Passkeys({ list, you, onAsk }: { list: ListPasskeysResponse; you: boolean; onAsk: (a: Ask) => void }) {
  if (list.passkeys.length === 0) return <p>No passkeys.</p>;
  return (
    <ul className="rows">
      {list.passkeys.map((k) => (
        <PasskeyRow key={k.id} passkey={k} onRemove={you ? undefined : () => onAsk({ kind: 'remove-passkey', id: k.id })} />
      ))}
    </ul>
  );
}

function PasskeyRow({ passkey: k, onRemove }: { passkey: Passkey; onRemove: (() => void) | undefined }) {
  return (
    <li>
      <div>
        <h3>{kindWords(k.kind)}</h3>
        <p className="sub">
          Id <code>{plain(k.id).slice(0, 8)}</code>
        </p>
      </div>
      <div>
        <p>
          Added <When at={k.addedAt} />
        </p>
        {plain(k.model) && (
          <p className="sub">
            Model <Value text={k.model} max={40} code />, as the device says; nobody has checked it
          </p>
        )}
      </div>
      <div className="times">
        <p>
          Last used <When at={k.lastUsedAt} absent="never" />
        </p>
      </div>
      <div className="act">
        {onRemove && (
          <button type="button" onClick={onRemove}>
            Remove passkey
            <span className="hidden"> {plain(k.id).slice(0, 8)}</span>
          </button>
        )}
      </div>
    </li>
  );
}

const MORE_PROGRAMS = 'Not every program is listed here.';

/** What a result says of the programs: which were told and which were not, from a reading that is newer than the step. */
function WereTold({ reading, before, name }: { reading: Reading<ListLogoutsResponse>; before: unknown; name: string }) {
  const { data, refusal, busy } = reading;
  if (busy || (!refusal && data === before)) return <p>Reading what the programs were told…</p>;
  if (refusal || !data)
    return <p>It is not known which programs were told. A program that was not told can go on with a sign-in of its own: look at "Programs told".</p>;
  const named = (...told: Told[]) => [...new Set(data.logouts.filter((l) => told.includes(l.told)).map((l) => program(l.program)))].join(', ');
  const [yes, notYet, byHand] = [named(Told.YES), named(Told.NOT_YET), named(Told.GIVEN_UP, Told.NO_ADDRESS)];
  const other = [
    ...new Set(data.logouts.filter((l) => ![Told.YES, Told.NOT_YET, Told.GIVEN_UP, Told.NO_ADDRESS].includes(l.told)).map((l) => program(l.program))),
  ];
  return (
    <div data-told>
      {yes && (
        <p>
          Told: <bdi>{yes}</bdi>.
        </p>
      )}
      {notYet && (
        <p>
          <strong>
            Not reached yet: <bdi>{notYet}</bdi>
          </strong>
          ; sluis goes on trying.
        </p>
      )}
      {byHand && (
        <p>
          <strong>
            Not told: <bdi>{byHand}</bdi>
          </strong>
          . Sign <bdi>{name}</bdi> out there by hand.
        </p>
      )}
      {other.length > 0 && (
        <p>
          Not known whether told: <bdi>{other.join(', ')}</bdi>.
        </p>
      )}
      {data.more && <p>{MORE_PROGRAMS}</p>}
      <button type="button" className="quiet" onClick={() => toPart('told')}>
        See the programs told
      </button>
    </div>
  );
}

function Logouts({ list, name }: { list: ListLogoutsResponse; name: string }) {
  const rows = useMemo(() => logoutRows(list.logouts), [list]);
  if (rows.length === 0 && !list.more) return <p>Nothing to tell a program in the last 24 hours. An agent that ended and cannot be told is not listed here.</p>;
  return (
    <>
      <p className="help">Every program where a sign-in ended in the last 24 hours. An agent that ended and cannot be told is not listed here.</p>
      <ul className="rows told">
        {rows.map(({ logout: l, sessions, key }) => (
          <li key={key}>
            <h3>
              <bdi>{program(l.program)}</bdi> <ToldBadge told={l.told} />
            </h3>
            <p className="sub">
              <ToldLine logout={l} name={name} />
              {sessions > 1 && ` (${count(sessions, 'session')})`}
            </p>
          </li>
        ))}
      </ul>
      {list.more && (
        <p className="note" data-note="more">
          {MORE_PROGRAMS}
        </p>
      )}
    </>
  );
}

function ToldBadge({ told }: { told: Told }) {
  switch (told) {
    case Told.YES:
      return <span className="badge">Told</span>;
    case Told.NOT_YET:
      return <span className="badge waiting">Not reached yet</span>;
    case Told.GIVEN_UP:
      return <span className="badge operator">Not told</span>;
    case Told.NO_ADDRESS:
      return <span className="badge operator">Cannot be told</span>;
    default:
      return <span className="badge unknown">Not known</span>;
  }
}

function ToldLine({ logout, name }: { logout: Logout; name: string }) {
  switch (logout.told) {
    case Told.YES:
      return <When at={logout.decidedAt} absent="At a time that is not known" />;
    case Told.NOT_YET:
      return logout.nextAt ? (
        <>
          Next try <When at={logout.nextAt} as="clock" />
        </>
      ) : (
        'sluis goes on trying'
      );
    case Told.GIVEN_UP:
    case Told.NO_ADDRESS:
      return (
        <>
          Sign <bdi>{name}</bdi> out there by hand
        </>
      );
    default:
      return (
        <>
          <bdi>{name}</bdi> may still be signed in there
        </>
      );
  }
}
