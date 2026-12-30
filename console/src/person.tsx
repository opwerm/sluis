import type { Timestamp } from '@bufbuild/protobuf/wkt';
import { type RefObject, useCallback, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { type Ask, Asked } from './actions.tsx';
import { useConsole } from './console.ts';
import { AgentFacts, HoldLine, PasskeyFacts } from './facts.tsx';
import {
  Blocked,
  type ListLogoutsResponse,
  type ListPasskeysResponse,
  type ListSignInsResponse,
  type Logout,
  PeopleService,
  type Person,
  Told,
} from './gen/sluis/console/v2alpha1/console_pb.js';
import type { Outcome } from './outcome.ts';
import { ActionCard, AsOf, Link, Part, RefusalNote, stateOf, useKeepFocus, Value, When } from './parts.tsx';
import { useReading } from './reading.ts';
import { sayingOf } from './reasons.ts';
import { called, capital, count, plain, program } from './text.ts';
import { dateOf, moment } from './time.ts';
import { kindWords, logoutRows, programWords, proofWords } from './words.ts';

/** One person. Each part is read by a call of its own, so one that fails takes nothing else away. */
export function PersonPage({ account }: { account: string }) {
  const { call, me } = useConsole();
  const person = useReading(useCallback((signal: AbortSignal) => call(PeopleService.method.getPerson, { person: account }, signal), [call, account]));
  const signIns = useReading(useCallback((signal: AbortSignal) => call(PeopleService.method.listSignIns, { person: account }, signal), [call, account]));
  const passkeys = useReading(useCallback((signal: AbortSignal) => call(PeopleService.method.listPasskeys, { person: account }, signal), [call, account]));
  const logouts = useReading(useCallback((signal: AbortSignal) => call(PeopleService.method.listLogouts, { person: account }, signal), [call, account]));

  const [ask, setAsk] = useState<Ask>();
  const [outcome, setOutcome] = useState<(Outcome & { again?: Ask | undefined }) | undefined>();
  const heading = useRef<HTMLHeadingElement>(null);
  const note = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    if (outcome) note.current?.focus();
  }, [outcome]);

  const readAll = () => {
    for (const part of [person, signIns, passkeys, logouts]) part.again();
  };
  // What an action has just changed, until the page has read it: the reading from before must not say the opposite.
  const [changed, setChanged] = useState<{ held: boolean; over: unknown }>();
  const done = (o: Outcome, more: { again?: Ask | undefined; next?: Ask | undefined; held?: boolean | undefined } = {}) => {
    setAsk(more.next);
    if (more.held !== undefined) setChanged({ held: more.held, over: person.data });
    setOutcome({ ...o, again: more.again });
    readAll();
  };

  const who: Person | undefined = person.data?.person;
  const name = called(who ?? { name: '', email: '', account });
  const unread = changed !== undefined && changed.over === person.data;
  const blocked = unread ? changed.held : who?.blocked === Blocked.YES;
  const you = who?.you ?? me.accounts.includes(account);
  const about = { account, name, you, blocked };
  // Only a whole and new answer says that nothing is open.
  const open = signIns.data;
  const quiet =
    open !== undefined && !signIns.refusal && open.signIns.length + open.agents.length === 0 && !open.moreSignIns && !open.moreAgents && !open.unreadable;

  const all = [person, signIns, passkeys, logouts];
  const refusal = person.refusal;
  // One answer for everything: "you may not" and "there is no such person" look the same, so there is no page to show.
  const nothing = refusal !== undefined && all.every((r) => !r.data && r.refusal?.reason === refusal.reason && sayingOf(r.refusal).way !== 'again');

  const programs = <Programs key="told" reading={logouts} name={name} />;
  return (
    <main className="wide" id="main">
      {/* Whether somebody is blocked is never said in the line of the name: a name can say it too. */}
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
      <nav aria-label="Back">
        <Link to="/">All people</Link>
      </nav>
      {nothing ? (
        <RefusalNote refusal={refusal} again={readAll} />
      ) : (
        <>
          {(blocked || outcome) && (
            <div ref={note} tabIndex={-1} role="status" className={`note ${!blocked && outcome?.complete ? 'done' : ''}`} data-note="outcome">
              {blocked && <p>{unread ? 'Blocked since a moment ago.' : <HoldLine hold={who?.hold} />}</p>}
              {outcome?.lines.map((line) => (
                <p key={line}>{line}</p>
              ))}
              {outcome?.again && (
                <button type="button" onClick={() => setAsk(outcome.again)}>
                  See what is left and end it
                </button>
              )}
            </div>
          )}
          <Who reading={person} account={account} heading={heading} />
          {blocked ? (
            <>
              {programs}
              <Next
                name={name}
                onRelease={() => setAsk({ kind: 'release', shown: unread ? undefined : who?.hold })}
                onEndAll={quiet ? undefined : () => setAsk({ kind: 'end-all' })}
              />
            </>
          ) : (
            <Wrong about={about} known={who !== undefined && who.blocked !== Blocked.UNSPECIFIED} onAsk={setAsk} />
          )}
          <Part id="sign-ins" title="Sign-ins" reading={signIns}>
            {(d) => <SignIns list={d} onAsk={setAsk} />}
          </Part>
          <Part id="agents" title="Agents" reading={signIns}>
            {(d) => <Agents list={d} name={name} onAsk={setAsk} />}
          </Part>
          <Part id="passkeys" title="Passkeys" reading={passkeys}>
            {(d) => <Passkeys list={d} you={you} onAsk={setAsk} />}
          </Part>
          {!blocked && programs}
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
function Who(props: {
  reading: ReturnType<typeof useReading<{ person?: Person | undefined; asOf?: Timestamp }>>;
  account: string;
  heading: RefObject<HTMLElement | null>;
}) {
  const { reading, account } = props;
  const { now } = useConsole();
  const box = useRef<HTMLDivElement>(null);
  useKeepFocus(box, props.heading, reading.data);
  const p = reading.data?.person;
  return (
    <div ref={box} className="lead who" data-part="person" data-state={p ? stateOf(reading, now) : reading.busy ? 'waiting' : 'unknown'}>
      {p && plain(p.email) && (
        <p>
          <Value text={p.email} max={80} where="middle" />
        </p>
      )}
      <p>
        Account <Value text={account} max={80} where="middle" code />
      </p>
      {p && !p.seenAt && !p.name && !p.email && (
        <p>
          sluis has no name to show here: it keeps none of this person yet, or it cannot read it. A name that it does not keep yet comes with the next sign-in
          at the identity provider.
        </p>
      )}
      {p?.seenAt && (
        <p>
          Name and address as the identity provider gave them at the last sign-in there, <When at={p.seenAt} />.
        </p>
      )}
      {p && <AsOf reading={reading} what="Blocked or not, as of" />}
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

function Wrong({ about, known, onAsk }: { about: { name: string; you: boolean }; known: boolean; onAsk: (a: Ask) => void }) {
  const { name, you } = about;
  return (
    <section className="card" aria-labelledby="wrong">
      <h2 id="wrong">Something wrong?</h2>
      {you ? (
        <p>
          This is you. You can end everything of yours, and this can end your sign-in at this console too. Nobody blocks themselves or removes a passkey of
          their own here: ask another operator.
        </p>
      ) : (
        <p>
          Blocking ends every sign-in and every agent of <bdi>{name}</bdi> at once and lets nobody sign in as <bdi>{name}</bdi> until an operator lifts it. "End
          everything" ends the same, and signing in goes on working.
        </p>
      )}
      {!known && !you && <p>It is not known whether this person is blocked already.</p>}
      <div className="buttons">
        {!you && (
          <button type="button" className="danger" onClick={() => onAsk({ kind: 'block' })}>
            <span>
              Block <bdi>{name}</bdi>
            </span>
          </button>
        )}
        <button type="button" onClick={() => onAsk({ kind: 'end-all' })}>
          End everything
        </button>
      </div>
    </section>
  );
}

function Next({ name, onRelease, onEndAll }: { name: string; onRelease: () => void; onEndAll: (() => void) | undefined }) {
  const toPasskeys = () => {
    const heading = document.getElementById('passkeys');
    heading?.focus({ preventScroll: true });
    heading?.scrollIntoView();
  };
  return (
    <section aria-labelledby="next">
      <h2 id="next">Next</h2>
      <p>Was a passkey on the stolen device? Remove it before you lift the block.</p>
      <div className="stack">
        <button type="button" onClick={toPasskeys}>
          <span>
            See the passkeys of <bdi>{name}</bdi>
          </span>
        </button>
        {onEndAll && (
          <button type="button" onClick={onEndAll}>
            End everything that is still open
          </button>
        )}
        <button type="button" onClick={onRelease}>
          Lift the block
        </button>
      </div>
    </section>
  );
}

function SignIns({ list, onAsk }: { list: ListSignInsResponse; onAsk: (a: Ask) => void }) {
  const { now } = useConsole();
  return (
    <>
      {list.signIns.length > 0 && (
        <ul className="cards">
          {list.signIns.map((s) => {
            const [started, proved] = [dateOf(s.startedAt), dateOf(s.provedAt)];
            const since = `since ${started ? moment(started, now) : 'a time that is not known'}`;
            return (
              <ActionCard
                key={s.number}
                title={
                  <>
                    {capital(since)} {s.ended && <span className="badge operator">Ended, not finished</span>}
                  </>
                }
                action={
                  <button type="button" onClick={() => onAsk({ kind: 'end-sign-in', number: s.number, list: list.list })}>
                    {s.ended ? 'End what is left' : 'End this sign-in'}
                    <span className="hidden"> {since}</span>
                  </button>
                }
              >
                {s.ended && (
                  <p>
                    This sign-in has ended, but {count(s.sessions, 'session of a program', 'sessions of programs')}{' '}
                    {s.sessions === 1 ? 'is left. It renews no more. End it too.' : 'are left. They renew no more. End them too.'}
                  </p>
                )}
                <dl>
                  <dt>Proved with</dt>
                  <dd>
                    {proofWords(s.proof)}
                    {proved && started && proved.getTime() - started.getTime() > 60_000 && (
                      <>
                        , <When at={s.provedAt} />
                      </>
                    )}
                  </dd>
                  {!s.ended && (
                    <>
                      <dt>Ends by itself</dt>
                      <dd>
                        <When at={s.endsAt} absent="Not known" />
                      </dd>
                    </>
                  )}
                  <dt>Programs</dt>
                  <dd>
                    <bdi>{programWords(s)}</bdi>
                  </dd>
                </dl>
              </ActionCard>
            );
          })}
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
        An agent is a program that <bdi>{name}</bdi> allowed to act for them. It goes on when a sign-in ends.
      </p>
      <ul className="cards">
        {list.agents.map((a) => (
          <ActionCard
            key={a.number}
            title={<bdi>{program(a.program)}</bdi>}
            action={
              <button type="button" onClick={() => onAsk({ kind: 'end-agent', number: a.number, list: list.list })}>
                End this agent
                <span className="hidden"> {program(a.program)}</span>
              </button>
            }
          >
            <AgentFacts agent={a} />
          </ActionCard>
        ))}
      </ul>
      <Cut when={list.moreAgents} what="agents" />
    </>
  );
}

function Passkeys({ list, you, onAsk }: { list: ListPasskeysResponse; you: boolean; onAsk: (a: Ask) => void }) {
  if (list.passkeys.length === 0) return <p>No passkeys.</p>;
  return (
    <ul className="cards">
      {list.passkeys.map((k) => (
        <ActionCard
          key={k.id}
          title={kindWords(k.kind)}
          action={
            !you && (
              <button type="button" onClick={() => onAsk({ kind: 'remove-passkey', id: k.id })}>
                Remove this passkey
                <span className="hidden"> {plain(k.id).slice(0, 8)}</span>
              </button>
            )
          }
        >
          <PasskeyFacts passkey={k} />
        </ActionCard>
      ))}
    </ul>
  );
}

function Programs({ reading, name }: { reading: ReturnType<typeof useReading<ListLogoutsResponse>>; name: string }) {
  return (
    <Part id="told" title="Were the programs told?" reading={reading}>
      {(d) => <Logouts list={d} name={name} />}
    </Part>
  );
}

function Logouts({ list, name }: { list: ListLogoutsResponse; name: string }) {
  const rows = useMemo(() => logoutRows(list.logouts), [list]);
  if (rows.length === 0 && !list.more) return <p>Nothing to tell a program in the last 24 hours. An agent that ended and cannot be told is not listed here.</p>;
  return (
    <>
      <p className="help">Every program where a sign-in ended in the last 24 hours. An agent that ended and cannot be told is not listed here.</p>
      <ul className="cards">
        {rows.map(({ logout: l, sessions, key }) => (
          <li className="card" key={key}>
            <div className="row">
              <h3>
                <bdi>{program(l.program)}</bdi> <ToldBadge told={l.told} />
              </h3>
              <p className="help">
                <ToldLine logout={l} name={name} />
                {sessions > 1 && ` (${count(sessions, 'session')})`}
              </p>
            </div>
          </li>
        ))}
      </ul>
      {list.more && (
        <p className="note" data-note="more">
          Not every program is listed here.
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
