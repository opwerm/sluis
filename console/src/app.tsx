import type { DescMessage, DescMethodUnary, MessageInitShape } from '@bufbuild/protobuf';
import { type ReactNode, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { call as callApi, Refusal } from './api.ts';
import { type Console, ConsoleContext, useConsole } from './console.ts';
import { OperatorService, Reason, type WhoAmIResponse } from './gen/sluis/console/v2alpha1/console_pb.js';
import { Link, RefusalBox, Waiting, When } from './parts.tsx';
import { PeoplePage } from './people.tsx';
import { PersonPage } from './person.tsx';
import { refusalOf, useNow, useStep } from './reading.ts';
import { type CameBack, type Route, rememberPlace, routeOf, safeAddress, takePlace } from './route.ts';
import { called, cut, plain } from './text.ts';
import { clock, dateOf, zone } from './time.ts';
import type { Search } from './words.ts';

type Standing =
  | { is: 'starting'; finishing: boolean }
  | { is: 'in'; me: WhoAmIResponse }
  | { is: 'out'; why: 'new' | 'ended' | 'left' | 'unfinished'; url?: string | undefined; unsure?: boolean }
  | { is: 'refused'; refusal: Refusal; unsure?: boolean };

/**
 * What /callback brought, taken out of the address before anything is drawn. `undefined` when this is another page. Neither a code nor
 * `gaveUp`: the page was loaded again after the code was taken, and only sluis knows whether the sign-in was finished.
 */
export type Arrival = { back: CameBack | undefined; gaveUp: boolean } | undefined;

export function App({ arrival }: { arrival: Arrival }) {
  const [standing, setStanding] = useState<Standing>(() =>
    arrival?.gaveUp ? { is: 'out', why: 'unfinished' } : { is: 'starting', finishing: arrival !== undefined },
  );
  const [route, setRoute] = useState<Route>(() => routeOf(location));
  const [search, setSearch] = useState<Search>({ words: '', blocked: false });
  const [turn, setTurn] = useState(0);
  // How many steps that change something are at work, each from its first call to its last one.
  const steps = useRef(0);
  const during = useCallback<Console['during']>(async (step) => {
    steps.current += 1;
    try {
      await step();
    } finally {
      steps.current -= 1;
    }
  }, []);
  // The first one that says that the sign-in is over is heard, and what comes later takes nothing off the screen again.
  const leave = useCallback((next: Standing & { is: 'out' | 'refused' }, unsure = steps.current > 0) => {
    setStanding((s) => (s.is === 'in' ? { ...next, unsure } : s));
  }, []);

  const go = useCallback((address: string, replace = false) => {
    if (replace) history.replaceState(null, '', address);
    else history.pushState(null, '', address);
    setRoute(routeOf(location));
    window.scrollTo(0, 0);
  }, []);

  useEffect(() => {
    const moved = () => setRoute(routeOf(location));
    window.addEventListener('popstate', moved);
    return () => window.removeEventListener('popstate', moved);
  }, []);

  // biome-ignore lint/correctness/useExhaustiveDependencies: a new turn is what asks again
  useEffect(() => {
    if (arrival?.gaveUp) return;
    // Whoever comes first takes the code away with it, however often this runs or the component is made.
    const finish = arrival?.back;
    if (arrival) arrival.back = undefined;
    (async () => {
      if (finish) await callApi(OperatorService.method.finishSignIn, finish);
      if (routeOf(location).page === 'callback') go(takePlace(), true);
      return callApi(OperatorService.method.whoAmI, {});
    })().then(
      (me) => setStanding({ is: 'in', me }),
      (e: unknown) => setStanding(standingOf(refusalOf(e), arrival ? 'unfinished' : 'new')),
    );
  }, [turn]);

  const signIn = useCallback(async (again: boolean) => {
    const { url } = await callApi(OperatorService.method.startSignIn, { again });
    const address = safeAddress(url, location.protocol);
    if (!address) throw new Refusal(Reason.FAILED);
    if (routeOf(location).page !== 'callback') rememberPlace(location);
    location.assign(address);
  }, []);

  const call = useCallback<Console['call']>(
    async <I extends DescMessage, O extends DescMessage>(method: DescMethodUnary<I, O>, input: MessageInitShape<I>, signal?: AbortSignal) => {
      try {
        return await callApi(method, input, signal);
      } catch (e) {
        // Signed out, or another version: this holds for the whole console, and nothing of a person stays on the screen.
        if (e instanceof Refusal && (e.reason === Reason.SIGNED_OUT || e.reason === Reason.REFRESH))
          // PrepareHold is the first call of a block, and the step stops there: nothing has changed.
          leave(standingOf(e, 'ended'), method.name !== 'PrepareHold' && steps.current > 0);
        throw e;
      }
    },
    [leave],
  );

  const now = useNow();
  const me = standing.is === 'in' ? standing.me : undefined;
  useEnd(
    me,
    now,
    call,
    useCallback(
      (next: WhoAmIResponse | undefined) => {
        if (next) setStanding((s) => (s.is === 'in' ? { is: 'in', me: next } : s));
        else leave({ is: 'out', why: 'ended' });
      },
      [leave],
    ),
  );
  // The words of the search can be a name. They go with the operator who wrote them, before the next one sees anything.
  const operator = me?.accounts.join(' ');
  // biome-ignore lint/correctness/useExhaustiveDependencies: another operator, or none, is what clears them
  useLayoutEffect(() => setSearch({ words: '', blocked: false }), [operator]);
  const value = useMemo(() => me && { me, now, call, during, go, signIn }, [me, now, call, during, go, signIn]);

  useTitle(standing, route, me);

  if (standing.is === 'in' && value) {
    return (
      <ConsoleContext value={value}>
        <Frame
          onLeft={(url) => {
            // The address still names a person, and whoever signs in next is somebody else, perhaps.
            go('/', true);
            const unsure = steps.current > 0;
            setStanding((s) => ({ is: 'out', why: 'left', url, unsure: unsure || (s.is === 'out' && s.unsure === true) }));
          }}
        >
          {/* Another operator can have signed in in another tab: what the one before could see goes. */}
          <Page key={operator} route={route} search={search} onSearch={setSearch} />
        </Frame>
      </ConsoleContext>
    );
  }
  return (
    <>
      <header className="bar">sluis</header>
      {standing.is === 'starting' && (
        <main id="main">
          <h1 tabIndex={-1}>{standing.finishing ? 'Signing you in' : 'The console of sluis'}</h1>
          <Waiting>One moment…</Waiting>
        </main>
      )}
      {standing.is === 'out' && <SignedOut why={standing.why} url={standing.url} unsure={standing.unsure} signIn={signIn} />}
      {standing.is === 'refused' && (
        <main id="main">
          <h1 tabIndex={-1}>The console of sluis</h1>
          {standing.unsure && <Unsure />}
          <RefusalBox
            refusal={standing.refusal}
            signIn={signIn}
            again={() => {
              setStanding({ is: 'starting', finishing: false });
              setTurn((t) => t + 1);
            }}
          />
          {/* Who may not use the console can still be signed in at it, and the box above offers nothing to press. */}
          {standing.refusal.reason === Reason.NOT_ALLOWED && (
            <RefusedSignOut signIn={signIn} onLeft={(url) => setStanding({ is: 'out', why: 'left', url, unsure: standing.unsure })} />
          )}
        </main>
      )}
    </>
  );
}

/** `sluis` is asked at most this often when the operator comes back to the tab. */
const ASK_MS = 60_000;
/** The longest time that a timer of the browser takes. */
const TIMER_MS = 2 ** 31 - 1;

/**
 * Nothing of a person stays on the screen after the sign-in at the console: not when its time is over, and not when it was ended
 * elsewhere and the operator comes back to the tab. `heard` gets what sluis says now, or nothing when the sign-in is over.
 */
function useEnd(me: WhoAmIResponse | undefined, tick: Date, call: Console['call'], heard: (me: WhoAmIResponse | undefined) => void) {
  // When the sign-in is over by the clock of this computer, or nothing when that clock cannot say it.
  const over = useRef<number>(undefined);
  useEffect(() => {
    over.current = undefined;
    if (!me) return;
    let asked = Date.now();
    // sluis has just said that the sign-in goes on. When it is over by the clock of this computer, that clock is wrong and says nothing.
    const end = dateOf(me.endsAt)?.getTime() ?? 0;
    const left = end - asked;
    if (left > 0) over.current = end;
    const timer = left > 0 && left < TIMER_MS ? setTimeout(() => heard(undefined), left) : undefined;
    const look = () => {
      if (document.visibilityState !== 'visible') return;
      const now = Date.now();
      if (over.current !== undefined && now >= over.current) return heard(undefined);
      if (now - asked < ASK_MS) return;
      asked = now;
      // "Signed out" and "another version" are taken care of in `call`. Without an answer nothing new is known.
      call(OperatorService.method.whoAmI, {}).then(heard, () => undefined);
    };
    document.addEventListener('visibilitychange', look);
    return () => {
      clearTimeout(timer);
      document.removeEventListener('visibilitychange', look);
    };
  }, [me, call, heard]);
  // A computer that slept has not run the timer in time, and with the tab in front nothing says that it is seen again.
  useEffect(() => {
    if (over.current !== undefined && tick.getTime() >= over.current) heard(undefined);
  }, [tick, heard]);
}

function Unsure() {
  return <p className="note">sluis did not confirm your last step. All of it or a part of it may have happened: look at the person again before you go on.</p>;
}

function RefusedSignOut({ signIn, onLeft }: { signIn: (again: boolean) => Promise<void>; onLeft: (url: string | undefined) => void }) {
  const [refusal, setRefusal] = useState<Refusal>();
  const { working, run } = useStep();
  const signOut = () =>
    run(async () => {
      setRefusal(undefined);
      try {
        const { url } = await callApi(OperatorService.method.signOut, {});
        onLeft(safeAddress(url, location.protocol));
      } catch (e) {
        setRefusal(refusalOf(e));
      }
    });
  return (
    <>
      {refusal && (
        <RefusalBox
          refusal={refusal}
          signIn={signIn}
          title="You may still be signed in"
          text="sluis did not say that the sign-out worked. Closing the browser does not sign you out either: try again."
        />
      )}
      <div className="stack">
        <button type="button" className="main" aria-disabled={working} onClick={signOut}>
          Sign out
        </button>
      </div>
    </>
  );
}

function standingOf(refusal: Refusal, why: 'new' | 'ended' | 'unfinished'): Standing & { is: 'out' | 'refused' } {
  return refusal.reason === Reason.SIGNED_OUT ? { is: 'out', why } : { is: 'refused', refusal };
}

function Page({ route, search, onSearch }: { route: Route; search: Search; onSearch: (s: Search) => void }) {
  if (route.page === 'people') return <PeoplePage search={search} onSearch={onSearch} />;
  if (route.page === 'person') return <PersonPage key={route.account} account={route.account} />;
  return (
    <main id="main">
      <h1 tabIndex={-1}>There is no such page</h1>
      <p>The address may be cut off.</p>
      <p>
        <Link to="/">All people</Link>
      </p>
    </main>
  );
}

/** The title of the window, and the focus on the heading of a new page. The title names nobody: a browser keeps it in its history. */
function useTitle(standing: Standing, route: Route, me: WhoAmIResponse | undefined) {
  const page =
    standing.is === 'out'
      ? 'Sign in'
      : standing.is !== 'in'
        ? 'Console'
        : route.page === 'people'
          ? 'People'
          : route.page === 'person'
            ? 'One person'
            : 'No such page';
  const host = me ? cut(plain(me.installation), 60) : '';
  const at = `${standing.is} ${JSON.stringify(route)}`;
  const before = useRef<string>(undefined);
  useLayoutEffect(() => {
    document.title = `${page} · ${host || 'sluis'}`;
  }, [page, host]);
  useLayoutEffect(() => {
    if (before.current !== undefined && before.current !== at) document.querySelector<HTMLElement>('main h1')?.focus({ preventScroll: true });
    before.current = at;
  }, [at]);
}

function Frame({ onLeft, children }: { onLeft: (url: string | undefined) => void; children: ReactNode }) {
  const { me, now } = useConsole();
  const [refusal, setRefusal] = useState<Refusal>();
  const { signIn } = useConsole();
  const { working, run } = useStep();
  const signOut = () =>
    run(async () => {
      setRefusal(undefined);
      try {
        const { url } = await callApi(OperatorService.method.signOut, {});
        onLeft(safeAddress(url, location.protocol));
      } catch (e) {
        setRefusal(refusalOf(e));
      }
    });
  const account = me.accounts[0] ?? '';
  const name = called({ name: me.name, email: me.email, account }, 60);
  const fresh = dateOf(me.freshUntil);
  return (
    <>
      <header className="bar">
        sluis {me.installation && <span>{cut(plain(me.installation), 60)}</span>}
        <button type="button" aria-disabled={working} onClick={signOut}>
          Sign out
        </button>
      </header>
      {refusal && (
        <div className="over">
          <RefusalBox
            refusal={refusal}
            signIn={signIn}
            again={signOut}
            title="You may still be signed in"
            text="sluis did not say that the sign-out worked. Closing the browser does not sign you out either: try again."
          />
        </div>
      )}
      {children}
      <footer>
        <p>
          Signed in as {account ? <bdi>{name}</bdi> : 'somebody whose account is not known'}
          {account && (
            <>
              {' '}
              (
              <code>
                <bdi>{me.accounts.map((a) => cut(plain(a), 60, 'middle')).join(', ')}</bdi>
              </code>
              )
            </>
          )}
          . This console session ends <When at={me.endsAt} as="sentence" absent="at a time that is not known" />.
        </p>
        <p>
          {fresh && fresh > now
            ? `You can end, block and remove until ${clock(fresh)}. After that, sluis asks you to sign in again first.`
            : 'Before you can end, block or remove something, sluis asks you to sign in again.'}
        </p>
        <p>Times are in your time zone, {zone()}.</p>
      </footer>
    </>
  );
}

const OUT = {
  new: { title: 'Sign in', text: 'This is the console of sluis, for operators. You sign in as at every other program.' },
  ended: { title: 'You are signed out', text: 'Your sign-in at the console has ended. Sign in to go on. You come back to the page where you were.' },
  left: { title: 'You are signed out', text: 'You are signed out of the console.' },
  unfinished: { title: 'The sign-in was not finished', text: 'Nothing was changed. You can try again. If it always ends here, you may not use this console.' },
} as const;

function SignedOut(props: { why: keyof typeof OUT; url: string | undefined; unsure: boolean | undefined; signIn: (again: boolean) => Promise<void> }) {
  const { why, url, unsure, signIn } = props;
  const [refusal, setRefusal] = useState<Refusal>();
  const { working, run } = useStep();
  const start = () =>
    run(async () => {
      setRefusal(undefined);
      await signIn(false).catch((e: unknown) => setRefusal(refusalOf(e)));
    });
  return (
    <main id="main">
      <h1 tabIndex={-1}>{OUT[why].title}</h1>
      <p>{OUT[why].text}</p>
      {unsure && <Unsure />}
      {url && (
        <p>
          This browser may still be signed in at sluis, and the next sign-in can then ask for nothing. <a href={url}>End the sign-in of this browser</a>, with
          every program under it, if others use it too.
        </p>
      )}
      {refusal && <RefusalBox refusal={refusal} signIn={signIn} again={start} />}
      {!refusal && (
        <div className="stack">
          <button type="button" className="main" aria-disabled={working} onClick={start}>
            Sign in
          </button>
        </div>
      )}
      {working && <Waiting>Going to the sign-in…</Waiting>}
    </main>
  );
}
