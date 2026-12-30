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
          setStanding({ ...standingOf(e, 'ended'), unsure: CHANGES.has(method.name) });
        throw e;
      }
    },
    [],
  );

  const now = useNow();
  const me = standing.is === 'in' ? standing.me : undefined;
  const value = useMemo(() => me && { me, now, call, go, signIn }, [me, now, call, go, signIn]);

  useTitle(standing, route, me);

  if (standing.is === 'in' && value) {
    return (
      <ConsoleContext value={value}>
        <Frame
          onLeft={(url) => {
            // The address still names a person, and whoever signs in next is somebody else, perhaps.
            go('/', true);
            setStanding({ is: 'out', why: 'left', url });
          }}
        >
          <Page route={route} search={search} onSearch={setSearch} />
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
        </main>
      )}
    </>
  );
}

/** The calls that change something for a person. */
const CHANGES = new Set(['ConfirmEnd', 'ConfirmHold', 'Release', 'ConfirmRemovePasskey']);

function Unsure() {
  return <p className="note">sluis did not confirm your last step. All of it or a part of it may have happened: look at the person again before you go on.</p>;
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
            text="sluis did not say that the sign-out worked. Try again, or close the browser."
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
          . Your sign-in here ends <When at={me.endsAt} absent="at a time that is not known" />.
        </p>
        <p>
          {fresh && fresh > now
            ? `You can end, block and remove until ${clock(fresh)}. After that, sluis asks you to sign in again first.`
            : fresh
              ? 'Before you can end, block or remove something, sluis asks you to sign in again.'
              : 'sluis can ask you to sign in again before you end, block or remove something.'}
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
