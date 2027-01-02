import { type ReactNode, useEffect, useRef, useState } from 'react';
import { call as callApi, type Refusal } from './api.ts';
import { useConsole } from './console.ts';
import { OperatorService } from './gen/sluis/console/v2alpha1/console_pb.js';
import { Icon, Mark } from './icons.tsx';
import { MENU } from './nav.ts';
import { Link, RefusalBox, When } from './parts.tsx';
import { refusalOf, useStep } from './reading.ts';
import { type Route, safeAddress } from './route.ts';
import { called, cut, plain } from './text.ts';
import { clock, dateOf, zone } from './time.ts';

// The frame of every page for a signed-in operator: the bar, the menu, and under the page what holds for the whole sign-in.

export function Brand({ host }: { host?: string }) {
  return (
    <>
      <Mark />
      <span className="brand-name">sluis</span>
      {host && <span className="brand-host">{cut(plain(host), 60)}</span>}
    </>
  );
}

export function Frame({ page, onLeft, children }: { page: Route['page']; onLeft: (url: string | undefined) => void; children: ReactNode }) {
  const { me, now, signIn } = useConsole();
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
  const account = me.accounts[0] ?? '';
  const name = called({ name: me.name, email: me.email, account }, 60);
  const fresh = dateOf(me.freshUntil);
  const limit = fresh && fresh > now ? `You can end and block until ${clock(fresh)}` : 'Ending and blocking ask you to sign in again';
  return (
    <>
      {/* A button and not an address after the `#`: that part of an address names the person of a page. */}
      <button type="button" className="skip" onClick={() => document.querySelector<HTMLElement>('main h1')?.focus()}>
        Skip to content
      </button>
      <header className="top">
        <Menu page={page} limit={limit} />
        <div className="brand">
          <Brand host={me.installation} />
        </div>
        {/* The place of the finder. */}
        <div className="finder-place" />
        <p className="fresh">
          <Icon name="proof" />
          {limit}
        </p>
        <div className="me">
          <bdi className="me-name">{account ? name : 'Account not known'}</bdi>
          <button type="button" className="quiet-bar" aria-disabled={working} onClick={signOut}>
            Sign out
          </button>
        </div>
      </header>
      <div className="frame">
        <div className="rail">
          <Sections page={page} />
        </div>
        <div className="content">
          {refusal && (
            <RefusalBox
              refusal={refusal}
              signIn={signIn}
              again={signOut}
              title="You may still be signed in"
              text="sluis did not say that the sign-out worked. Closing the browser does not sign you out either: try again."
            />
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
        </div>
      </div>
    </>
  );
}

function Sections({ page, chosen }: { page: Route['page']; chosen?: () => void }) {
  const titled = MENU.filter((g) => g.title).length > 1;
  return (
    <nav aria-label="Sections">
      {MENU.map((group) => (
        <div key={group.title ?? group.entries[0]?.to}>
          {titled && group.title && <p className="nav-title">{group.title}</p>}
          <ul>
            {group.entries.map((e) => (
              <li key={e.to}>
                <Link to={e.to} current={e.pages.includes(page)} followed={chosen}>
                  <Icon name={e.icon} />
                  {e.label}
                </Link>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </nav>
  );
}

/** On a narrow screen the menu is behind a button, as a dialog: the focus stays in it, and Escape gives the focus back. */
function Menu({ page, limit }: { page: Route['page']; limit: string }) {
  const box = useRef<HTMLDialogElement>(null);
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (open) box.current?.showModal();
    else box.current?.close();
  }, [open]);
  return (
    <>
      <button type="button" className="menu-button" aria-expanded={open} onClick={() => setOpen(true)}>
        <Icon name="menu" />
        <span className="hidden">Menu</span>
      </button>
      {open && (
        <dialog ref={box} className="drawer" aria-label="Menu" onClose={() => setOpen(false)}>
          <div className="drawer-top">
            <span className="brand">
              <Brand />
            </span>
            <button type="button" className="quiet" onClick={() => setOpen(false)}>
              Close
            </button>
          </div>
          <Sections page={page} chosen={() => setOpen(false)} />
          <p className="help">{limit}</p>
        </dialog>
      )}
    </>
  );
}
