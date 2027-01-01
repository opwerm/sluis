import { useEffect, useRef } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from '../src/app.tsx';
import { host } from '../src/host.ts';
import { Brand } from '../src/shell.tsx';
import { Answerer } from './answerer.ts';

// The live demo: the pages of the console as they are, with what answers them inside this tab. Where the console would send the
// browser to the sign-in of sluis, and after a sign-out, there is a page of the demo's own.

const BASE = '/demo';

let answerer = new Answerer(location.origin);
/** Each start makes the pages anew, with nothing of the one before. */
let turn = 0;
const element = document.getElementById('root');
const root = element && createRoot(element);

// The line at the top stays, so the bar, the menu and a question start below it (`style.css`).
const line = document.querySelector<HTMLElement>('.demo-line');
if (line) new ResizeObserver(() => document.documentElement.style.setProperty('--demo-line', `${line.offsetHeight}px`)).observe(line);

host.base = BASE;
host.send = async (path, init) => {
  const response = await answerer.send(path, init);
  if (path.endsWith('/SignOut') && response.ok) stop('out');
  return response;
};
host.signIn = (again) => stop(again ? 'again' : 'out');

function draw(): void {
  turn += 1;
  root?.render(<App key={turn} arrival={undefined} />);
}

function stop(why: 'out' | 'again'): void {
  turn += 1;
  root?.render(
    <Stopped
      key={turn}
      why={why}
      goOn={() => {
        answerer.signInAgain();
        draw();
      }}
      startAgain={() => {
        answerer = new Answerer(location.origin);
        history.replaceState(null, '', `${BASE}/`);
        draw();
      }}
    />,
  );
}

const STOPPED = {
  out: {
    title: 'You are signed out',
    text: 'The console would now offer the sign-in of sluis. This demo has no sign-in page. Start again with the same made-up people, as at first.',
  },
  again: {
    title: 'Here sluis asks you to sign in again',
    text: 'Before something ends, the console asks for a sign-in of at most 15 minutes ago. This demo has no sign-in page: go on as if you had signed in.',
  },
};

function Stopped({ why, goOn, startAgain }: { why: 'out' | 'again'; goOn: () => void; startAgain: () => void }) {
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    document.title = `${STOPPED[why].title} · sluis demo`;
    heading.current?.focus();
  }, [why]);
  return (
    <>
      <header className="top">
        <div className="brand">
          <Brand />
        </div>
      </header>
      <main id="main">
        <h1 ref={heading} tabIndex={-1}>
          {STOPPED[why].title}
        </h1>
        <p>{STOPPED[why].text}</p>
        <div className="stack">
          {why === 'again' && (
            <button type="button" className="main" onClick={goOn}>
              Go on, signed in again
            </button>
          )}
          <button type="button" className={why === 'out' ? 'main' : undefined} onClick={startAgain}>
            Start again
          </button>
        </div>
      </main>
    </>
  );
}

draw();
