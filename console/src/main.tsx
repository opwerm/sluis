import { createRoot } from 'react-dom/client';
import { App, type Arrival } from './app.tsx';
import { cameBack } from './route.ts';

// The code of a sign-in leaves the address, and the history of the browser, before anything else happens.
let arrival: Arrival;
if (location.pathname === '/callback') {
  arrival = { back: cameBack(location.search) };
  history.replaceState(null, '', '/callback');
}

const root = document.getElementById('root');
if (root) createRoot(root).render(<App arrival={arrival} />);
