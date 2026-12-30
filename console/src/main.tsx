import { createRoot } from 'react-dom/client';
import { App, type Arrival } from './app.tsx';
import { cameBack } from './route.ts';

// The code of a sign-in leaves the address, and the history of the browser, before anything else happens. It must be sent once: a
// second call with it ends the sign-in that the first one made.
let arrival: Arrival;
if (location.pathname === '/callback') {
  const back = cameBack(location.search);
  arrival = { back, gaveUp: !back && location.search !== '' };
  history.replaceState(null, '', '/callback');
}

const root = document.getElementById('root');
if (root) createRoot(root).render(<App arrival={arrival} />);
