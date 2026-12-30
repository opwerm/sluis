import { useCallback, useEffect, useRef, useState } from 'react';
import { Refusal } from './api.ts';
import { Reason } from './gen/sluis/console/v2alpha1/console_pb.js';

/** One read of sluis and what came of it. An older answer stays beside a refusal, so that a page can show it as old. */
export interface Reading<T> {
  busy: boolean;
  data?: T;
  refusal?: Refusal;
  again: () => void;
}

/**
 * Reads when the page appears and when `again` is called, and never on a timer: each read of other people is recorded under the
 * operator's name. `read` must stay the same function while it reads the same thing.
 */
export function useReading<T>(read: (signal: AbortSignal) => Promise<T>): Reading<T> {
  const [state, setState] = useState<{ busy: boolean; data?: T; refusal?: Refusal }>({ busy: true });
  const [turn, setTurn] = useState(0);
  // biome-ignore lint/correctness/useExhaustiveDependencies: a new turn is what makes it read again
  useEffect(() => {
    const stop = new AbortController();
    setState((s) => ({ ...s, busy: true }));
    read(stop.signal).then(
      (data) => {
        if (!stop.signal.aborted) setState({ busy: false, data });
      },
      (e: unknown) => {
        if (!stop.signal.aborted) setState((s) => ({ busy: false, data: s.data, refusal: refusalOf(e) }));
      },
    );
    return () => stop.abort();
  }, [read, turn]);
  const again = useCallback(() => setTurn((t) => t + 1), []);
  return { ...state, again };
}

export function refusalOf(e: unknown): Refusal {
  return e instanceof Refusal ? e : new Refusal(Reason.FAILED);
}

/** The time now, twice a minute: for "today", and for a reading that grows old. */
export function useNow(): Date {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const timer = setInterval(() => setNow(new Date()), 30_000);
    return () => clearInterval(timer);
  }, []);
  return now;
}

const doIt = (step: () => Promise<void>) => step();

/** Runs one step at a time: a second press while the first one works does nothing. `during` gets every step and does it. */
export function useStep(during: (step: () => Promise<void>) => Promise<void> = doIt): { working: boolean; run: (step: () => Promise<void>) => void } {
  const [working, setWorking] = useState(false);
  const at = useRef(false);
  const run = useCallback(
    (step: () => Promise<void>) => {
      if (at.current) return;
      at.current = true;
      setWorking(true);
      void during(step).finally(() => {
        at.current = false;
        setWorking(false);
      });
    },
    [during],
  );
  return { working, run };
}
