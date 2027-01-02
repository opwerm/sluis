import type { DescMessage, DescMethodUnary, MessageInitShape, MessageShape } from '@bufbuild/protobuf';
import { createContext, useContext } from 'react';
import type { WhoAmIResponse } from './gen/sluis/console/v2alpha1/console_pb.js';

// What every page has from the frame around it.

export interface Console {
  me: WhoAmIResponse;
  now: Date;
  /** A call of the API. When it says that nobody is signed in, or that the pages are old, the frame takes over. */
  call: <I extends DescMessage, O extends DescMessage>(
    method: DescMethodUnary<I, O>,
    input: MessageInitShape<I>,
    signal?: AbortSignal,
  ) => Promise<MessageShape<O>>;
  /**
   * Does a step that changes something, with all of its calls. It goes on to its end when the sign-in at the console ends in the middle:
   * the operator has asked for it. The frame then says that nobody saw how it ended.
   */
  during: (step: () => Promise<void>) => Promise<void>;
  /** Goes to an address of this bundle without loading it again. */
  go: (address: string) => void;
  /** Says which question is open, so that a sign-in in the middle of it can come back to it. */
  asking: (question: string | undefined) => void;
  /** Sends the browser to the sign-in of sluis and remembers this page. It gives the refusal when that does not work. */
  signIn: (again: boolean) => Promise<void>;
}

export const ConsoleContext = createContext<Console | undefined>(undefined);

export function useConsole(): Console {
  const console = useContext(ConsoleContext);
  if (!console) throw new Error('a page outside the frame');
  return console;
}
