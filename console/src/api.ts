import { create, type DescMessage, type DescMethodUnary, fromJson, type JsonValue, type MessageInitShape, type MessageShape, toJson } from '@bufbuild/protobuf';
import { ProblemSchema, Reason } from './gen/sluis/console/v2alpha1/console_pb.js';
import { host } from './host.ts';

// One call of the operator API, as proto/sluis/console/v2alpha1/console.proto says it. The answer is a message or a Refusal.

/** The version of the contract that these pages are built for. */
export const API_VERSION = '1';

/** How long a page waits. The console and what is behind it give up earlier; this is for a connection that says nothing. */
const PATIENCE_MS = 45_000;

export class Refusal extends Error {
  readonly reason: Reason;
  /** What an operator finds the records with. Empty when nobody gave one. */
  readonly requestId: string;
  /** With REASON_BUSY: how many seconds to wait. */
  readonly wait: number;
  /** No answer came at all: the network, or a time that ran out. */
  readonly silent: boolean;

  constructor(reason: Reason, more: { requestId?: string; wait?: number; silent?: boolean } = {}) {
    super(`refused: ${Reason[reason]}`);
    this.name = 'Refusal';
    this.reason = reason;
    this.requestId = more.requestId ?? '';
    this.wait = more.wait ?? 0;
    this.silent = more.silent ?? false;
  }
}

/** Whether nobody can say what a call like this found: the answer is missing, or it says that sluis failed. */
export function noAnswer(r: Refusal): boolean {
  return r.reason === Reason.UNAVAILABLE || r.reason === Reason.FAILED;
}

export async function call<I extends DescMessage, O extends DescMessage>(
  method: DescMethodUnary<I, O>,
  input: MessageInitShape<I>,
  signal?: AbortSignal,
): Promise<MessageShape<O>> {
  const patience = AbortSignal.timeout(PATIENCE_MS);
  let response: Response;
  let body: string;
  try {
    response = await host.send(`/api/${method.parent.typeName}/${method.name}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Sluis-Console-Api': API_VERSION },
      body: JSON.stringify(toJson(method.input, create(method.input, input))),
      cache: 'no-store',
      redirect: 'error',
      signal: signal ? AbortSignal.any([signal, patience]) : patience,
    });
    body = await response.text();
  } catch (e) {
    if (signal?.aborted) throw e;
    throw new Refusal(Reason.UNAVAILABLE, { silent: true });
  }
  const requestId = response.headers.get('Atoom-Correlation-Id') ?? '';
  const kind = response.headers.get('Content-Type')?.split(';')[0]?.trim().toLowerCase();
  if (response.status !== 200) {
    const reason = kind === 'application/problem+json' ? reasonOf(body) : Reason.FAILED;
    throw new Refusal(reason, { requestId, wait: seconds(response.headers.get('Retry-After')) });
  }
  try {
    if (kind !== 'application/json') throw new Error(`an answer of the type ${kind}`);
    // A field or a value that a newer console added is left out, and is then what the contract calls unknown.
    return fromJson(method.output, JSON.parse(body) as JsonValue, { ignoreUnknownFields: true });
  } catch {
    throw new Refusal(Reason.FAILED, { requestId });
  }
}

function reasonOf(body: string): Reason {
  try {
    const { reason } = fromJson(ProblemSchema, JSON.parse(body) as JsonValue, { ignoreUnknownFields: true });
    // A number that is no value of the enum passes the reader, so it is looked up.
    return reason !== Reason.UNSPECIFIED && Reason[reason] !== undefined ? reason : Reason.FAILED;
  } catch {
    return Reason.FAILED;
  }
}

function seconds(header: string | null): number {
  const n = header && /^\d{1,5}$/.test(header) ? Number(header) : 0;
  return Math.min(n, 3600);
}
