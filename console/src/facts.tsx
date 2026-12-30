import type { Agent, Hold, Passkey, Permission } from './gen/sluis/console/v2alpha1/console_pb.js';
import { Value, When } from './parts.tsx';
import { cut, plain, program } from './text.ts';

// What the pages and the questions both say about a block, a sign-in, an agent and a passkey.

/** Since when, by whom and why somebody is blocked. What is not known is said. */
export function HoldLine({ hold }: { hold: Hold | undefined }) {
  if (!hold) return 'Blocked. By whom and why is not known, or you may not see it.';
  return (
    <>
      Blocked <When at={hold.heldAt} as="sentence" absent="at a time that is not known" /> <By hold={hold} />
      {plain(hold.reason) ? (
        <>
          : "<Value text={hold.reason} max={160} />"
        </>
      ) : (
        '. No reason is known'
      )}
    </>
  );
}

function By({ hold }: { hold: Hold }) {
  if (hold.heldByNode) {
    return (
      <>
        by root on the node <Value text={hold.heldByNode} max={60} where="middle" />
      </>
    );
  }
  const name = plain(hold.heldByName);
  const accounts = hold.heldBy.map((a) => cut(plain(a), 60, 'middle')).join(', ');
  if (!name && !accounts) return 'by somebody who is not known';
  return (
    <>
      by {name && <bdi>{cut(name, 60)}</bdi>}
      {name && accounts && ' ('}
      {accounts && (
        <code>
          <bdi>{accounts}</bdi>
        </code>
      )}
      {name && accounts && ')'}
    </>
  );
}

export function AgentFacts({ agent }: { agent: Agent }) {
  return (
    <dl>
      <dt>May use</dt>
      <dd>
        <bdi>{program(agent.service)}</bdi>
      </dd>
      <dt>May do</dt>
      <dd>
        <May permissions={agent.may} />
      </dd>
      <dt>Allowed on</dt>
      <dd>
        <When at={agent.allowedAt} absent="Not known" />
      </dd>
      <dt>Last renewed</dt>
      <dd>
        <When at={agent.renewedAt} absent="Not known" />
      </dd>
      <dt>Ends by itself</dt>
      <dd>
        <When at={agent.endsAt} absent="Not known" />
      </dd>
      {agent.program && plain(agent.program.name) && (
        <>
          <dt>Id</dt>
          <dd>
            <Value text={agent.program.client} max={60} where="middle" code />
          </dd>
        </>
      )}
    </dl>
  );
}

function May({ permissions }: { permissions: Permission[] }) {
  if (permissions.length === 0) return 'Not known';
  return permissions.map((p, i) => {
    const text = <Value text={plain(p.text) || p.scope} max={100} />;
    return (
      // biome-ignore lint/suspicious/noArrayIndexKey: the list of one answer does not change
      <span key={i}>
        {i > 0 && ', '}
        {p.changes ? <span className="changes">{text} (changes something)</span> : text}
      </span>
    );
  });
}

export function PasskeyFacts({ passkey }: { passkey: Passkey }) {
  return (
    <dl>
      <dt>Added</dt>
      <dd>
        <When at={passkey.addedAt} absent="Not known" />
      </dd>
      <dt>Last used</dt>
      <dd>
        <When at={passkey.lastUsedAt} absent="never" />
      </dd>
      <dt>Id</dt>
      <dd>
        <code>{plain(passkey.id).slice(0, 8)}</code>
      </dd>
      {plain(passkey.model) && (
        <>
          <dt>Model</dt>
          <dd>
            <Value text={passkey.model} max={40} code /> <span className="help">as the device says; nobody has checked it</span>
          </dd>
        </>
      )}
    </dl>
  );
}
