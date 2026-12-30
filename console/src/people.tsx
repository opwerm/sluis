import { useCallback, useId, useMemo } from 'react';
import { useConsole } from './console.ts';
import { HoldLine } from './facts.tsx';
import { Blocked, type ListPeopleResponse, PeopleService, type Person } from './gen/sluis/console/v2alpha1/console_pb.js';
import { Link, PartBody, When } from './parts.tsx';
import { useReading } from './reading.ts';
import { personAddress } from './route.ts';
import { called, capital, count, cut, plain } from './text.ts';
import { matches, openWords, type Search } from './words.ts';

export function PeoplePage({ search, onSearch }: { search: Search; onSearch: (s: Search) => void }) {
  const { call } = useConsole();
  const reading = useReading(useCallback((signal: AbortSignal) => call(PeopleService.method.listPeople, {}, signal), [call]));
  return (
    <main className="wide" id="main">
      <h1 tabIndex={-1}>People</h1>
      <p className="lead">Everybody who has signed in here. You see this page because you are an operator.</p>
      <PartBody reading={reading}>{(list) => <PeopleList list={list} search={search} onSearch={onSearch} />}</PartBody>
    </main>
  );
}

function PeopleList({ list, search, onSearch }: { list: ListPeopleResponse; search: Search; onSearch: (s: Search) => void }) {
  const id = useId();
  const found = useMemo(() => list.people.filter((p) => matches(p, search)), [list, search]);
  const searching = search.blocked || search.words.trim() !== '';
  const total = list.people.length;
  return (
    <>
      <div className="search">
        <div>
          <label htmlFor={id}>Search</label>
          <input
            id={id}
            type="search"
            autoComplete="off"
            spellCheck={false}
            value={search.words}
            onChange={(e) => onSearch({ ...search, words: e.target.value })}
            aria-describedby={`${id}-help`}
          />
          <p className="help" id={`${id}-help`}>
            By name, address or account
          </p>
        </div>
        <label className="check">
          <input type="checkbox" checked={search.blocked} onChange={(e) => onSearch({ ...search, blocked: e.target.checked })} /> Only blocked people
        </label>
      </div>
      <p className="help" role="status">
        {searching
          ? `${found.length} of ${list.more ? 'at least ' : ''}${count(total, 'person', 'people')}`
          : `${capital(count(total, 'person', 'people'))}${list.more ? ' listed' : ''}`}
      </p>
      {list.more && (
        <div className="note" data-note="more">
          <p>
            <strong>Not everybody is in this list.</strong> There are more people than one list takes, and it is not sure who is left out. The search looks only
            at who is listed. The command <code>sluis persons</code> works for somebody who is not here.
          </p>
        </div>
      )}
      {found.length > 0 && (
        <ul className="cards">
          {found.map((p) => (
            <PersonCard key={p.account} person={p} />
          ))}
        </ul>
      )}
      {found.length === 0 && (
        <p>
          {searching
            ? `Nobody who is listed fits this search.${list.more ? ' There are people who are not listed.' : ''}`
            : list.unnamed > 0 || list.unreadable > 0 || list.more
              ? 'There is nobody to list.'
              : 'Nobody has signed in here yet.'}
        </p>
      )}
      {list.unnamed > 0 && (
        <p className="help" data-note="unnamed">
          {capital(count(list.unnamed, 'more person has', 'more people have'))} signed in, and sluis knows no name of{' '}
          {list.unnamed === 1 ? 'this person' : 'them'} yet. {list.unnamed === 1 ? 'The person appears' : 'They appear'} here after the next sign-in at the
          identity provider.
        </p>
      )}
      {list.unreadable > 0 && (
        <div className="note" data-note="unreadable">
          <p>
            <strong>{capital(count(list.unreadable, 'entry', 'entries'))} could not be read</strong> and {list.unreadable === 1 ? 'is' : 'are'} not in this
            list. Somebody must look at sluis.
          </p>
        </div>
      )}
    </>
  );
}

function PersonCard({ person }: { person: Person }) {
  const name = called(person);
  const email = plain(person.email);
  const open = openWords(person);
  return (
    <li className="card">
      <div className="row">
        <h2 className="name">
          <Link to={personAddress(person.account)}>
            <bdi>{name}</bdi>
          </Link>{' '}
          {person.you && <span className="badge">You</span>}
          {person.blocked === Blocked.YES && <span className="badge held">Blocked</span>}
          {person.blocked === Blocked.UNSPECIFIED && <span className="badge unknown">Not known if blocked</span>}
        </h2>
        {open && <p className="help">{open}</p>}
      </div>
      <div className="help">
        {email && email !== name && (
          <p>
            <bdi>{cut(email, 80, 'middle')}</bdi>
          </p>
        )}
        <p>
          <span className="hidden">Account: </span>
          <code>
            <bdi>{cut(plain(person.account), 80, 'middle')}</bdi>
          </code>
        </p>
        <p>{person.blocked === Blocked.YES ? <HoldLine hold={person.hold} /> : <SeenLine person={person} />}</p>
      </div>
    </li>
  );
}

/** A sign-in with a passkey does not move this time, so the line says which sign-in it is. */
function SeenLine({ person }: { person: Person }) {
  return person.seenAt ? (
    <>
      Last sign-in at the identity provider: <When at={person.seenAt} />
    </>
  ) : (
    'Last sign-in at the identity provider: not known'
  );
}
