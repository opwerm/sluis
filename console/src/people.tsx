import { type KeyboardEvent, type MouseEvent, useCallback, useId, useMemo } from 'react';
import { useConsole } from './console.ts';
import { HoldLine } from './facts.tsx';
import { Blocked, type ListPeopleResponse, PeopleService, type Person } from './gen/sluis/console/v2alpha1/console_pb.js';
import { AsOf, Link, PartBody, When } from './parts.tsx';
import { useReading } from './reading.ts';
import { personAddress } from './route.ts';
import { called, capital, count, cut, plain } from './text.ts';
import { CHOICES, type Choices, directory, matches, SHOWS, type Show, type Sort, shows, sorted } from './words.ts';

interface Props {
  choices: Choices;
  words: string;
  onWords: (w: string) => void;
  onChoose: (c: Choices) => void;
}

export function PeoplePage(props: Props) {
  const { call } = useConsole();
  const reading = useReading(useCallback((signal: AbortSignal) => call(PeopleService.method.listPeople, {}, signal), [call]));
  return (
    <main className="wide" id="main">
      <div className="head">
        <div>
          <h1 tabIndex={-1}>People</h1>
          <p className="lead">Everybody who has signed in here. You see this page because you are an operator.</p>
        </div>
        {reading.data && <AsOf reading={reading} />}
      </div>
      <PartBody reading={reading} age={false}>
        {(list) => <PeopleList list={list} {...props} />}
      </PartBody>
    </main>
  );
}

const SORT_WORDS: Record<Sort, { head: string; by: string; first: [string, string] }> = {
  name: { head: 'Name', by: 'name', first: ['', 'the last first'] },
  signins: { head: 'Sign-ins', by: 'sign-ins', first: ['the fewest first', 'the most first'] },
  agents: { head: 'Agents', by: 'agents', first: ['the fewest first', 'the most first'] },
  seen: { head: 'Last at the identity provider', by: 'last sign-in at the identity provider', first: ['the oldest first', 'the newest first'] },
};

function showWords(show: Show, unknown: number): string {
  const words: Record<Show, string> = {
    all: 'All',
    in: 'Signed in',
    agents: 'With agents',
    blocked: unknown > 0 ? 'Blocked or not known' : 'Blocked',
    quiet: 'No provider sign-in for 30 days',
    unknown: 'Not known if blocked',
  };
  return words[show];
}

function PeopleList({ list, choices, words, onWords, onChoose }: { list: ListPeopleResponse } & Props) {
  const id = useId();
  const { now } = useConsole();
  const directories = useMemo(() => [...new Set(list.people.map((p) => directory(p.account)).filter(Boolean))].sort(), [list]);
  const inside = choices.from ? list.people.filter((p) => directory(p.account) === choices.from) : list.people;
  const chosen = inside.filter((p) => shows(p, choices.show, now) && matches(p, words));
  const found = sorted(chosen, choices.sort, choices.desc);
  // Counts that the console did not give are left out: the filters and the columns for them too.
  const counted = { signins: list.people.some((p) => p.signIns !== undefined), agents: list.people.some((p) => p.agents !== undefined) };
  const uncounted = inside.filter((p) => (choices.show === 'in' ? p.signIns : choices.show === 'agents' ? p.agents : 0) === undefined).length;
  const unknown = inside.filter((p) => p.blocked === Blocked.UNSPECIFIED).length;
  const filters = SHOWS.filter((s) => {
    if (s === choices.show) return true;
    if (s === 'in') return counted.signins;
    if (s === 'agents') return counted.agents;
    return s !== 'unknown' || unknown > 0;
  });
  const searching = choices.show !== 'all' || choices.from !== '' || words.trim() !== '';
  const total = list.people.length;
  const sortBy = (sort: Sort) => {
    // The first press on a number or a time shows the most or the newest first.
    onChoose({ ...choices, sort, desc: choices.sort === sort ? !choices.desc : sort !== 'name' });
  };
  const clear = () => {
    onWords('');
    onChoose({ ...CHOICES, sort: choices.sort, desc: choices.desc });
  };
  const columns: Sort[] = ['name', ...(counted.signins ? (['signins'] as const) : []), ...(counted.agents ? (['agents'] as const) : []), 'seen'];
  const order = SORT_WORDS[choices.sort].first[choices.desc ? 1 : 0];
  return (
    <>
      <div className="tools">
        <div className="field">
          <label htmlFor={id}>Search in this list</label>
          <input
            id={id}
            type="search"
            autoComplete="off"
            spellCheck={false}
            value={words}
            onChange={(e) => onWords(e.target.value)}
            aria-describedby={`${id}-help`}
          />
          <p className="help" id={`${id}-help`}>
            By name, address or account
          </p>
        </div>
        {(directories.length > 1 || choices.from) && (
          <div className="field from">
            <label htmlFor={`${id}-from`}>From</label>
            <select id={`${id}-from`} value={choices.from} onChange={(e) => onChoose({ ...choices, from: e.target.value })}>
              <option value="">every directory</option>
              {[...new Set([...directories, choices.from])].filter(Boolean).map((d) => (
                <option key={d} value={d}>
                  {d}
                </option>
              ))}
            </select>
          </div>
        )}
        <div className="field sort">
          <label htmlFor={`${id}-sort`}>Sort by</label>
          <select
            id={`${id}-sort`}
            value={`${choices.sort} ${choices.desc}`}
            onChange={(e) => {
              const [sort, desc] = e.target.value.split(' ');
              onChoose({ ...choices, sort: sort as Sort, desc: desc === 'true' });
            }}
          >
            {columns.flatMap((s) =>
              [s !== 'name', s === 'name'].map((desc) => (
                <option key={`${s} ${desc}`} value={`${s} ${desc}`}>
                  {capital(SORT_WORDS[s].by)}
                  {SORT_WORDS[s].first[desc ? 1 : 0] && `, ${SORT_WORDS[s].first[desc ? 1 : 0]}`}
                </option>
              )),
            )}
          </select>
        </div>
        <fieldset className="chips">
          <legend className="hidden">Show</legend>
          <span aria-hidden="true">Show</span>
          {filters.map((s) => (
            <button key={s} type="button" aria-pressed={choices.show === s} onClick={() => onChoose({ ...choices, show: s })}>
              {showWords(s, unknown)} <span>{inside.filter((p) => shows(p, s, now)).length}</span>
            </button>
          ))}
        </fieldset>
      </div>
      <div className="status">
        <p>
          <span role="status">
            {searching
              ? `${found.length} of ${list.more ? 'at least ' : ''}${count(total, 'person', 'people')}`
              : `${capital(count(total, 'person', 'people'))}${list.more ? ' listed' : ''}`}
          </span>
          , sorted by {SORT_WORDS[choices.sort].by}
          {order && `, ${order}`}
          {uncounted > 0 && `. For ${count(uncounted, 'person', 'people')} this is not known`}
        </p>
        {searching && (
          <button type="button" className="quiet" onClick={clear}>
            Clear search and filters
          </button>
        )}
      </div>
      {list.more && (
        <div className="note" data-note="more">
          <p>
            <strong>Not everybody is in this list.</strong> There are more people than one list takes, and it is not sure who is left out. The search looks only
            at who is listed. The command <code>sluis persons</code> works for somebody who is not here.
          </p>
        </div>
      )}
      {found.length > 0 && <Table people={found} choices={choices} columns={columns} sortBy={sortBy} />}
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

function Table({ people, choices, columns, sortBy }: { people: Person[]; choices: Choices; columns: Sort[]; sortBy: (s: Sort) => void }) {
  const head = (sort: Sort, className?: string) => (
    <th scope="col" className={className} aria-sort={choices.sort === sort ? (choices.desc ? 'descending' : 'ascending') : undefined}>
      {/* A narrow screen has no head to see, and a table still names its columns. */}
      <span className="th-word">{SORT_WORDS[sort].head}</span>
      <button type="button" onClick={() => sortBy(sort)}>
        {SORT_WORDS[sort].head}
        <span aria-hidden="true">{choices.sort === sort ? (choices.desc ? ' ↓' : ' ↑') : ''}</span>
      </button>
    </th>
  );
  // The arrows go from one name to the next; Enter on a name opens the person, as on every link.
  const arrows = (e: KeyboardEvent<HTMLTableSectionElement>) => {
    const step = e.key === 'ArrowDown' ? 1 : e.key === 'ArrowUp' ? -1 : 0;
    const names = [...e.currentTarget.querySelectorAll<HTMLElement>('.c-name a')];
    const at = names.indexOf(document.activeElement as HTMLElement);
    if (!step || at < 0) return;
    e.preventDefault();
    names[at + step]?.focus();
  };
  return (
    <div className="table">
      <table>
        <thead>
          <tr>
            {head('name')}
            <th scope="col">Address</th>
            <th scope="col">Account</th>
            {columns.includes('signins') && head('signins', 'c-num')}
            {columns.includes('agents') && head('agents', 'c-num')}
            {head('seen')}
          </tr>
        </thead>
        <tbody onKeyDown={arrows}>
          {people.map((p) => (
            <PersonRow key={p.account} person={p} columns={columns} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

function PersonRow({ person, columns }: { person: Person; columns: Sort[] }) {
  const { go } = useConsole();
  const email = plain(person.email);
  const address = personAddress(person.account);
  // The whole row opens the person for a pointer. The keyboard has the link of the name.
  const open = (e: MouseEvent) => {
    if ((e.target as Element).closest('a, button') || e.button !== 0 || String(getSelection()) !== '') return;
    go(address);
  };
  return (
    <tr onClick={open}>
      <td className="c-name">
        <Link to={address}>
          <bdi>{called(person)}</bdi>
        </Link>
        {person.you && <span className="badge plain">You</span>}
        {person.blocked === Blocked.YES && <span className="badge held">Blocked</span>}
        {person.blocked === Blocked.UNSPECIFIED && <span className="badge unknown">Not known if blocked</span>}
        {person.blocked === Blocked.YES && (
          <span className="why">
            <HoldLine hold={person.hold} />
          </span>
        )}
      </td>
      <td className="c-mail">
        <bdi>{cut(email, 80, 'middle')}</bdi>
      </td>
      <td className="c-account">
        <code>
          <bdi>{cut(plain(person.account), 80, 'middle')}</bdi>
        </code>
      </td>
      {columns.includes('signins') && <Count n={person.signIns} what="sign-in" />}
      {columns.includes('agents') && <Count n={person.agents} what="agent" />}
      <td className="c-seen">
        <span className="narrow">At the identity provider: </span>
        {/* A sign-in with a passkey does not move this time. */}
        {person.seenAt ? <When at={person.seenAt} /> : 'not known'}
      </td>
    </tr>
  );
}

function Count({ n, what }: { n: number | undefined; what: string }) {
  return (
    <td className={n === 0 ? 'c-num zero' : 'c-num'}>
      <span className="broad">{n ?? 'not known'}</span>
      <span className="narrow">{n === undefined ? `${what}s not known` : count(n, what)}</span>
    </td>
  );
}
