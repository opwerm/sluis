// Text that comes from people or from other systems: names, addresses, reasons, the names of programs and scopes. It is only ever
// shown as text. What this file does is for text that lies by how it looks: characters that turn the direction of the line, that
// nobody can see, or that pile up over the lines above.

// The mark in the place of a character that is not shown. A reader sees that something was there.
const MARK = '\uFFFD';

// Controls (a line break too), format characters (direction, joiners, tags, the soft hyphen), private use, half surrogates, the
// line and paragraph separators, and the letters that are drawn as nothing.
// biome-ignore lint/suspicious/noMisleadingCharacterClass: each of these is looked for by itself
const HIDDEN = /[\p{Cc}\p{Cf}\p{Co}\p{Cs}\u2028\u2029\u034F\u115F\u1160\u17B4\u17B5\u180B-\u180F\u2800\u3164\uFE00-\uFE0F\uFFA0\u{E0100}-\u{E01EF}]/gu;
const SPACES = /\p{Zs}+/gu;
const PILED = /(\p{M}{3})\p{M}+/gu;

/** The text with nothing hidden in it: a mark for each character that cannot be seen, plain spaces, at most three accents on a letter. */
export function plain(value: string): string {
  return value.normalize('NFC').replace(HIDDEN, MARK).replace(SPACES, ' ').replace(PILED, '$1').trim();
}

const letters = new Intl.Segmenter('en', { granularity: 'grapheme' });

/** At most `max` letters. An identifier is cut in the middle, because its end tells two of them apart; other text at its end. */
export function cut(value: string, max: number, where: 'end' | 'middle' = 'end'): string {
  if (value.length <= max) return value;
  const all = Array.from(letters.segment(value), (s) => s.segment);
  if (all.length <= max) return value;
  if (where === 'end')
    return `${all
      .slice(0, max - 1)
      .join('')
      .trimEnd()}…`;
  const tail = Math.floor((max - 1) / 2);
  return `${all.slice(0, max - 1 - tail).join('')}…${all.slice(-tail).join('')}`;
}

/** What a person is called on a page: the name, or the address, or the account. Never empty. The account stands beside it. */
export function called(p: { name: string; email: string; account: string }, max = 60): string {
  const name = plain(p.name) || plain(p.email);
  return name ? cut(name, max) : cut(plain(p.account), max, 'middle') || 'Somebody without an account';
}

/** The name of a program, or its client id when it has none. */
export function program(p: { client: string; name: string } | undefined, max = 60): string {
  if (!p) return 'a program that is not known';
  return cut(plain(p.name) || plain(p.client), max) || 'a program that is not known';
}

/** "1 agent", "2 agents", "no agents". */
export function count(n: number, one: string, many = `${one}s`): string {
  return n === 0 ? `no ${many}` : `${n} ${n === 1 ? one : many}`;
}

/** Joins what is there with commas, and leaves zeros out: "2 sign-ins, 1 agent". Empty when all are zero. */
export function counts(...parts: [n: number, one: string, many?: string][]): string {
  return parts
    .filter(([n]) => n > 0)
    .map(([n, one, many]) => count(n, one, many))
    .join(', ');
}

export function capital(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** For the search in a page: no case, no accents. */
export function folded(value: string): string {
  return value.normalize('NFKD').replace(/\p{M}/gu, '').toLowerCase();
}
