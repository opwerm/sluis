import type { Duration, Timestamp } from '@bufbuild/protobuf/wkt';

// Times are shown in the time zone of the browser, in words that need no calendar for today and yesterday.

const LAST = 253_402_300_799n; // the end of the year 9999

/** The time as a Date, or nothing when it is absent or no time that can be shown. */
export function dateOf(t: Timestamp | undefined): Date | undefined {
  if (!t || t.seconds <= 0n || t.seconds > LAST) return undefined;
  return new Date(Number(t.seconds) * 1000 + Math.floor(t.nanos / 1_000_000));
}

const clockFormat = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });

export function clock(d: Date): string {
  return clockFormat.format(d);
}

/** "today", "yesterday", "tomorrow", "28 December", "28 December 2025". */
export function day(d: Date, now: Date): string {
  const midnight = (x: Date) => Date.UTC(x.getFullYear(), x.getMonth(), x.getDate());
  const days = (midnight(d) - midnight(now)) / 86_400_000;
  if (days === 0) return 'today';
  if (days === -1) return 'yesterday';
  if (days === 1) return 'tomorrow';
  const year = d.getFullYear() === now.getFullYear() ? undefined : 'numeric';
  return new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'long', year }).format(d);
}

/** "today, 09:12". */
export function moment(d: Date, now: Date): string {
  return `${day(d, now)}, ${clock(d)}`;
}

/** Inside a sentence: "today at 10:21", "on 27 December at 10:21". */
export function sentence(d: Date, now: Date): string {
  const when = day(d, now);
  return `${/^\d/.test(when) ? 'on ' : ''}${when} at ${clock(d)}`;
}

/** Rounded up, so that a page never says less than it is: "10 more minutes", "1 more hour". */
export function longer(d: Duration): string {
  const seconds = Number(d.seconds) + (d.nanos > 0 ? 1 : 0);
  if (seconds < 60) return seconds === 1 ? '1 more second' : `${seconds} more seconds`;
  const minutes = Math.ceil(seconds / 60);
  if (minutes < 120) return minutes === 1 ? '1 more minute' : `${minutes} more minutes`;
  return `${Math.ceil(minutes / 60)} more hours`;
}

/** The end of a time that begins now, at a whole minute and never too early. */
export function after(now: Date, d: Duration): Date {
  const end = now.getTime() + Number(d.seconds) * 1000 + Math.ceil(d.nanos / 1_000_000);
  return new Date(Math.ceil(end / 60_000) * 60_000);
}

export function zone(): string {
  return new Intl.DateTimeFormat().resolvedOptions().timeZone;
}
