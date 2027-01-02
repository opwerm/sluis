import type { IconName } from './icons.tsx';
import type { Route } from './route.ts';

// The menu, in one place. A section gets an entry when its pages work, and a name above its group when there is more than one.

export interface Entry {
  label: string;
  to: string;
  icon: IconName;
  /** The pages that belong to it: the menu marks it while one of them is shown. */
  pages: Route['page'][];
}

export interface Group {
  title?: string;
  entries: Entry[];
}

export const MENU: Group[] = [{ entries: [{ label: 'People', to: '/', icon: 'people', pages: ['people', 'person'] }] }];
