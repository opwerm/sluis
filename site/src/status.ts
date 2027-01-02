// What each page status is called and what it means, for the badge. `target` and `partial` read the same: one wording
// is true on every such page. The wording of the llms.txt paragraph is in remark-status.mjs.
const IN_TEST = {
  label: 'Version 2: in test',
  hint: 'It runs, but not yet for work you depend on. This page may describe more than is released.',
} as const;

export const STATUSES = {
  target: IN_TEST,
  partial: IN_TEST,
  page: { label: '', hint: '' },
} as const;
