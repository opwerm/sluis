// The state of versions 1 and 2 as the home page says it: the box on the first screen
// (components/home/First.astro) and the page's status paragraph (remark-status.mjs) read it
// from here. STATE_DATE is the day of publication; change it here.
export const STATE_DATE = '1 January 2027';
export const HOME_STATE = `Version 1 in service. Version 2 in test, with test data only (${STATE_DATE}).`;
