# The pages of the console

The small console of sluis ([ADR 0111](../docs/decisions/0111-a-small-console-shows-the-people-and-ends-access.md)): an operator finds a person, sees where they are signed in and which agents act for them, ends one thing or everything, blocks them, lifts the block and removes a passkey.

This folder makes a bundle of static files. A front of `entry` serves it from the root of the console's host, and the actor `console` answers the operator API under `/api/`. A release has the bundle in the package `sluis-console`. The contract between the two is `proto/sluis/console/v2alpha1/` and ["The API of the console"](../docs/reference/contracts.md#the-api-of-the-console).

## Work on it

| Recipe | What it does |
|---|---|
| `just console-dev` | The built pages on `http://localhost:24680` with a fake server and made-up people |
| `just console-check` | Everything CI checks: generated types, linter, licences, two equal builds, unit tests and browser tests |
| `just console-gen` | The types again, after a change of the contract |
| `just local-console-smoke` | The pages in a real browser against the real program: the running local installation. `tests/e2e/console/run.sh all` brings one up for it and takes it away |
| `just console-shots <folder>` | A picture of every screen, light and dark, 390 and 1440 pixels wide |
| `just site-build`, then `node demo/serve.ts ../site/dist` in this folder | The live demo as the site has it, with its headers, on a free port |

`yarn format` in this folder repairs the format.

## What is where

| Path | What it holds |
|---|---|
| `src/gen/` | The messages and methods, generated from the contract. Committed, never edited |
| `src/api.ts`, `src/reasons.ts` | One call of the API, and what the pages say for each reason of a refusal |
| `src/text.ts`, `src/time.ts`, `src/words.ts`, `src/outcome.ts` | The words, without anything of a page |
| `src/route.ts` | The addresses of the pages, and the way back after a sign-in |
| `src/shell.tsx`, `src/nav.ts`, `src/icons.tsx` | The frame of every page: the bar, the menu and its one list of entries, and the drawings |
| `src/people.tsx`, `src/person.tsx`, `src/actions.tsx` | The pages, and the questions before something ends |
| `fake/` | The fake console and its people: `core.ts` answers a call and needs nothing of Node, `server.ts` puts HTTP around it. It is never in the bundle of the product, and a test holds it to that |
| `demo/` | The live demo of the site, and nothing of the product |
| `test/real/` | The test against the real program |
| `test/scenes.ts` | Every screen, once: the accessibility check and the pictures go through this list |

## The live demo

`just site-build` (and the build that is deployed) puts a second bundle into the site as `/demo/` (`scripts/build-demo.mjs`): the same pages, on made-up people (`demo/world.ts`), with the calls answered inside the browser tab by `fake/core.ts`. The visitor starts signed in. Where the console would go to the sign-in of sluis, a page of the demo offers to start again. It shows the console and no running sluis, and it says so on every page.

- **No call leaves the page.** The policy of `/demo/*` in `site/public/_headers` has `connect-src 'none'`, and a browser test fails on any request but for the files of the demo.
- **Nothing is kept.** The people are in memory: a reload starts again.
- **The product has nothing of it.** The pages reach what answers them through `src/host.ts`, which `demo/main.tsx` changes before it draws.

## Rules

- **The policy of the console is exact.** No inline script or style, no `data:` address, no other host and no `eval`. A browser test fails on the first thing that the policy stops.
- **The pages store nothing of a person,** with one exception, in `sessionStorage`, during a sign-in: the address to go back to, and the kind of the question that was open (`end-all`, `block`, one numbered sign-in or agent, one passkey's id). Both are removed when they are taken. After the sign-in a question about all of a person opens again and is confirmed again; a numbered row is only shown, because the list may have changed. A handle is in the memory of the open question. When the sign-in at the console ends, also by time, the screen shows nobody any more; a step that the operator has confirmed still runs to its end, and the page says that nobody saw how it ended. The history of the browser is another matter: it keeps the addresses of the pages that were open, and so the accounts in them.
- **An account is behind the `#` of an address,** as in `/person#corp/1042`. A browser never sends that part, so the account is in no log and in no `Referer`, and the page can still be loaded again and sent to a colleague. An account can hold an e-mail address, so it is never in the path. The title of the window names nobody.
- **What you choose in the list is in its address; what you type is not.** The filter, the directory and the order are closed sets of words (`src/words.ts`). The search stays in the memory of the page.
- **Text from people and other systems goes through `plain`,** and is shown as text. Characters that turn the line or cannot be seen become a mark.
- **The code of a sign-in is sent once.** `src/main.tsx` takes it out of the address before anything else, and a page that is loaded again asks who is signed in. sluis ends the sign-in of a code that comes twice.
- **The second tap of a double tap is no answer.** The button of a question takes nothing until it was on the screen for 700 milliseconds. Every such button is an `Act`.
- **Whether somebody is blocked is never said in the line of the name.** A person can choose the name, so the state is a badge beside it.
- **A second step that was refused may have happened.** Whatever the reason, the page says so and reads the person again.
- **What is not known is said.** A part that failed is never an empty list, and an absent number is never 0. The list of people leaves its counts out when the console gives none.
- **The order in the document is the order that is seen,** at each width. A style sheet never moves a button.
- **A new package needs a reason.** The bundle links React and the Protobuf runtime, and nothing else. The licences are checked, and every version is exact. `yarn.lock` has no checksum of the program of esbuild, so `scripts/esbuild.mjs` has its hash for each system and stops the build when it is another one. An update of esbuild renews the list.
- **The pages work in Chrome 120, Firefox 125 and Safari 17.4, and later.** `target` in `scripts/bundle.mjs` has the same versions and says what needs them. Only Chromium is tested.
- **A new page is an entry of `MENU` in `src/nav.ts`** and its route in `src/route.ts`. The frame draws the menu from that list alone.
- **Light and dark follow the system.** The colours are tokens at the top of `src/style.css`, each checked for contrast in both.
- **A new screen goes into `test/scenes.ts`,** and a new action gets a browser test of both its steps.
