// Puts the page's status in its first paragraph, so it reaches the rendered
// page and llms.txt, llms-full.txt and llms-small.txt (which are built from
// the rendered content). The paragraph carries the class `sluis-status-note`;
// src/styles/status.css hides it on the HTML page, where the badge says the
// same thing, and the llms output keeps it.
//
// Astro's Markdown processor is Sätteri, so this is a Sätteri mdast plugin
// (the equivalent of a remark plugin); a factory is called once per document.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { HOME_STATE } from './home-state.mjs';

const IN_TEST =
  'sluis version 2 is in test: it runs, but not yet for work you depend on. This page may describe more than is released.';
export const STATUS_TEXT = { target: IN_TEST, partial: IN_TEST };

// The `status:` value in a document's front matter, or undefined.
function statusOf(text) {
  const fm = /^---\r?\n([\s\S]*?)\r?\n---(\r?\n|$)/.exec(text);
  const m = fm && /^status:[ \t]*["']?(\w+)["']?[ \t]*$/m.exec(fm[1]);
  return m ? m[1] : undefined;
}

export function statusPlugin({ fileURL, source, data }) {
  // Pages under docs/ only; the front matter is read from the source, or from
  // the file when the processor hands over the body alone.
  const frontmatter = data.astro?.frontmatter?.status;
  let status = typeof frontmatter === 'string' ? frontmatter : statusOf(source);
  if (!status && fileURL?.protocol === 'file:') {
    try {
      status = statusOf(readFileSync(fileURLToPath(fileURL), 'utf8'));
    } catch {
      return null;
    }
  }
  // The home page (the one splash page) says the state of both versions instead.
  const home = /^template:[ \t]*splash[ \t]*$/m.test(source) || data.astro?.frontmatter?.template === 'splash';
  const text = home ? HOME_STATE : STATUS_TEXT[status];
  if (!text) return null;
  return {
    name: 'sluis-status',
    before(root, ctx) {
      ctx.prependChild(root, {
        type: 'paragraph',
        data: { hName: 'p', hProperties: { class: 'sluis-status-note' } },
        children: home
          ? [{ type: 'text', value: text }]
          : [
              { type: 'text', value: `${text} ` },
              { type: 'link', url: '/what-works/', children: [{ type: 'text', value: 'What works' }] },
              { type: 'text', value: ' lists each function as released, in the next release or planned.' },
            ],
      });
    },
  };
}
