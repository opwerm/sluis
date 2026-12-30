import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { SCENES } from './scenes.ts';
import { launch, Stage, WIDTHS } from './stage.ts';

// Pictures of every screen, for a person to look at: `just console-shots <directory>`.

const out = process.argv[2];
if (!out) throw new Error('Say where the pictures go.');
const only = process.argv[3] ?? '';
mkdirSync(out, { recursive: true });
const browser = await launch();
for (const scene of SCENES.filter((x) => x.name.startsWith(only))) {
  for (const width of WIDTHS) {
    for (const colour of ['light', 'dark'] as const) {
      const s = await Stage.open(browser, width, { colour, signedIn: scene.signedIn !== false });
      await scene.show(s);
      await s.awake();
      const dialog = (await s.page.locator('dialog[open]').count()) > 0;
      await s.page.screenshot({ path: join(out, `${scene.name}-${width}-${colour}.png`), fullPage: !dialog });
      if (s.faults.length > 0) console.error(scene.name, s.faults);
      await s.close();
    }
  }
}
await browser.close();
