import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import type { Browser } from 'playwright-core';
import { SCENES } from '../scenes.ts';
import { launch, Stage, WIDTHS } from '../stage.ts';

// Every screen: the policy of the console holds, nobody is shut out, and nothing has to be scrolled sideways.

let browser: Browser;
before(async () => {
  browser = await launch();
});
after(() => browser.close());

for (const scene of SCENES) {
  for (const width of WIDTHS) {
    test(`${scene.name} at ${width}`, async () => {
      const s = await Stage.open(browser, width, { signedIn: scene.signedIn !== false });
      try {
        await scene.show(s);
        await s.awake();
        assert.equal(await s.overflow(), 0, 'the page is wider than the window');
        assert.deepEqual(s.faults, []);

        for (const colorScheme of ['light', 'dark'] as const) {
          await s.page.emulateMedia({ colorScheme });
          assert.deepEqual(await s.barriers(), [], colorScheme);
        }

        // Zoomed in: 1280 pixels at 400 %, and letters of twice the size.
        const { height } = s.page.viewportSize() ?? { height: 900 };
        await s.page.setViewportSize({ width: 320, height });
        assert.equal(await s.overflow(), 0, 'the page does not fit at 320 pixels');
        await s.page.setViewportSize({ width: 640, height });
        await s.page.evaluate(() => {
          document.documentElement.style.fontSize = '200%';
        });
        assert.equal(await s.overflow(), 0, 'the page does not fit with letters of twice the size');
      } finally {
        await s.close();
      }
    });
  }
}
