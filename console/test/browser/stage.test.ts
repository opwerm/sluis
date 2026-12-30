import assert from 'node:assert/strict';
import { test } from 'node:test';
import { launch, Stage } from '../stage.ts';

// The checks of the other tests are worth something only when they can fail.

test('the stage sees a page that breaks a rule', async () => {
  const browser = await launch();
  const s = await Stage.open(browser, 390);
  try {
    await s.goto('/');
    assert.deepEqual(await s.barriers(), []);
    assert.deepEqual(s.faults, []);
    await s.page.evaluate(() => {
      const main = document.querySelector('main');
      const box = document.createElement('div');
      box.innerHTML = '<img src="/assets/none.svg"><button></button><p id="pale">Pale</p><p id="wide">Wide</p>';
      main?.append(box);
      box.querySelector<HTMLElement>('#pale')?.style.setProperty('color', '#ddd');
      box.querySelector<HTMLElement>('#wide')?.style.setProperty('width', '3000px');
      const script = document.createElement('script');
      script.textContent = 'document.title = "owned"';
      document.head.append(script);
      new Image().src = 'https://elsewhere.example.com/x.png';
    });
    await s.page.waitForTimeout(200);
    const barriers = (await s.barriers()).join('\n');
    assert.match(barriers, /img_alt/);
    assert.match(barriers, /text_contrast/);
    assert.match(barriers, /input_label|element_tabbable|aria_.*name|button/);
    assert.ok((await s.overflow()) > 0);
    assert.match(s.faults.join('\n'), /script-src/);
    assert.match(s.faults.join('\n'), /img-src https:\/\/elsewhere/);
    assert.notEqual(await s.page.title(), 'owned');
  } finally {
    await s.close();
    await browser.close();
  }
});
