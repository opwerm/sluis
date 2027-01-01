#!/usr/bin/env node
// Builds the live demo of the console (demo/) into a folder that the site serves as /demo/.
//
// usage: scripts/build-demo.mjs <out-dir>
import { resolve } from 'node:path';
import { bundle } from './bundle.mjs';

const out = process.argv[2];
if (!out) throw new Error('Say where the demo goes.');
await bundle({
  out: resolve(out),
  script: 'demo/main.tsx',
  style: 'demo/style.css',
  page: 'demo/index.html',
  base: '/demo',
  // The host serves /demo/person from person.html, so that the page of a person can be loaded again and followed as a link.
  names: ['index.html', 'person.html'],
});
