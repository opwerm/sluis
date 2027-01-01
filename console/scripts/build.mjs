#!/usr/bin/env node
// Builds the bundle of the console into dist/ (bundle.mjs).
//
// usage: scripts/build.mjs [out-dir]
import { join, resolve } from 'node:path';
import { bundle } from './bundle.mjs';
import { root } from './packages.mjs';

await bundle({
  out: resolve(process.argv[2] ?? join(root, 'dist')),
  script: 'src/main.tsx',
  style: 'src/style.css',
  page: 'src/index.html',
});
