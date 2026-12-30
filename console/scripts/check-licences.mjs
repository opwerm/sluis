#!/usr/bin/env node
// Every installed package is under a licence of the list, and nothing on the way is without one. `just console-licences`.
import { allowed, installed } from './packages.mjs';

const packages = installed();
if (packages.length < 10) throw new Error(`only ${packages.length} packages found: run yarn install`);
const bad = packages.filter((p) => !allowed(p.license));
for (const p of bad) console.error(`::error::${p.name} ${p.version}: the licence "${p.license}" is not allowed`);
if (bad.length) process.exit(1);
console.log(`check-licences: ${packages.length} packages, all under an allowed licence`);
