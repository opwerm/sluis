#!/usr/bin/env node
// Puts the id of the status KV namespace into the Worker configuration that the build
// generated, from the environment variable SLUIS_STATUS_KV_ID, so that the id is never
// in this repository and never in the output that one job hands to the next.
//
// wrangler.jsonc names the binding (STATUS) with a placeholder id, because Wrangler does
// not read environment variables in its configuration. The Cloudflare adapter writes the
// configuration to deploy to <output>/wrangler.json (and points .wrangler/deploy/config.json
// at it), and `wrangler deploy` uses that file. The deploy job of site.yaml runs this just
// before the deploy, with the id from a secret of its environment; `just site-workers`
// runs it with a fake id, to exercise this path and `wrangler deploy --dry-run`.
//
// A value that is not a namespace id fails. The value is never printed.
//
// usage: SLUIS_STATUS_KV_ID=<id> site/scripts/set-kv-id.mjs [dist]
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const BINDING = 'STATUS';
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const file = join(resolve(root, process.argv[2] ?? 'site/dist/client'), 'wrangler.json');
const fail = (m) => { console.error(`set-kv-id: ${m}`); process.exit(1); };

const id = process.env.SLUIS_STATUS_KV_ID?.trim() ?? '';
if (!/^[0-9a-f]{32}$/.test(id)) fail('SLUIS_STATUS_KV_ID is not a KV namespace id (32 lowercase hexadecimal characters)');
const config = JSON.parse(readFileSync(file, 'utf8'));
const kv = (config.kv_namespaces ?? []).filter((n) => n.binding === BINDING);
if (kv.length !== 1) fail(`${file} declares ${kv.length} KV namespaces named ${BINDING}; wrangler.jsonc must declare exactly one`);
kv[0].id = id;
writeFileSync(file, JSON.stringify(config));
console.log(`set-kv-id: the ${BINDING} binding has the id from SLUIS_STATUS_KV_ID`);
