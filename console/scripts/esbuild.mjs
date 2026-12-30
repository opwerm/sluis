// The program of esbuild, checked before it runs. It writes every byte of the pages, and yarn.lock does not hold it: Yarn keeps no
// checksum of a package that is for one system only (`conditions:` there), so another program under the same version would be taken.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { root } from './packages.mjs';

/**
 * The SHA-256 of bin/esbuild in the package of each system that the pages are built on, for the version in package.json. After an update
 * of esbuild, for each of them, in an empty directory (npm compares the package with the `integrity` that the registry gives):
 *
 *   npm pack @esbuild/linux-x64@<version>
 *   tar -xOzf esbuild-linux-x64-<version>.tgz package/bin/esbuild | sha256sum
 */
export const HASHES = {
  version: '0.28.2',
  'linux-x64': 'e1698a3d5c6c0798fee4fd3b5cc816651f460c63d390a7a26ea4beb0b1884100',
  'linux-arm64': '90bd269553d258e80b19e3ccab4f98f0831f87442a2f056510ce24fd1b425fc2',
  'darwin-x64': '7fe5c9c905fff0a05d92db98929434ab4d3b6dd92d7a7688922db74380c75df3',
  'darwin-arm64': '10b6243df618d374bb2d5c9cfbe7052e1405f6aa4e53a6164f11a91b9f2e1384',
};

/** Fails unless the file is the program that the list names for this system. */
export function check(file, system = `${process.platform}-${process.arch}`) {
  const want = system === 'version' ? undefined : HASHES[system];
  const how = 'scripts/esbuild.mjs says how to renew the list.';
  if (!want) throw new Error(`esbuild: the list has no hash of the program for ${system}, so it does not run. ${how}`);
  const got = createHash('sha256').update(readFileSync(file)).digest('hex');
  if (got !== want) {
    throw new Error(
      `esbuild: ${file} is not the program of esbuild ${HASHES.version} for ${system}, so it does not run: its SHA-256 is ${got}, and the list has ${want}. ` +
        `If esbuild was updated, ${how} If not, somebody changed the program.`,
    );
  }
  return file;
}

/** The program that is installed for this system. */
export function program() {
  const esbuild = createRequire(join(root, 'package.json')).resolve('esbuild');
  return createRequire(esbuild).resolve(`@esbuild/${process.platform}-${process.arch}/bin/esbuild`);
}

/** esbuild with the checked program, and with no other: this variable is what it looks at first, once, when it is loaded. */
export async function checkedEsbuild() {
  process.env.ESBUILD_BINARY_PATH = check(program());
  return import('esbuild');
}
