import { existsSync, readFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { extname, join, normalize } from 'node:path';

// Serves the demo of a built site as the site's host does, with the headers of its _headers file: to look at it, and for its test.
//
// usage: node demo/serve.ts <built site> [port]      (the built site holds demo/ and _headers; without a port a free one is taken)

const TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript',
  '.css': 'text/css',
  '.svg': 'image/svg+xml',
  '.txt': 'text/plain',
};

/** The headers that a _headers file gives a path: its rules in order, and "! Name" takes away what an earlier one set. */
export function headersFor(file: string, path: string): Record<string, string> {
  const headers: Record<string, string> = {};
  let applies = false;
  for (const line of file.split('\n')) {
    const text = line.trim();
    if (!text || text.startsWith('#')) continue;
    if (!/^\s/.test(line)) {
      applies = text.endsWith('*') ? path.startsWith(text.slice(0, -1)) : path === text;
    } else if (applies) {
      const colon = text.indexOf(':');
      if (text.startsWith('!')) delete headers[text.slice(1).trim()];
      else headers[text.slice(0, colon)] = text.slice(colon + 1).trim();
    }
  }
  return headers;
}

export async function serve(site: string, headersFile = join(site, '_headers'), port = 0): Promise<{ server: Server; address: string }> {
  const rules = readFileSync(headersFile, 'utf8');
  const server = createServer((req, res) => {
    const path = normalize(new URL(req.url ?? '/', 'http://localhost').pathname);
    const headers = headersFor(rules, path);
    const moved = (to: string) => res.writeHead(307, { ...headers, Location: to }).end();
    const give = (status: number, type: string, body: string | Buffer) => res.writeHead(status, { ...headers, 'Content-Type': type }).end(body);
    if (path === '/') return give(200, TYPES['.html'] ?? '', '<!doctype html><title>The site</title><p>Here the site is. <a href="/demo/">The demo</a></p>');
    if (path === '/demo' || path === '/demo/index.html') return moved('/demo/');
    if (path.endsWith('.html') && path.startsWith('/demo/')) return moved(path.slice(0, -'.html'.length));
    if (path.startsWith('/demo/')) {
      // As the host does it: /demo/ is index.html, and /demo/person is person.html.
      const name = path.endsWith('/') ? `${path}index.html` : extname(path) ? path : `${path}.html`;
      const file = join(site, name);
      const type = TYPES[extname(name)];
      if (type && existsSync(file)) return give(200, type, readFileSync(file));
    }
    return give(404, 'text/plain', 'not found');
  });
  await new Promise<void>((r) => server.listen(port, '127.0.0.1', r));
  return { server, address: `http://localhost:${(server.address() as AddressInfo).port}` };
}

if (import.meta.main) {
  const [site, port] = process.argv.slice(2);
  if (!site) throw new Error('Say where the built site is.');
  const { address } = await serve(site, undefined, Number(port ?? 0));
  console.log(`The demo of the console: ${address}/demo/`);
}
