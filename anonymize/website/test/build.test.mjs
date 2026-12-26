// GitHub Pages serves files only, so every client-side route needs its own page.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { build } from 'vite';

const root = new URL('..', import.meta.url).pathname;

test('builds a page for every route under the deployed base', async () => {
  const app = await readFile(new URL('../src/App.tsx', import.meta.url), 'utf8');
  const routes = [...app.matchAll(/<Route path="\/([^"]*)"/g)].map(([, route]) => route);
  assert.ok(routes.includes('') && routes.includes('playground'));

  const { output } = await build({ root, logLevel: 'error', build: { write: false } });
  const files = new Map(output.map((file) => [file.fileName, file]));
  const page = files.get('index.html').source;
  const urls = [...page.matchAll(/(?:src|href)="([^"]+)"/g)].map(([, url]) => url);
  assert.ok(urls.length > 0);
  for (const url of urls) assert.ok(url.startsWith('/pleno-dlp/anonymize/'), url);
  for (const route of routes) {
    const name = route ? `${route}/index.html` : 'index.html';
    assert.equal(files.get(name)?.source, page, name);
  }
});
