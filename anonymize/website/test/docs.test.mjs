// Expected values come from openapi.json, not from the parser, so content that
// the page drops fails here.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { after, before, test } from 'node:test';
import { createServer } from 'vite';

const spec = JSON.parse(await readFile(new URL('../public/openapi.json', import.meta.url), 'utf8'));
const operations = Object.entries(spec.paths).flatMap(([path, methods]) =>
  Object.entries(methods).map(([method, operation]) => ({ path, method, operation })),
);

let server, page, html;
before(async () => {
  server = await createServer({
    root: new URL('..', import.meta.url).pathname,
    appType: 'custom',
    logLevel: 'error',
    server: { middlewareMode: true, hmr: false, ws: false },
  });
  page = await server.ssrLoadModule('/test/render.tsx');
  html = page.renderDocs();
});
after(() => server?.close());

const text = (markup) =>
  markup
    .replace(/<[^>]+>/g, ' ')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#x27;/g, "'")
    .replace(/&amp;/g, '&')
    .replace(/\s+/g, ' ');

/** Words of a Markdown source, without its markers. */
const words = (markdown) =>
  markdown
    .replace(/^```\w*$|^#+ |^- |^\d+\. |^\|[-|]+\|$|\*\*|`/gm, ' ')
    .replace(/\|/g, ' ')
    .split(/\s+/)
    .filter(Boolean);

const article = (id) => {
  const found = html
    .split('<article')
    .slice(1)
    .map((part) => part.split('</article>')[0])
    .find((part) => part.includes(`id="${id}"`));
  assert.ok(found, `no entry with the fragment ${id}`);
  return found;
};

const fragment = ({ method, path }) =>
  `${method}-${path}`.replace(/[^A-Za-z0-9]+/g, '-').replace(/-$/, '');

function assertFields(markup, schema) {
  const rows = markup.split('<tr').map(text);
  for (const [name, property] of Object.entries(schema.properties)) {
    const row = rows.find((cells) => cells.replace(/^[^>]*>/, '').trim().split(' ')[0] === name);
    assert.ok(row, `field ${name} is missing`);
    assert.ok(row.includes(schema.required?.includes(name) ? '必須' : '任意'), `${name}: required`);
    if ('default' in property) {
      assert.ok(row.includes(JSON.stringify(property.default)), `${name}: default`);
    }
    if (property.description) assert.ok(row.includes(property.description), `${name}: description`);
    const types = JSON.stringify(property).matchAll(/"(?:type|\$ref)":"([^"]+)"/g);
    for (const [, type] of types) {
      assert.ok(row.includes(type.split('/').pop()), `${name}: type ${type}`);
    }
    const options = [property, ...(property.anyOf ?? [])];
    for (const type of [...options, ...options.flatMap(({ items }) => items ?? [])]) {
      for (const [key, unit] of [
        ['minLength', '文字以上'],
        ['maxLength', '文字以下'],
        ['minimum', '以上'],
        ['maximum', '以下'],
        ['minItems', '個以上'],
        ['maxItems', '個以下'],
      ]) {
        const limit = `${type[key]?.toLocaleString('ja-JP')} ${unit}`;
        if (key in type) assert.ok(row.includes(limit), `${name}: ${key}`);
      }
      if (type.pattern) assert.ok(row.includes(type.pattern), `${name}: pattern`);
    }
    if (property.anyOf) {
      assert.equal(row.split(' または ').length, property.anyOf.length, `${name}: anyOf`);
    }
  }
}

test('shows the overview', () => {
  const content = text(html);
  assert.ok(content.includes(spec.info.title));
  assert.ok(content.includes(spec.info.version));
  assert.ok(html.includes(`href="${spec.info.contact.url}"`));
  for (const word of words(spec.info.description)) assert.ok(content.includes(word), word);
});

test('shows every method of every path', () => {
  assert.ok(operations.length > 0);
  for (const entry of operations) {
    const { path, method, operation } = entry;
    const markup = article(fragment(entry));
    const content = text(markup);
    const has = (value) =>
      assert.ok(content.includes(value), `${method} ${path}: ${value} is missing`);

    assert.match(markup, new RegExp(`id="${fragment(entry)}"[^>]*>${method.toUpperCase()}<`));
    has(path);
    has(operation.summary);
    words(operation.description).forEach(has);
    for (const parameter of operation.parameters ?? []) {
      assertFields(markup, {
        properties: { [parameter.name]: parameter.schema },
        required: parameter.required ? [parameter.name] : [],
      });
    }
    for (const [status, response] of Object.entries(operation.responses)) {
      has(status);
      has(response.description);
      for (const [type, { schema }] of Object.entries(response.content ?? {})) {
        has(type);
        if (schema.$ref) has(schema.$ref.split('/').pop());
      }
    }
    for (const requirement of operation.security ?? []) Object.keys(requirement).forEach(has);
    if (!operation.security) has('認証の指定はありません');
    const body = operation.requestBody?.content['application/json'].schema.$ref.split('/').pop();
    if (body) assertFields(markup, spec.components.schemas[body]);
  }
});

test('shows every schema', () => {
  for (const [name, schema] of Object.entries(spec.components.schemas)) {
    const start = html.indexOf(`id="schema-${name}"`);
    assert.ok(start > 0, name);
    assertFields(html.slice(start).split('</table>')[0], schema);
  }
});

test('shows one curl example per entry', () => {
  for (const { path, method, operation } of operations) {
    const content = text(article(fragment({ path, method })));
    assert.equal(content.split('curl -X ').length - 1, 1, `${method} ${path}`);
    if (operation.requestBody) {
      const body = JSON.parse(/-d '(.*?)'/.exec(content)[1]);
      const name = operation.requestBody.content['application/json'].schema.$ref.split('/').pop();
      const { properties, required = [] } = spec.components.schemas[name];
      for (const key of required) assert.ok(key in body, `${path}: ${key}`);
      for (const key of Object.keys(body)) assert.ok(key in properties, `${path}: ${key}`);
      assert.ok(content.includes(`curl -X POST "https://anonymize.plenoai.com${path}"`));
      assert.equal(content.includes('Authorization: Bearer $TOKEN'), 'security' in operation);
    }
  }
});

test('has unique fragments, working fragment links and an ordered outline', () => {
  const ids = [...html.matchAll(/ id="([^"]+)"/g)].map(([, id]) => id);
  assert.equal(new Set(ids).size, ids.length);
  for (const [, target] of html.matchAll(/href="#([^"]+)"/g)) assert.ok(ids.includes(target), target);

  const levels = [...html.matchAll(/<h([1-6])/g)].map(([, level]) => Number(level));
  assert.equal(levels.filter((level) => level === 1).length, 1);
  assert.equal(levels[0], 1);
  levels.reduce((previous, level) => {
    assert.ok(level <= previous + 1, `h${previous} is followed by h${level}`);
    return level;
  });
});

const analyze = (s) => s.paths['/api/analyze'].post;
const textField = (s) => s.components.schemas.AnalyzeRequest.properties.text;
const unsupported = {
  'top-level key': (s) => (s.webhooks = {}),
  'OpenAPI version': (s) => (s.openapi = '3.0.3'),
  'path key': (s) => (s.paths['/api/analyze'].parameters = []),
  'operation key': (s) => (analyze(s).deprecated = true),
  'parameter location': (s) =>
    (s.paths['/api/openai/{path}'].get.parameters[0].in = 'query'),
  'media type': (s) => (analyze(s).requestBody.content = { 'text/plain': { schema: {} } }),
  'second media type': (s) =>
    (analyze(s).responses['200'].content['text/plain'] = { schema: {} }),
  'response header': (s) => (analyze(s).responses['200'].headers = {}),
  'security scheme': (s) => (s.components.securitySchemes = { Key: { type: 'apiKey' } }),
  'schema keyword': (s) => (textField(s).format = 'email'),
  'keyword value': (s) => (textField(s).maxLength = '5'),
  'keyword of another type': (s) => (textField(s).minimum = 1),
  'schema composition': (s) => {
    const field = textField(s);
    delete field.type;
    field.oneOf = [{ type: 'string' }];
  },
  'schema type': (s) => (textField(s).type = 'number'),
  'unresolved $ref': (s) =>
    (s.components.schemas.HTTPValidationError.properties.detail.items.$ref = '#/nowhere'),
  'component kind': (s) => (s.components.examples = {}),
};

test('accepts the current specification', () => {
  assert.doesNotThrow(() => page.parseSpec(spec));
});

// The server declares no authentication, so the page cannot cover this syntax.
test('reads bearer authentication', () => {
  const changed = structuredClone(spec);
  changed.components.securitySchemes = { Token: { type: 'http', scheme: 'bearer' } };
  analyze(changed).security = [{ Token: [] }];
  const [operation] = page
    .parseSpec(changed)
    .tags.flatMap(({ operations }) => operations)
    .filter(({ path }) => path === '/api/analyze');
  assert.equal(operation.auth.name, 'Token');
  assert.ok(operation.curl.includes('Authorization: Bearer $TOKEN'));
});

for (const [name, change] of Object.entries(unsupported)) {
  test(`rejects an unsupported ${name}`, () => {
    const changed = structuredClone(spec);
    change(changed);
    assert.throws(() => page.parseSpec(changed), /^Error: openapi\.json: /);
  });
}

test('renders the Markdown subset without interpreting HTML', () => {
  const markup = page.renderMarkdown('## A\ntext **b** `c`\n- d\n\n1. e\n\n<img src=x>');
  assert.match(markup, /<h2[^>]*>A<\/h2><p>text <strong[^>]*>b<\/strong> <code[^>]*>c<\/code><\/p>/);
  assert.match(markup, /<ul[^>]*><li>d<\/li><\/ul><ol[^>]*><li>e<\/li><\/ol>/);
  assert.match(markup, /<p>&lt;img src=x&gt;<\/p>/);
});

for (const source of [
  '[a](https://example.com)',
  '*a*',
  '_a_',
  '> a',
  '- a\n  - b',
  '* a',
  '---',
  '```js\nunclosed',
  '| a |',
]) {
  test(`rejects unsupported Markdown ${JSON.stringify(source)}`, () => {
    assert.throws(() => page.renderMarkdown(source), /Unsupported Markdown/);
  });
}
