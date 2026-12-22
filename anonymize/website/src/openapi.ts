// Turns public/openapi.json into the model that DocsPage renders. It accepts
// only the syntax the page can show and throws on anything else, so a new
// construct fails the tests instead of disappearing from the page.

type Json = Record<string, unknown>;

/** The JSON Schema keywords that restrict a value. */
export interface Limits {
  minLength?: number;
  maxLength?: number;
  pattern?: string;
  minimum?: number;
  maximum?: number;
  minItems?: number;
  maxItems?: number;
}

export type SchemaType =
  | { kind: 'any' }
  | { kind: 'primitive'; name: string; limits: Limits }
  | { kind: 'array'; items: SchemaType; limits: Limits }
  | { kind: 'map'; values: SchemaType }
  | { kind: 'ref'; name: string }
  | { kind: 'union'; options: SchemaType[] };

export interface Field {
  name: string;
  type: SchemaType;
  required: boolean;
  defaultValue?: unknown;
  description?: string;
}

export interface ObjectSchema {
  name: string;
  id: string;
  description?: string;
  fields: Field[];
}

export interface Operation {
  /** The fragment of the first method; it identifies the whole entry. */
  id: string;
  methods: { name: string; id: string }[];
  path: string;
  tag: string;
  summary: string;
  description: string;
  auth?: { name: string; scheme: string; description?: string };
  parameters: (Field & { in: string })[];
  requestBody?: { contentType: string; required: boolean; schema: ObjectSchema };
  responses: {
    status: string;
    description: string;
    content?: { contentType: string; type: SchemaType };
  }[];
  /** Absent when the description already carries a curl example. */
  curl?: string;
}

export interface ApiReference {
  title: string;
  version: string;
  description: string;
  contact: { name: string; url: string };
  tags: { name: string; operations: Operation[] }[];
  schemas: ObjectSchema[];
}

export const BASE_URL = 'https://anonymize.plenoai.com';

const METHODS = ['get', 'put', 'post', 'delete', 'options', 'head', 'patch', 'trace'];
const PRIMITIVES = ['string', 'integer', 'null'];
const LIMITS: Record<string, (keyof Limits)[]> = {
  string: ['minLength', 'maxLength', 'pattern'],
  integer: ['minimum', 'maximum'],
  array: ['minItems', 'maxItems'],
};
const SCHEMA_REF = '#/components/schemas/';

function fail(where: string, problem: string): never {
  throw new Error(`openapi.json: ${where}: ${problem}`);
}

function object(value: unknown, where: string, allowed?: string[]): Json {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    fail(where, 'expected an object');
  }
  const unknown = allowed && Object.keys(value).filter((key) => !allowed.includes(key));
  if (unknown?.length) fail(where, `unsupported: ${unknown.join(', ')}`);
  return value as Json;
}

function array(value: unknown, where: string): unknown[] {
  return Array.isArray(value) ? value : fail(where, 'expected an array');
}

function string(value: unknown, where: string): string {
  return typeof value === 'string' ? value : fail(where, 'expected a string');
}

function optionalString(value: unknown, where: string): string | undefined {
  return value === undefined ? undefined : string(value, where);
}

function optionalNumber(value: unknown, where: string): number | undefined {
  return value === undefined || typeof value === 'number' ? value : fail(where, 'expected a number');
}

function boolean(value: unknown, where: string): boolean {
  if (value === undefined) return false;
  return typeof value === 'boolean' ? value : fail(where, 'expected a boolean');
}

const slug = (text: string) => text.replace(/[^A-Za-z0-9]+/g, '-').replace(/^-|-$/g, '');

export const schemaId = (name: string) => `schema-${name}`;

// `title` repeats the field name in generated specifications, so it is accepted
// but not displayed.
const ANNOTATIONS = ['title', 'description', 'default'];

function parseLimits(schema: Json, type: string, where: string): Limits {
  const keys = LIMITS[type] ?? [];
  object(schema, where, [...ANNOTATIONS, 'type', ...(type === 'array' ? ['items'] : []), ...keys]);
  return Object.fromEntries(
    keys.map((key) => [
      key,
      (key === 'pattern' ? optionalString : optionalNumber)(schema[key], `${where}.${key}`),
    ]),
  );
}

function parseType(value: unknown, where: string, schemas: Json): SchemaType {
  const schema = object(value, where);
  const allow = (...keys: string[]) => object(schema, where, [...ANNOTATIONS, ...keys]);

  if ('$ref' in schema) {
    allow('$ref');
    const ref = string(schema.$ref, where);
    const name = ref.slice(SCHEMA_REF.length);
    if (!ref.startsWith(SCHEMA_REF) || !(name in schemas)) fail(where, `unresolved $ref ${ref}`);
    return { kind: 'ref', name };
  }
  if ('anyOf' in schema) {
    allow('anyOf');
    const options = array(schema.anyOf, where);
    return {
      kind: 'union',
      options: options.map((option, i) => parseType(option, `${where}.anyOf[${i}]`, schemas)),
    };
  }
  if (!('type' in schema)) {
    allow();
    return { kind: 'any' };
  }
  if (schema.type === 'array') {
    return {
      kind: 'array',
      limits: parseLimits(schema, 'array', where),
      items: parseType(schema.items, `${where}.items`, schemas),
    };
  }
  if (schema.type === 'object') {
    // Objects with named properties are supported as components only.
    allow('type', 'additionalProperties');
    const values = schema.additionalProperties;
    return {
      kind: 'map',
      values:
        // JSON Schema allows any value when the keyword is absent.
        values === true || values === undefined
          ? { kind: 'any' }
          : parseType(values, `${where}.additionalProperties`, schemas),
    };
  }
  const name = string(schema.type, `${where}.type`);
  if (!PRIMITIVES.includes(name)) fail(where, `unsupported type ${name}`);
  return { kind: 'primitive', name, limits: parseLimits(schema, name, where) };
}

function parseField(
  name: string,
  value: unknown,
  required: boolean,
  where: string,
  schemas: Json,
): Field {
  const schema = object(value, where);
  return {
    name,
    type: parseType(schema, where, schemas),
    required,
    defaultValue: schema.default,
    description: optionalString(schema.description, where),
  };
}

function parseObjectSchema(name: string, schemas: Json): ObjectSchema {
  const where = `components.schemas.${name}`;
  const schema = object(schemas[name], where, [
    'type',
    'title',
    'description',
    'properties',
    'required',
  ]);
  if (schema.type !== 'object') fail(where, 'only object schemas are supported');
  const properties = object(schema.properties, `${where}.properties`);
  const required = array(schema.required ?? [], `${where}.required`);
  const undefinedField = required.find((key) => !(String(key) in properties));
  if (undefinedField !== undefined) fail(where, `required field ${undefinedField} is not defined`);
  return {
    name,
    id: schemaId(name),
    description: optionalString(schema.description, where),
    fields: Object.entries(properties).map(([key, property]) =>
      parseField(key, property, required.includes(key), `${where}.properties.${key}`, schemas),
    ),
  };
}

function parseContent(value: unknown, where: string, schemas: Json) {
  const entries = Object.entries(object(value, where));
  if (entries.length !== 1) fail(where, 'expected exactly one media type');
  const [contentType, media] = entries[0];
  if (contentType !== 'application/json') fail(where, `unsupported media type ${contentType}`);
  const { schema } = object(media, where, ['schema']);
  return { contentType, type: parseType(schema, `${where}.schema`, schemas) };
}

function parseAuth(value: unknown, where: string, securitySchemes: Json): Operation['auth'] {
  if (value === undefined) return undefined;
  const requirements = array(value, where);
  if (requirements.length !== 1) fail(where, 'expected exactly one requirement');
  const entries = Object.entries(object(requirements[0], where));
  if (entries.length !== 1) fail(where, 'expected exactly one scheme');
  const [name, scopes] = entries[0];
  if (array(scopes, where).length) fail(where, 'scopes are not supported');
  const scheme = object(securitySchemes[name], `components.securitySchemes.${name}`);
  return {
    name,
    scheme: string(scheme.scheme, where),
    description: optionalString(scheme.description, where),
  };
}

function sampleValue(type: SchemaType, schemas: ObjectSchema[]): unknown {
  switch (type.kind) {
    case 'any':
    case 'map':
      return {};
    case 'array':
      return [sampleValue(type.items, schemas)];
    case 'union':
      return sampleValue(type.options[0], schemas);
    case 'ref':
      return sampleBody(schemas.find(({ name }) => name === type.name)!, schemas);
    case 'primitive':
      return { string: 'string', integer: 0, null: null }[type.name];
  }
}

// Required fields and fields with a default. A schema that requires nothing
// also gets its first field, because the defaults alone say nothing to process.
function sampleBody(schema: ObjectSchema, schemas: ObjectSchema[]): Json {
  const anyRequired = schema.fields.some(({ required }) => required);
  return Object.fromEntries(
    schema.fields
      .filter(
        ({ required, defaultValue }, i) =>
          required || defaultValue !== undefined || (!anyRequired && i === 0),
      )
      .map(({ name, type, defaultValue }) => [name, defaultValue ?? sampleValue(type, schemas)]),
  );
}

function curlExample(
  method: string,
  path: string,
  authenticated: boolean,
  body: Operation['requestBody'],
  schemas: ObjectSchema[],
): string {
  const lines = [`curl -X ${method} "${BASE_URL}${path}"`];
  if (authenticated) lines.push('-H "Authorization: Bearer $TOKEN"');
  if (body) {
    const json = JSON.stringify(sampleBody(body.schema, schemas)).replace(/'/g, "'\\''");
    lines.push(`-H "Content-Type: ${body.contentType}"`, `-d '${json}'`);
  }
  return lines.join(' \\\n  ');
}

export function parseSpec(input: unknown): ApiReference {
  const spec = object(input, 'root', ['openapi', 'info', 'paths', 'components']);
  if (!string(spec.openapi, 'openapi').startsWith('3.1.')) fail('openapi', 'expected version 3.1');

  const info = object(spec.info, 'info', ['title', 'description', 'version', 'contact']);
  const contact = object(info.contact, 'info.contact', ['name', 'url']);
  const components = object(spec.components, 'components', ['schemas', 'securitySchemes']);
  const rawSchemas = object(components.schemas, 'components.schemas');
  const schemas = Object.keys(rawSchemas).map((name) => parseObjectSchema(name, rawSchemas));

  const securitySchemes = object(components.securitySchemes ?? {}, 'components.securitySchemes');
  for (const [name, value] of Object.entries(securitySchemes)) {
    const where = `components.securitySchemes.${name}`;
    const scheme = object(value, where, ['type', 'scheme', 'description']);
    if (scheme.type !== 'http' || scheme.scheme !== 'bearer') {
      fail(where, 'only HTTP bearer authentication is supported');
    }
  }

  const parseOperation = (path: string, method: string, value: unknown): Operation => {
    const where = `${method.toUpperCase()} ${path}`;
    const raw = object(value, where, [
      'tags',
      'summary',
      'description',
      'operationId',
      'parameters',
      'requestBody',
      'responses',
      'security',
    ]);
    const tags = array(raw.tags, `${where} tags`);
    if (tags.length !== 1) fail(where, 'expected exactly one tag');

    let requestBody: Operation['requestBody'];
    if (raw.requestBody !== undefined) {
      const body = object(raw.requestBody, `${where} requestBody`, ['content', 'required']);
      const { contentType, type } = parseContent(body.content, `${where} requestBody`, rawSchemas);
      if (type.kind !== 'ref') fail(where, 'the request body must be a $ref');
      requestBody = {
        contentType,
        required: boolean(body.required, `${where} requestBody.required`),
        schema: schemas.find(({ name }) => name === type.name)!,
      };
    }

    const description = string(raw.description, `${where} description`);
    const auth = parseAuth(raw.security, `${where} security`, securitySchemes);
    const id = slug(`${method}-${path}`);
    return {
      id,
      methods: [{ name: method.toUpperCase(), id }],
      path,
      tag: string(tags[0], `${where} tags`),
      summary: string(raw.summary, `${where} summary`),
      description,
      auth,
      parameters: array(raw.parameters ?? [], `${where} parameters`).map((item, i) => {
        const at = `${where} parameters[${i}]`;
        const parameter = object(item, at, ['name', 'in', 'required', 'schema', 'description']);
        const location = string(parameter.in, at);
        if (location !== 'path') fail(at, `unsupported location ${location}`);
        const field = parseField(
          string(parameter.name, at),
          parameter.schema,
          boolean(parameter.required, at),
          at,
          rawSchemas,
        );
        return {
          ...field,
          in: location,
          description: optionalString(parameter.description, at) ?? field.description,
        };
      }),
      requestBody,
      responses: Object.entries(object(raw.responses, `${where} responses`)).map(
        ([status, item]) => {
          const at = `${where} responses.${status}`;
          const response = object(item, at, ['description', 'content']);
          return {
            status,
            description: string(response.description, at),
            content:
              response.content === undefined
                ? undefined
                : parseContent(response.content, at, rawSchemas),
          };
        },
      ),
      curl: /^curl /m.test(description)
        ? undefined
        : curlExample(method.toUpperCase(), path, auth !== undefined, requestBody, schemas),
    };
  };

  const operations: Operation[] = [];
  for (const [path, value] of Object.entries(object(spec.paths, 'paths'))) {
    // Methods of one path that differ only in operationId share one entry.
    const entries = new Map<string, Operation>();
    for (const [method, raw] of Object.entries(object(value, path, METHODS))) {
      const operation = parseOperation(path, method, raw);
      const content = JSON.stringify({ ...(raw as Json), operationId: undefined });
      const same = entries.get(content);
      if (same) same.methods.push(...operation.methods);
      else entries.set(content, operation);
    }
    operations.push(...entries.values());
  }

  const ids = operations.flatMap(({ methods }) => methods.map(({ id }) => id));
  const duplicate = ids.find((id, i) => ids.indexOf(id) !== i);
  if (duplicate) fail('paths', `duplicate fragment ${duplicate}`);

  return {
    title: string(info.title, 'info.title'),
    version: string(info.version, 'info.version'),
    description: string(info.description, 'info.description'),
    contact: {
      name: string(contact.name, 'info.contact.name'),
      url: string(contact.url, 'info.contact.url'),
    },
    tags: [...new Set(operations.map(({ tag }) => tag))].map((name) => ({
      name,
      operations: operations.filter(({ tag }) => tag === name),
    })),
    schemas,
  };
}
