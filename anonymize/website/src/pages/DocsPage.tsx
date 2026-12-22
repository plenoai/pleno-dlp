import { useEffect, useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { ArrowLeft, Lock, ShieldCheck } from 'lucide-react';
import spec from '../../public/openapi.json';
import CodeBlock from '../components/CodeBlock';
import Footer from '../components/Footer';
import Markdown, { DataTable } from '../components/Markdown';
import {
  parseSpec,
  schemaId,
  type Field,
  type Limits,
  type Operation,
  type SchemaType,
} from '../openapi';

const api = parseSpec(spec);

const HEADING = 'font-medium text-[#171717] dark:text-[#ededed]';
const LINK = 'text-[#0050b3] dark:text-[#60a5fa] hover:underline';
// Clears the fixed header and, on narrow screens, the collapsed navigation.
const ANCHOR = 'scroll-mt-32 lg:scroll-mt-20';
// Also keeps the heading above the method in view.
const METHOD_ANCHOR = 'scroll-mt-44 lg:scroll-mt-32';

const count = (value: number) => value.toLocaleString('ja-JP');

function LimitsLabel({ limits }: { limits: Limits }): ReactNode {
  const { minLength, maxLength, pattern, minimum, maximum, minItems, maxItems } = limits;
  const labels = [
    minLength !== undefined && `${count(minLength)} 文字以上`,
    maxLength !== undefined && `${count(maxLength)} 文字以下`,
    minimum !== undefined && `${count(minimum)} 以上`,
    maximum !== undefined && `${count(maximum)} 以下`,
    minItems !== undefined && `${count(minItems)} 個以上`,
    maxItems !== undefined && `${count(maxItems)} 個以下`,
    pattern !== undefined && (
      <>
        正規表現 <code>{pattern}</code>
      </>
    ),
  ].filter((label) => label !== false);
  if (!labels.length) return null;
  return (
    <>
      {' ('}
      {labels.map((label, i) => (
        <span key={i}>
          {i > 0 && '、'}
          {label}
        </span>
      ))}
      )
    </>
  );
}

function TypeLabel({ type }: { type: SchemaType }): ReactNode {
  switch (type.kind) {
    case 'any':
      return '任意の JSON';
    case 'primitive':
      return (
        <>
          {type.name}
          <LimitsLabel limits={type.limits} />
        </>
      );
    case 'ref':
      return (
        <a href={`#${schemaId(type.name)}`} className={LINK}>
          {type.name}
        </a>
      );
    case 'array':
      return (
        <>
          array&lt;
          <TypeLabel type={type.items} />
          &gt;
          <LimitsLabel limits={type.limits} />
        </>
      );
    case 'map':
      return (
        <>
          object&lt;string, <TypeLabel type={type.values} />
          &gt;
        </>
      );
    case 'union':
      return type.options.map((option, i) => (
        <span key={i}>
          {i > 0 && ' または '}
          <TypeLabel type={option} />
        </span>
      ));
  }
}

function FieldTable({ fields }: { fields: Field[] }) {
  const described = fields.some(({ description }) => description);
  return (
    <DataTable
      header={['項目', '型', '必須', '既定値', ...(described ? ['説明'] : [])]}
      rows={fields.map(({ name, type, required, defaultValue, description }) => [
        <code className="text-[#171717] dark:text-[#ededed]">{name}</code>,
        <TypeLabel type={type} />,
        required ? '必須' : '任意',
        defaultValue === undefined ? 'なし' : <code>{JSON.stringify(defaultValue)}</code>,
        ...(described ? [description ?? ''] : []),
      ])}
    />
  );
}

function Part({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="space-y-3">
      <h4 className={HEADING}>{title}</h4>
      {children}
    </section>
  );
}

function OperationEntry({ operation }: { operation: Operation }) {
  const { methods, path, summary, description, auth, parameters, requestBody, responses, curl } =
    operation;
  return (
    <article className="space-y-6 rounded-xl border border-[#eaeaea] dark:border-[#333] bg-white dark:bg-[#171717] p-4 md:p-6 text-[#666] dark:text-[#8f8f8f]">
      <div className="space-y-3">
        <h3 className={`text-lg ${HEADING}`} lang="en">
          {summary}
        </h3>
        <div className="flex flex-wrap items-center gap-2">
          {methods.map(({ name, id }) => (
            <span
              key={id}
              id={id}
              className={`rounded border border-[#eaeaea] dark:border-[#333] bg-[#fafafa] dark:bg-[#2a2a2a] px-2 py-0.5 font-mono text-xs ${HEADING} ${METHOD_ANCHOR}`}
            >
              {name}
            </span>
          ))}
          <code className="min-w-0 text-sm text-[#171717] dark:text-[#ededed] [overflow-wrap:anywhere]">
            {path}
          </code>
        </div>
      </div>

      <Markdown source={description} headingLevel={4} />

      <Part title="認証">
        {auth ? (
          <p className="flex items-start gap-2">
            <Lock className="mt-1 h-4 w-4 flex-shrink-0" aria-hidden="true" />
            <span>
              必須。{auth.name} (HTTP {auth.scheme}
              {auth.description && `, ${auth.description}`})
            </span>
          </p>
        ) : (
          <p>仕様に認証の指定はありません。{!curl && '上流の API キーは使用例を参照してください。'}</p>
        )}
      </Part>

      {parameters.length > 0 && (
        <Part title="パラメータ">
          {/* The parser accepts path parameters only. */}
          <p>パスに含めて指定します。</p>
          <FieldTable fields={parameters} />
        </Part>
      )}

      {requestBody && (
        <Part title="リクエスト本文">
          <p>
            {requestBody.required ? '必須' : '任意'}。{requestBody.contentType}、
            <TypeLabel type={{ kind: 'ref', name: requestBody.schema.name }} />
          </p>
          <FieldTable fields={requestBody.schema.fields} />
        </Part>
      )}

      {curl && (
        <Part title="リクエスト例">
          <CodeBlock code={curl} label="curl" />
        </Part>
      )}

      <Part title="応答">
        <DataTable
          header={['状態コード', '説明', '形式', '本文']}
          rows={responses.map(({ status, description, content }) => [
            <code className="text-[#171717] dark:text-[#ededed]">{status}</code>,
            <span lang="en">{description}</span>,
            content?.contentType ?? 'なし',
            content ? <TypeLabel type={content.type} /> : 'なし',
          ])}
        />
      </Part>
    </article>
  );
}

function Navigation({ onNavigate }: { onNavigate?: () => void }) {
  const groups = [
    { title: api.title, links: [{ id: 'overview', label: '概要' }] },
    ...api.tags.map(({ name, operations }) => ({
      title: name,
      links: operations.map(({ id, path }) => ({ id, label: path })),
    })),
    { title: 'スキーマ', links: api.schemas.map(({ id, name }) => ({ id, label: name })) },
  ];
  return (
    <nav aria-label="API リファレンス" className="space-y-5 text-sm">
      {groups.map(({ title, links }) => (
        <div key={title}>
          <p className={`mb-1 ${HEADING}`}>{title}</p>
          <ul>
            {links.map(({ id, label }) => (
              <li key={id}>
                <a
                  href={`#${id}`}
                  onClick={onNavigate}
                  className="block py-1 text-[#666] dark:text-[#8f8f8f] hover:text-[#171717] dark:hover:text-[#ededed] transition-colors [overflow-wrap:anywhere]"
                >
                  {label}
                </a>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </nav>
  );
}

export default function DocsPage() {
  const [menuOpen, setMenuOpen] = useState(false);

  // The page is loaded lazily, after the browser has already looked for the fragment.
  useEffect(() => {
    document.getElementById(window.location.hash.slice(1))?.scrollIntoView();
  }, []);

  return (
    <div className="min-h-screen flex flex-col bg-white dark:bg-[#0a0a0a]">
      <header className="fixed top-0 left-0 right-0 z-50 bg-white/80 dark:bg-[#0a0a0a]/80 backdrop-blur-md border-b border-[#eaeaea] dark:border-[#333]">
        <div className="container mx-auto max-w-6xl px-4 md:px-6">
          <div className="flex items-center justify-between h-14">
            <Link to="/" className="flex items-center gap-2">
              <ShieldCheck className="h-5 w-5 text-[#171717] dark:text-[#ededed]" />
              <span className="font-medium text-[#171717] dark:text-[#ededed]">Pleno Anonymize</span>
            </Link>
            <div className="flex items-center gap-4 text-sm text-[#666] dark:text-[#8f8f8f]">
              <Link
                to="/playground"
                className="hover:text-[#171717] dark:hover:text-[#ededed] transition-colors"
              >
                Playground
              </Link>
              <Link
                to="/"
                className="flex items-center gap-2 hover:text-[#171717] dark:hover:text-[#ededed] transition-colors"
              >
                <ArrowLeft className="h-4 w-4" />
                <span>Back</span>
              </Link>
            </div>
          </div>
        </div>
      </header>

      <div className="container mx-auto max-w-6xl flex-1 px-4 pt-14 pb-16 md:px-6 lg:grid lg:grid-cols-[14rem_minmax(0,1fr)] lg:gap-12">
        <details
          open={menuOpen}
          onToggle={(event) => setMenuOpen(event.currentTarget.open)}
          className="sticky top-14 z-40 -mx-4 border-b border-[#eaeaea] dark:border-[#333] bg-white dark:bg-[#0a0a0a] px-4 md:-mx-6 md:px-6 lg:hidden"
        >
          <summary className={`cursor-pointer py-3 text-sm ${HEADING}`}>目次</summary>
          <div className="max-h-[60vh] overflow-y-auto pt-2 pb-4">
            <Navigation onNavigate={() => setMenuOpen(false)} />
          </div>
        </details>
        <aside className="hidden lg:block">
          <div className="sticky top-14 max-h-[calc(100vh-3.5rem)] overflow-y-auto py-10">
            <Navigation />
          </div>
        </aside>

        <main className="min-w-0 space-y-16 pt-10">
          <div id="overview" className={`space-y-6 ${ANCHOR}`}>
            <div className="flex flex-wrap items-baseline gap-x-4 gap-y-2">
              <h1 className={`text-4xl ${HEADING}`}>{api.title}</h1>
              <span className="text-sm text-[#666] dark:text-[#8f8f8f]">v{api.version}</span>
            </div>
            <Markdown source={api.description} headingLevel={2} />
            <p className="text-[#666] dark:text-[#8f8f8f]">
              <Link to="/playground" className={LINK}>
                Playground
              </Link>
              {' で API を試せます。連絡先: '}
              <a href={api.contact.url} target="_blank" rel="noopener noreferrer" className={LINK}>
                {api.contact.name}
              </a>
            </p>
          </div>

          {api.tags.map(({ name, operations }) => (
            <section key={name} className="space-y-4">
              <h2 className={`text-2xl ${HEADING}`} lang="en">
                {name}
              </h2>
              {operations.map((operation) => (
                <OperationEntry key={operation.id} operation={operation} />
              ))}
            </section>
          ))}

          <section className="space-y-6">
            <h2 className={`text-2xl ${HEADING}`}>スキーマ</h2>
            {api.schemas.map(({ id, name, description, fields }) => (
              <div key={id} id={id} className={`space-y-3 ${ANCHOR}`}>
                <h3 className={`text-lg ${HEADING} [overflow-wrap:anywhere]`}>{name}</h3>
                {description && <Markdown source={description} headingLevel={4} />}
                <FieldTable fields={fields} />
              </div>
            ))}
          </section>
        </main>
      </div>
      <Footer />
    </div>
  );
}
