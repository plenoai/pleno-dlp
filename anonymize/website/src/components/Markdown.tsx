import type { ReactNode } from 'react';
import CodeBlock from './CodeBlock';

// Renders the Markdown subset that openapi.json uses as React elements. Syntax
// outside the subset throws, so the tests report it instead of the page
// showing raw markers. HTML stays literal text.

type Block =
  | { kind: 'heading'; level: number; text: string }
  | { kind: 'paragraph'; text: string }
  | { kind: 'list'; ordered: boolean; items: string[] }
  | { kind: 'table'; header: string[]; rows: string[][] }
  | { kind: 'code'; language: string; code: string };

const FENCE = /^```(\w*)$/;
const HEADING = /^(#{1,6}) +(.+)$/;
const BULLET = /^- +(.+)$/;
const NUMBER = /^\d+\. +(.+)$/;
const DIVIDER = /^\|( *:?-+:? *\|)+$/;
const UNSUPPORTED_BLOCK = /^(\s|>|[*+] |~~~|```|(-{3,}|={3,}|\*{3,}|_{3,})$)/;

function unsupported(text: string): never {
  throw new Error(`Unsupported Markdown: ${text}`);
}

const cells = (row: string) =>
  row
    .replace(/^\||\|$/g, '')
    .split('|')
    .map((cell) => cell.trim());

export function parseMarkdown(source: string): Block[] {
  const lines = source.split('\n').map((line) => line.trimEnd());
  const blocks: Block[] = [];
  let i = 0;

  const takeWhile = (pattern: RegExp) => {
    const taken: string[] = [];
    for (let match; i < lines.length && (match = pattern.exec(lines[i])); i++) {
      taken.push(match[1] ?? match[0]);
    }
    return taken;
  };

  while (i < lines.length) {
    const line = lines[i];
    const fence = FENCE.exec(line);
    const heading = HEADING.exec(line);
    if (!line) {
      i++;
    } else if (fence) {
      const end = lines.indexOf('```', i + 1);
      if (end < 0) unsupported(`unclosed code block: ${line}`);
      blocks.push({ kind: 'code', language: fence[1], code: lines.slice(i + 1, end).join('\n') });
      i = end + 1;
    } else if (heading) {
      blocks.push({ kind: 'heading', level: heading[1].length, text: heading[2] });
      i++;
    } else if (BULLET.test(line)) {
      blocks.push({ kind: 'list', ordered: false, items: takeWhile(BULLET) });
    } else if (NUMBER.test(line)) {
      blocks.push({ kind: 'list', ordered: true, items: takeWhile(NUMBER) });
    } else if (line.startsWith('|')) {
      const [header, divider, ...rows] = takeWhile(/^\|.*\|$/);
      if (!divider || !DIVIDER.test(divider)) unsupported(line);
      blocks.push({ kind: 'table', header: cells(header), rows: rows.map(cells) });
    } else if (UNSUPPORTED_BLOCK.test(line)) {
      unsupported(line);
    } else {
      // A paragraph ends at a blank line or where another block starts.
      const text = takeWhile(/^(?!```|#{1,6} |- |\d+\. |\||\s|>)(.+)$/);
      if (!text.length) unsupported(line);
      blocks.push({ kind: 'paragraph', text: text.join('\n') });
    }
  }
  return blocks;
}

function inline(text: string): ReactNode[] {
  return text.split(/(`[^`]+`|\*\*[^*]+\*\*)/).map((part, i) => {
    if (i % 2 === 0) {
      if (/[`*]|~~|\]\(|\]\[|(^|\s)_\S/.test(part)) unsupported(text);
      return part;
    }
    return part.startsWith('`') ? (
      <code
        key={i}
        className="rounded bg-[#f5f5f5] dark:bg-[#2a2a2a] px-1.5 py-0.5 text-[0.875em] text-[#171717] dark:text-[#ededed] [overflow-wrap:anywhere]"
      >
        {part.slice(1, -1)}
      </code>
    ) : (
      <strong key={i} className="font-medium text-[#171717] dark:text-[#ededed]">
        {inline(part.slice(2, -2))}
      </strong>
    );
  });
}

export default function Markdown({
  source,
  headingLevel,
}: {
  source: string;
  /** The level given to the highest heading in the source. */
  headingLevel: number;
}) {
  const blocks = parseMarkdown(source);
  const top = Math.min(...blocks.map((block) => (block.kind === 'heading' ? block.level : 6)));

  return (
    <div lang="en" className="space-y-4 text-[#666] dark:text-[#8f8f8f]">
      {blocks.map((block, i) => {
        switch (block.kind) {
          case 'heading': {
            const Heading = `h${Math.min(6, block.level - top + headingLevel)}` as 'h2';
            return (
              <Heading
                key={i}
                className={`font-medium text-[#171717] dark:text-[#ededed] ${block.level === top ? 'pt-4 text-xl' : 'text-lg'}`}
              >
                {inline(block.text)}
              </Heading>
            );
          }
          case 'paragraph':
            return <p key={i}>{inline(block.text)}</p>;
          case 'list': {
            const List = block.ordered ? 'ol' : 'ul';
            return (
              <List
                key={i}
                className={`space-y-1 pl-6 ${block.ordered ? 'list-decimal' : 'list-disc'}`}
              >
                {block.items.map((item, j) => (
                  <li key={j}>{inline(item)}</li>
                ))}
              </List>
            );
          }
          case 'table':
            return (
              <DataTable
                key={i}
                header={block.header.map(inline)}
                rows={block.rows.map((row) => row.map(inline))}
              />
            );
          case 'code':
            return <CodeBlock key={i} code={block.code} label={block.language || 'text'} />;
        }
      })}
    </div>
  );
}

export function DataTable({ header, rows }: { header: ReactNode[]; rows: ReactNode[][] }) {
  return (
    <div
      tabIndex={0}
      className="overflow-x-auto rounded-lg border border-[#eaeaea] dark:border-[#333]"
    >
      <table className="w-full text-left text-sm text-[#666] dark:text-[#8f8f8f]">
        <thead className="bg-[#fafafa] dark:bg-[#1a1a1a]">
          <tr>
            {header.map((cell, i) => (
              <th
                key={i}
                scope="col"
                className="whitespace-nowrap px-4 py-2 font-medium text-[#171717] dark:text-[#ededed]"
              >
                {cell}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={i} className="border-t border-[#eaeaea] dark:border-[#333]">
              {row.map((cell, j) => (
                <td key={j} className="whitespace-nowrap px-4 py-2">
                  {cell}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
