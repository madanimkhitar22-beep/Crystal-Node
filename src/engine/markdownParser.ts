// SPDX-License-Identifier: Apache-2.0
/**
 * Crystal Node - Pure TypeScript Safe Markdown AST Parser
 * Parses repository documentation into structured AST nodes for safe React JSX rendering
 * (zero dangerouslySetInnerHTML).
 */

export type InlineToken =
  | { type: 'text'; value: string }
  | { type: 'code'; value: string }
  | { type: 'strong'; children: InlineToken[] }
  | { type: 'em'; children: InlineToken[] }
  | { type: 'link'; label: InlineToken[]; href: string }
  | { type: 'br' };

export type MarkdownBlock =
  | { type: 'heading'; level: 1 | 2 | 3 | 4; id: string; tokens: InlineToken[] }
  | { type: 'paragraph'; tokens: InlineToken[] }
  | { type: 'code'; language: string; content: string }
  | { type: 'hr' }
  | { type: 'blockquote'; blocks: MarkdownBlock[] }
  | { type: 'list'; ordered: boolean; items: InlineToken[][] }
  | { type: 'table'; headers: InlineToken[][]; rows: InlineToken[][][] };

export function slugifyHeading(raw: string): string {
  return raw
    .toLowerCase()
    .replace(/`([^`]+)`/g, '$1')
    .replace(/[^a-z0-9\s-]/g, '')
    .trim()
    .replace(/\s+/g, '-')
    .replace(/-+/g, '-');
}

export function parseInlineTokens(input: string): InlineToken[] {
  const tokens: InlineToken[] = [];
  let i = 0;

  const pushText = (txt: string) => {
    if (!txt) return;
    const last = tokens[tokens.length - 1];
    if (last && last.type === 'text') {
      last.value += txt;
    } else {
      tokens.push({ type: 'text', value: txt });
    }
  };

  while (i < input.length) {
    if (input[i] === '\n') {
      tokens.push({ type: 'br' });
      i++;
      continue;
    }

    // Inline code `...`
    if (input[i] === '`') {
      const end = input.indexOf('`', i + 1);
      if (end !== -1) {
        tokens.push({ type: 'code', value: input.slice(i + 1, end) });
        i = end + 1;
        continue;
      }
    }

    // Markdown link [label](href)
    if (input[i] === '[') {
      const closeBracket = input.indexOf(']', i + 1);
      if (closeBracket !== -1 && input[closeBracket + 1] === '(') {
        const closeParen = input.indexOf(')', closeBracket + 2);
        if (closeParen !== -1) {
          const labelRaw = input.slice(i + 1, closeBracket);
          const hrefRaw = input.slice(closeBracket + 2, closeParen).trim();
          tokens.push({
            type: 'link',
            label: parseInlineTokens(labelRaw),
            href: hrefRaw,
          });
          i = closeParen + 1;
          continue;
        }
      }
    }

    // Bold **...**
    if (input[i] === '*' && input[i + 1] === '*') {
      const end = input.indexOf('**', i + 2);
      if (end !== -1) {
        tokens.push({
          type: 'strong',
          children: parseInlineTokens(input.slice(i + 2, end)),
        });
        i = end + 2;
        continue;
      }
    }

    // Italic *...* (single asterisk not followed by space)
    if (input[i] === '*' && input[i + 1] !== ' ' && input[i + 1] !== undefined) {
      const end = input.indexOf('*', i + 1);
      if (end !== -1 && end > i + 1) {
        tokens.push({
          type: 'em',
          children: parseInlineTokens(input.slice(i + 1, end)),
        });
        i = end + 1;
        continue;
      }
    }

    pushText(input[i]);
    i++;
  }

  return tokens;
}

function splitTableRow(line: string): string[] {
  const trimmed = line.trim();
  const stripped = trimmed.replace(/^\|/, '').replace(/\|$/, '');
  const cells: string[] = [];
  let current = '';
  let inCode = false;

  for (let i = 0; i < stripped.length; i++) {
    const ch = stripped[i];
    if (ch === '`') {
      inCode = !inCode;
      current += ch;
    } else if (ch === '|' && !inCode) {
      cells.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  cells.push(current.trim());
  return cells;
}

function isTableSeparatorLine(line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed.includes('|') || !trimmed.includes('-')) return false;
  const cells = splitTableRow(trimmed);
  return cells.length > 0 && cells.every(c => /^:?-{2,}:?$/.test(c));
}

export function parseMarkdown(markdown: string): MarkdownBlock[] {
  const lines = markdown.replace(/\r\n/g, '\n').split('\n');
  const blocks: MarkdownBlock[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed) {
      i++;
      continue;
    }

    // Fenced code block ```lang
    if (trimmed.startsWith('```')) {
      const language = trimmed.slice(3).trim() || 'text';
      const codeLines: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith('```')) {
        codeLines.push(lines[i]);
        i++;
      }
      if (i < lines.length && lines[i].trim().startsWith('```')) {
        i++;
      }
      blocks.push({
        type: 'code',
        language,
        content: codeLines.join('\n'),
      });
      continue;
    }

    // Horizontal rule ---
    if (/^(-{3,}|\*{3,})$/.test(trimmed)) {
      blocks.push({ type: 'hr' });
      i++;
      continue;
    }

    // Heading # .. ####
    const headingMatch = /^(#{1,4})\s+(.+)$/.exec(trimmed);
    if (headingMatch) {
      const level = headingMatch[1].length as 1 | 2 | 3 | 4;
      const text = headingMatch[2].trim();
      blocks.push({
        type: 'heading',
        level,
        id: slugifyHeading(text),
        tokens: parseInlineTokens(text),
      });
      i++;
      continue;
    }

    // Blockquote > ...
    if (trimmed.startsWith('>')) {
      const quoteLines: string[] = [];
      while (i < lines.length && lines[i].trim().startsWith('>')) {
        quoteLines.push(lines[i].trim().replace(/^>\s?/, ''));
        i++;
      }
      blocks.push({
        type: 'blockquote',
        blocks: parseMarkdown(quoteLines.join('\n')),
      });
      continue;
    }

    // GFM Table: header row + separator row + 0..N body rows
    if (
      trimmed.includes('|') &&
      i + 1 < lines.length &&
      isTableSeparatorLine(lines[i + 1])
    ) {
      const headerCells = splitTableRow(trimmed).map(parseInlineTokens);
      i += 2; // Skip header and separator
      const rows: InlineToken[][][] = [];
      while (i < lines.length && lines[i].trim().includes('|') && lines[i].trim() !== '') {
        const rowCells = splitTableRow(lines[i]).map(parseInlineTokens);
        rows.push(rowCells);
        i++;
      }
      blocks.push({
        type: 'table',
        headers: headerCells,
        rows,
      });
      continue;
    }

    // Unordered or ordered list
    const isUnordered = /^[-*]\s+/.test(trimmed);
    const isOrdered = /^\d+\.\s+/.test(trimmed);
    if (isUnordered || isOrdered) {
      const ordered = isOrdered;
      const items: InlineToken[][] = [];
      while (i < lines.length) {
        const cur = lines[i].trim();
        const match = ordered ? /^\d+\.\s+(.+)$/.exec(cur) : /^[-*]\s+(.+)$/.exec(cur);
        if (!match) break;
        items.push(parseInlineTokens(match[1]));
        i++;
      }
      blocks.push({ type: 'list', ordered, items });
      continue;
    }

    // Paragraph (collect consecutive text lines until block boundary)
    const paraLines: string[] = [];
    while (i < lines.length) {
      const cur = lines[i];
      const curTrim = cur.trim();
      if (
        !curTrim ||
        curTrim.startsWith('```') ||
        /^#{1,4}\s+/.test(curTrim) ||
        /^(-{3,}|\*{3,})$/.test(curTrim) ||
        curTrim.startsWith('>') ||
        /^[-*]\s+/.test(curTrim) ||
        /^\d+\.\s+/.test(curTrim) ||
        (curTrim.includes('|') && i + 1 < lines.length && isTableSeparatorLine(lines[i + 1]))
      ) {
        break;
      }
      const hasHardBreak = /\s{2}$/.test(cur);
      paraLines.push(hasHardBreak ? `${curTrim}\n` : `${curTrim} `);
      i++;
    }
    if (paraLines.length > 0) {
      blocks.push({
        type: 'paragraph',
        tokens: parseInlineTokens(paraLines.join('').trimEnd()),
      });
    }
  }

  return blocks;
}
