import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { parseMarkdown, parseInlineTokens, slugifyHeading } from './markdownParser';

test('parseMarkdown parses headings, tables, code blocks, lists, and blockquotes', () => {
  const sample = `
# Binary Spec v0.1

> Normative **draft** for \`CRYSTALNODE\`.

| Offset | Field |
|---|---|
| \`0x00\` | \`magic\` |
| \`0x0C\` | \`version\` |

\`\`\`c
crystal_init(CRYSTAL_TARGET_ESP32, 168000000u);
\`\`\`

- First item with [Link](./limitations.md)
- Second item
`;

  const ast = parseMarkdown(sample);
  assert.equal(ast[0].type, 'heading');
  assert.equal(ast[0].level, 1);
  assert.equal(ast[0].id, 'binary-spec-v01');

  assert.equal(ast[1].type, 'blockquote');
  assert.equal(ast[2].type, 'table');
  if (ast[2].type === 'table') {
    assert.equal(ast[2].headers.length, 2);
    assert.equal(ast[2].rows.length, 2);
  }

  assert.equal(ast[3].type, 'code');
  if (ast[3].type === 'code') {
    assert.equal(ast[3].language, 'c');
    assert.match(ast[3].content, /crystal_init/);
  }

  assert.equal(ast[4].type, 'list');
  if (ast[4].type === 'list') {
    assert.equal(ast[4].ordered, false);
    assert.equal(ast[4].items.length, 2);
  }
});

test('parseInlineTokens preserves inline code, bold, and links without HTML interpretation', () => {
  const tokens = parseInlineTokens('Use `crystal_record_frame` with **CRC32C** see [API](./api-reference.md) <script>alert(1)</script>');
  assert.ok(tokens.some(t => t.type === 'code' && t.value === 'crystal_record_frame'));
  assert.ok(tokens.some(t => t.type === 'strong'));
  assert.ok(tokens.some(t => t.type === 'link' && t.href === './api-reference.md'));
  assert.ok(tokens.some(t => t.type === 'text' && t.value.includes('<script>alert(1)</script>')));
  assert.equal(slugifyHeading('2. `File` Header (64 Bytes)'), '2-file-header-64-bytes');
});

test('all Crystal Node documentation files exist and accurately document C99 spec & API', () => {
  const repoRoot = path.resolve(process.cwd());
  const expectedFiles = [
    'README.md',
    'docs/index.md',
    'docs/getting-started.md',
    'docs/binary-specification.md',
    'docs/architecture.md',
    'docs/api-reference.md',
    'docs/platform-ports.md',
    'docs/epoch-batching.md',
    'docs/root-cause-taxonomy.md',
    'docs/compliance-shield.md',
    'docs/limitations.md',
    'docs/examples/turbine-valve.md',
    'docs/examples/solar-inverter.md',
  ];

  for (const relPath of expectedFiles) {
    const abs = path.join(repoRoot, relPath);
    assert.equal(fs.existsSync(abs), true, `Missing documentation file: ${relPath}`);
    const content = fs.readFileSync(abs, 'utf8');
    const ast = parseMarkdown(content);
    assert.ok(ast.length > 3, `Expected structured AST blocks in ${relPath}`);
  }

  const specDoc = fs.readFileSync(path.join(repoRoot, 'docs/binary-specification.md'), 'utf8');
  assert.match(specDoc, /CRYSTALNODE/);
  assert.match(specDoc, /0x0001/);
  assert.match(specDoc, /CRYS_EOF/);
  assert.match(specDoc, /0xDEAD0001/);

  const apiDoc = fs.readFileSync(path.join(repoRoot, 'docs/api-reference.md'), 'utf8');
  for (const fn of [
    'crystal_init',
    'crystal_record_frame',
    'crystal_check_invariant',
    'crystal_seal_and_close',
    'crystal_brownout_isr_flush',
  ]) {
    assert.ok(apiDoc.includes(fn), `API reference must document ${fn}`);
  }
});
