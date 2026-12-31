// SPDX-License-Identifier: Apache-2.0
import React, { useMemo, useState } from 'react';
import {
  BookOpen,
  FileCode2,
  Binary,
  AlertTriangle,
  ShieldCheck,
  Layers,
  Cpu,
  Copy,
  Check,
  ChevronLeft,
  ChevronRight,
  Search,
  ExternalLink,
} from 'lucide-react';
import { InlineToken, MarkdownBlock, parseMarkdown } from '../engine/markdownParser';

import readmeRaw from '../../README.md?raw';
import indexRaw from '../../docs/index.md?raw';
import gettingStartedRaw from '../../docs/getting-started.md?raw';
import binarySpecRaw from '../../docs/binary-specification.md?raw';
import architectureRaw from '../../docs/architecture.md?raw';
import apiReferenceRaw from '../../docs/api-reference.md?raw';
import platformPortsRaw from '../../docs/platform-ports.md?raw';
import epochBatchingRaw from '../../docs/epoch-batching.md?raw';
import rootCauseTaxonomyRaw from '../../docs/root-cause-taxonomy.md?raw';
import complianceShieldRaw from '../../docs/compliance-shield.md?raw';
import limitationsRaw from '../../docs/limitations.md?raw';
import turbineValveRaw from '../../docs/examples/turbine-valve.md?raw';
import solarInverterRaw from '../../docs/examples/solar-inverter.md?raw';

interface DocEntry {
  id: string;
  fileName: string;
  title: string;
  group: 'core' | 'spec' | 'safety' | 'repo';
  badge?: string;
  content: string;
}

const DOC_ENTRIES: DocEntry[] = [
  { id: 'index', fileName: 'index.md', title: 'Technical Overview', group: 'core', content: indexRaw },
  { id: 'getting-started', fileName: 'getting-started.md', title: 'Getting Started (C99)', group: 'core', content: gettingStartedRaw },
  { id: 'architecture', fileName: 'architecture.md', title: 'Architecture & Determinism', group: 'core', content: architectureRaw },
  { id: 'api-reference', fileName: 'api-reference.md', title: 'C99 API Reference', group: 'core', content: apiReferenceRaw },
  { id: 'platform-ports', fileName: 'platform-ports.md', title: 'Platform Ports (ESP32/STM32)', group: 'core', content: platformPortsRaw },
  { id: 'binary-specification', fileName: 'binary-specification.md', title: '.crystal Binary Spec v0.1', group: 'spec', badge: 'v0.1', content: binarySpecRaw },
  { id: 'epoch-batching', fileName: 'epoch-batching.md', title: '3-Tier Epoch Batching', group: 'spec', content: epochBatchingRaw },
  { id: 'limitations', fileName: 'limitations.md', title: 'Limitations & Known Issues', group: 'spec', badge: 'Honest', content: limitationsRaw },
  { id: 'root-cause-taxonomy', fileName: 'root-cause-taxonomy.md', title: 'Root-Cause Taxonomy', group: 'safety', content: rootCauseTaxonomyRaw },
  { id: 'compliance-shield', fileName: 'compliance-shield.md', title: 'Compliance & Non-Negligence', group: 'safety', content: complianceShieldRaw },
  { id: 'turbine-valve', fileName: 'examples/turbine-valve.md', title: 'Case: Turbine Valve (482B)', group: 'safety', content: turbineValveRaw },
  { id: 'solar-inverter', fileName: 'examples/solar-inverter.md', title: 'Case: Solar Inverter Surge', group: 'safety', content: solarInverterRaw },
  { id: 'readme', fileName: 'README.md', title: 'Repository README', group: 'repo', content: readmeRaw },
];

const GROUP_LABELS: Record<DocEntry['group'], string> = {
  core: 'Core Engineering & SDK',
  spec: 'Specification & Limits',
  safety: 'Safety & Case Studies',
  repo: 'Project Root',
};

interface DocsPortalProps {
  lang: 'ar' | 'en';
}

export const DocsPortal: React.FC<DocsPortalProps> = ({ lang }) => {
  const [selectedId, setSelectedId] = useState<string>('index');
  const [query, setQuery] = useState<string>('');
  const [copiedCodeIdx, setCopiedCodeIdx] = useState<number | null>(null);

  const activeIndex = useMemo(
    () => Math.max(0, DOC_ENTRIES.findIndex(d => d.id === selectedId)),
    [selectedId]
  );
  const activeDoc = DOC_ENTRIES[activeIndex];
  const parsedBlocks = useMemo(() => parseMarkdown(activeDoc.content), [activeDoc]);

  const filteredDocs = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return DOC_ENTRIES;
    return DOC_ENTRIES.filter(
      d => d.title.toLowerCase().includes(q) || d.content.toLowerCase().includes(q)
    );
  }, [query]);

  const handleCopyCode = (content: string, idx: number) => {
    if (navigator?.clipboard?.writeText) {
      navigator.clipboard.writeText(content).catch(() => {});
    }
    setCopiedCodeIdx(idx);
    setTimeout(() => setCopiedCodeIdx(prev => (prev === idx ? null : prev)), 1600);
  };

  const resolveInternalDocLink = (href: string): string | null => {
    const clean = href.replace(/^\.\//, '').replace(/^\.\.\//, '').split('#')[0];
    const match = DOC_ENTRIES.find(
      d => d.fileName === clean || d.fileName.endsWith(`/${clean}`) || `${d.id}.md` === clean
    );
    return match ? match.id : null;
  };

  const renderInline = (tokens: InlineToken[], keyPrefix: string): React.ReactNode =>
    tokens.map((tok, idx) => {
      const k = `${keyPrefix}-${idx}`;
      if (tok.type === 'br') return <br key={k} />;
      if (tok.type === 'text') return <React.Fragment key={k}>{tok.value}</React.Fragment>;
      if (tok.type === 'code') {
        return (
          <code
            key={k}
            className="px-1.5 py-0.5 rounded bg-slate-800/90 border border-slate-700/80 text-cyan-300 font-mono text-[0.85em]"
          >
            {tok.value}
          </code>
        );
      }
      if (tok.type === 'strong') {
        return (
          <strong key={k} className="font-semibold text-white">
            {renderInline(tok.children, k)}
          </strong>
        );
      }
      if (tok.type === 'em') {
        return (
          <em key={k} className="italic text-slate-200">
            {renderInline(tok.children, k)}
          </em>
        );
      }
      if (tok.type === 'link') {
        const internalId = resolveInternalDocLink(tok.href);
        if (internalId) {
          return (
            <button
              key={k}
              type="button"
              onClick={() => setSelectedId(internalId)}
              className="text-cyan-400 hover:text-cyan-300 underline decoration-cyan-500/40 underline-offset-2 font-medium inline-flex items-center gap-0.5"
            >
              {renderInline(tok.label, k)}
            </button>
          );
        }
        return (
          <a
            key={k}
            href={tok.href}
            target="_blank"
            rel="noopener noreferrer"
            className="text-cyan-400 hover:text-cyan-300 underline decoration-cyan-500/40 underline-offset-2 inline-flex items-center gap-1"
          >
            {renderInline(tok.label, k)}
            <ExternalLink className="w-3 h-3" />
          </a>
        );
      }
      return null;
    });

  const renderBlock = (block: MarkdownBlock, idx: number, keyPrefix = 'b'): React.ReactNode => {
    const key = `${keyPrefix}-${idx}`;
    switch (block.type) {
      case 'heading': {
        if (block.level === 1) {
          return (
            <h1
              key={key}
              id={block.id}
              className="text-2xl lg:text-3xl font-bold text-white tracking-tight pb-3 border-b border-slate-800 mb-5"
            >
              {renderInline(block.tokens, key)}
            </h1>
          );
        }
        if (block.level === 2) {
          return (
            <h2
              key={key}
              id={block.id}
              className="text-lg lg:text-xl font-bold text-cyan-300 mt-8 mb-3 tracking-tight flex items-center gap-2"
            >
              {renderInline(block.tokens, key)}
            </h2>
          );
        }
        return (
          <h3
            key={key}
            id={block.id}
            className="text-base font-semibold text-slate-100 mt-6 mb-2"
          >
            {renderInline(block.tokens, key)}
          </h3>
        );
      }
      case 'paragraph':
        return (
          <p key={key} className="text-sm text-slate-300 leading-relaxed mb-4">
            {renderInline(block.tokens, key)}
          </p>
        );
      case 'hr':
        return <hr key={key} className="my-6 border-slate-800" />;
      case 'blockquote':
        return (
          <blockquote
            key={key}
            className="my-4 pl-4 border-l-2 border-amber-400/70 bg-amber-950/20 py-2.5 pr-4 rounded-r-lg text-slate-200 [&>p]:mb-1"
          >
            {block.blocks.map((inner, innerIdx) => renderBlock(inner, innerIdx, `${key}-q`))}
          </blockquote>
        );
      case 'code':
        return (
          <div key={key} className="my-4 rounded-xl overflow-hidden border border-slate-800 bg-slate-950">
            <div className="flex items-center justify-between px-3.5 py-1.5 bg-slate-900/90 border-b border-slate-800 text-[11px] font-mono text-slate-400">
              <span className="uppercase tracking-wider">{block.language}</span>
              <button
                type="button"
                onClick={() => handleCopyCode(block.content, idx)}
                className="inline-flex items-center gap-1 text-slate-400 hover:text-cyan-300 transition-colors"
              >
                {copiedCodeIdx === idx ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                    <span className="text-emerald-400">Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    <span>Copy</span>
                  </>
                )}
              </button>
            </div>
            <pre className="p-4 text-xs font-mono text-slate-200 overflow-x-auto leading-relaxed">
              <code>{block.content}</code>
            </pre>
          </div>
        );
      case 'list': {
        const ListTag = block.ordered ? 'ol' : 'ul';
        return (
          <ListTag
            key={key}
            className={`my-3 space-y-1.5 pl-5 text-sm text-slate-300 ${
              block.ordered ? 'list-decimal' : 'list-disc marker:text-cyan-500'
            }`}
          >
            {block.items.map((item, itemIdx) => (
              <li key={`${key}-li-${itemIdx}`} className="leading-relaxed">
                {renderInline(item, `${key}-li-${itemIdx}`)}
              </li>
            ))}
          </ListTag>
        );
      }
      case 'table':
        return (
          <div key={key} className="my-5 overflow-x-auto rounded-xl border border-slate-800 bg-slate-950/60">
            <table className="w-full text-left border-collapse text-xs">
              <thead className="bg-slate-900/90 text-slate-200 border-b border-slate-800 font-mono">
                <tr>
                  {block.headers.map((hdr, hIdx) => (
                    <th key={`${key}-th-${hIdx}`} className="px-3.5 py-2.5 font-semibold whitespace-nowrap">
                      {renderInline(hdr, `${key}-th-${hIdx}`)}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {block.rows.map((row, rIdx) => (
                  <tr key={`${key}-tr-${rIdx}`} className="hover:bg-slate-900/40 transition-colors">
                    {row.map((cell, cIdx) => (
                      <td key={`${key}-td-${rIdx}-${cIdx}`} className="px-3.5 py-2.5 text-slate-300 align-top">
                        {renderInline(cell, `${key}-td-${rIdx}-${cIdx}`)}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        );
      default:
        return null;
    }
  };

  const getIconForDoc = (doc: DocEntry) => {
    if (doc.id === 'binary-specification') return <Binary className="w-3.5 h-3.5 shrink-0" />;
    if (doc.id === 'limitations') return <AlertTriangle className="w-3.5 h-3.5 shrink-0 text-amber-400" />;
    if (doc.id === 'api-reference' || doc.id === 'getting-started') return <FileCode2 className="w-3.5 h-3.5 shrink-0" />;
    if (doc.id === 'platform-ports') return <Cpu className="w-3.5 h-3.5 shrink-0" />;
    if (doc.id === 'compliance-shield' || doc.id === 'root-cause-taxonomy') return <ShieldCheck className="w-3.5 h-3.5 shrink-0" />;
    if (doc.id === 'architecture' || doc.id === 'epoch-batching') return <Layers className="w-3.5 h-3.5 shrink-0" />;
    return <BookOpen className="w-3.5 h-3.5 shrink-0" />;
  };

  const prevDoc = activeIndex > 0 ? DOC_ENTRIES[activeIndex - 1] : null;
  const nextDoc = activeIndex < DOC_ENTRIES.length - 1 ? DOC_ENTRIES[activeIndex + 1] : null;

  return (
    <div className="space-y-4">
      {/* Banner summarizing synced repo documentation */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-bold text-white flex items-center gap-2">
            <BookOpen className="w-4 h-4 text-cyan-400" />
            <span>
              {lang === 'ar'
                ? 'بوابة التوثيق الهندسي الرسمي (Specification & SDK Docs)'
                : 'Engineering Documentation & Binary Specification Portal'}
            </span>
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            {lang === 'ar'
              ? 'توثيق تقني إنجليزي متزامن مباشرة من ملفات /docs في المستودع (المواصفة الثنائية v0.1، مرجع C99، والقيود الفيزيائية).'
              : 'Synced directly from repository /docs/*.md sources — Binary Spec v0.1, C99 API, Platform Ports, and Hardware Limitations.'}
          </p>
        </div>

        <div className="text-[11px] font-mono text-slate-400 bg-slate-950 px-3 py-1.5 rounded-lg border border-slate-800" dir="ltr">
          Source: <span className="text-cyan-400">/{activeDoc.fileName === 'README.md' ? 'README.md' : `docs/${activeDoc.fileName}`}</span>
        </div>
      </div>

      {/* Mobile Document Switcher (< lg) so article content starts immediately above the fold */}
      <div className="lg:hidden" dir="ltr">
        <label htmlFor="mobile-doc-select" className="sr-only">
          Select documentation page
        </label>
        <select
          id="mobile-doc-select"
          value={activeDoc.id}
          onChange={e => setSelectedId(e.target.value)}
          className="w-full px-3 py-2 text-xs font-mono bg-slate-900 border border-slate-800 rounded-xl text-cyan-300 focus:outline-none focus:border-cyan-500"
        >
          {DOC_ENTRIES.map(doc => (
            <option key={doc.id} value={doc.id} className="bg-slate-950 text-slate-100">
              {GROUP_LABELS[doc.group]} — {doc.title}
            </option>
          ))}
        </select>
      </div>

      {/* Main Split Layout: Desktop Sidebar Navigation + Technical Markdown Reader */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        {/* Sidebar (desktop) */}
        <aside className="hidden lg:block lg:col-span-3 bg-slate-900/80 border border-slate-800 rounded-xl p-3 space-y-4" dir="ltr">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={query}
              onChange={e => setQuery(e.target.value)}
              placeholder="Search docs (e.g. CRC32C, NOR)..."
              aria-label="Search engineering documentation"
              className="w-full pl-8 pr-3 py-1.5 text-xs bg-slate-950 border border-slate-800 rounded-lg text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
            />
          </div>

          <div className="space-y-4">
            {(['core', 'spec', 'safety', 'repo'] as DocEntry['group'][]).map(group => {
              const items = filteredDocs.filter(d => d.group === group);
              if (items.length === 0) return null;
              return (
                <div key={group}>
                  <div className="text-[10px] font-mono uppercase tracking-wider text-slate-500 px-2 mb-1.5">
                    {GROUP_LABELS[group]}
                  </div>
                  <div className="space-y-0.5">
                    {items.map(doc => {
                      const isActive = doc.id === activeDoc.id;
                      return (
                        <button
                          key={doc.id}
                          type="button"
                          onClick={() => setSelectedId(doc.id)}
                          className={`w-full text-left px-2.5 py-2 rounded-lg text-xs flex items-center justify-between gap-2 transition-colors ${
                            isActive
                              ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 font-semibold'
                              : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent'
                          }`}
                        >
                          <span className="flex items-center gap-2 min-w-0 truncate">
                            {getIconForDoc(doc)}
                            <span className="truncate">{doc.title}</span>
                          </span>
                          {doc.badge && (
                            <span
                              className={`text-[10px] font-mono px-1.5 py-0.5 rounded shrink-0 ${
                                doc.id === 'limitations'
                                  ? 'bg-amber-500/15 text-amber-300'
                                  : 'bg-cyan-500/15 text-cyan-300'
                              }`}
                            >
                              {doc.badge}
                            </span>
                          )}
                        </button>
                      );
                    })}
                  </div>
                </div>
              );
            })}

            {filteredDocs.length === 0 && (
              <p className="text-xs text-slate-500 px-2 py-4 text-center">No matching documents.</p>
            )}
          </div>
        </aside>

        {/* Document Content Pane (always LTR for English technical docs) */}
        <article
          className="lg:col-span-9 bg-slate-900/70 border border-slate-800 rounded-xl p-6 lg:p-8 min-h-[540px]"
          dir="ltr"
        >
          <div>{parsedBlocks.map((block, idx) => renderBlock(block, idx))}</div>

          {/* Prev / Next Navigation Footer */}
          <div className="mt-10 pt-5 border-t border-slate-800 flex flex-wrap items-center justify-between gap-3">
            {prevDoc ? (
              <button
                type="button"
                onClick={() => setSelectedId(prevDoc.id)}
                className="px-3.5 py-2 rounded-lg bg-slate-950 border border-slate-800 hover:border-slate-700 text-xs text-slate-300 hover:text-white flex items-center gap-2 transition-colors"
              >
                <ChevronLeft className="w-4 h-4 text-cyan-400" />
                <span>{prevDoc.title}</span>
              </button>
            ) : (
              <div />
            )}

            {nextDoc && (
              <button
                type="button"
                onClick={() => setSelectedId(nextDoc.id)}
                className="px-3.5 py-2 rounded-lg bg-slate-950 border border-slate-800 hover:border-slate-700 text-xs text-slate-300 hover:text-white flex items-center gap-2 transition-colors"
              >
                <span>{nextDoc.title}</span>
                <ChevronRight className="w-4 h-4 text-cyan-400" />
              </button>
            )}
          </div>
        </article>
      </div>
    </div>
  );
};
