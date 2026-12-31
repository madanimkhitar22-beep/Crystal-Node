// SPDX-License-Identifier: Apache-2.0
import React from 'react';
import { Shield, PlayCircle, Lock, Code, Trophy, Globe, Binary, BookOpen } from 'lucide-react';

export type AppTab = 'replay' | 'audit' | 'root_cause' | 'spec' | 'challenge' | 'docs' | 'sdk';

interface HeaderProps {
  currentTab: AppTab;
  onSelectTab: (tab: AppTab) => void;
  lang: 'ar' | 'en';
  onToggleLang: () => void;
  onOpenExporter: () => void;
}

export const Header: React.FC<HeaderProps> = ({
  currentTab,
  onSelectTab,
  lang,
  onToggleLang,
  onOpenExporter,
}) => {
  return (
    <header className="sticky top-0 z-30 bg-slate-950/90 backdrop-blur-md border-b border-slate-800/80 px-4 lg:px-8 py-3 transition-colors">
      <div className="max-w-7xl mx-auto flex items-center justify-between gap-3 md:gap-6">
        {/* Zone 1: Brand Wordmark */}
        <div className="flex items-center gap-2.5 shrink-0">
          <div className="w-8 h-8 rounded-lg bg-gradient-to-tr from-cyan-500 to-blue-600 flex items-center justify-center text-slate-950 shadow-sm shadow-cyan-500/20">
            <Shield className="w-5 h-5 text-slate-950 stroke-[2.2]" />
          </div>
          <span className="text-base lg:text-lg font-bold tracking-tight text-white whitespace-nowrap flex items-center gap-2">
            <span>{lang === 'ar' ? 'العقد البلوري' : 'Crystal Node'}</span>
            <span className="hidden sm:inline text-slate-600 text-xs font-mono font-normal" aria-hidden="true">|</span>
            <span className="hidden sm:inline text-cyan-400 font-mono text-xs font-normal">
              {lang === 'ar' ? 'Flight Recorder' : 'IIoT Recorder'}
            </span>
          </span>
        </div>

        {/* Zone 2: Navigation Links */}
        <nav className="hidden md:flex items-center gap-1 text-xs font-medium text-slate-300">
          <button
            onClick={() => onSelectTab('replay')}
            className={`px-2.5 py-1.5 rounded-md transition-colors whitespace-nowrap shrink-0 flex items-center gap-1.5 ${
              currentTab === 'replay'
                ? 'bg-slate-800 text-cyan-300 font-semibold'
                : 'text-slate-400 hover:text-white hover:bg-slate-900/60'
            }`}
          >
            <PlayCircle className="w-3.5 h-3.5" />
            <span>{lang === 'ar' ? 'الإعادة الحتمية' : 'Replay'}</span>
          </button>

          <button
            onClick={() => onSelectTab('audit')}
            className={`px-2.5 py-1.5 rounded-md transition-colors whitespace-nowrap shrink-0 flex items-center gap-1.5 ${
              currentTab === 'audit'
                ? 'bg-slate-800 text-cyan-300 font-semibold'
                : 'text-slate-400 hover:text-white hover:bg-slate-900/60'
            }`}
          >
            <Lock className="w-3.5 h-3.5" />
            <span>{lang === 'ar' ? 'تدقيق الحقب' : 'Epoch Audit'}</span>
          </button>

          <button
            onClick={() => onSelectTab('root_cause')}
            className={`px-2.5 py-1.5 rounded-md transition-colors whitespace-nowrap shrink-0 flex items-center gap-1.5 ${
              currentTab === 'root_cause'
                ? 'bg-slate-800 text-cyan-300 font-semibold'
                : 'text-slate-400 hover:text-white hover:bg-slate-900/60'
            }`}
          >
            <Shield className="w-3.5 h-3.5" />
            <span>{lang === 'ar' ? 'درع السلامة' : 'Safety Shield'}</span>
          </button>

          <button
            onClick={() => onSelectTab('spec')}
            className={`px-2.5 py-1.5 rounded-md transition-colors whitespace-nowrap shrink-0 flex items-center gap-1.5 ${
              currentTab === 'spec'
                ? 'bg-slate-800 text-cyan-300 font-semibold'
                : 'text-slate-400 hover:text-white hover:bg-slate-900/60'
            }`}
          >
            <Binary className="w-3.5 h-3.5" />
            <span>
              {lang === 'ar' ? (
                <>
                  مواصفة <span dir="ltr" className="inline-block">.crystal</span>
                </>
              ) : (
                '.crystal Spec'
              )}
            </span>
          </button>

          <button
            onClick={() => onSelectTab('docs')}
            className={`px-2.5 py-1.5 rounded-md transition-colors whitespace-nowrap shrink-0 flex items-center gap-1.5 ${
              currentTab === 'docs'
                ? 'bg-slate-800 text-cyan-300 font-semibold'
                : 'text-slate-400 hover:text-white hover:bg-slate-900/60'
            }`}
          >
            <BookOpen className="w-3.5 h-3.5" />
            <span>{lang === 'ar' ? 'التوثيق التقني' : 'Docs'}</span>
          </button>

          <button
            onClick={() => onSelectTab('challenge')}
            className={`px-2.5 py-1.5 rounded-md transition-colors whitespace-nowrap shrink-0 flex items-center gap-1.5 ${
              currentTab === 'challenge'
                ? 'bg-slate-800 text-amber-300 font-semibold'
                : 'text-slate-400 hover:text-white hover:bg-slate-900/60'
            }`}
          >
            <Trophy className="w-3.5 h-3.5 text-amber-400" />
            <span>{lang === 'ar' ? 'التحدي' : 'Challenge'}</span>
          </button>
        </nav>

        {/* Zone 3: Primary Actions (Language toggle + C/C++ SDK Exporter) */}
        <div className="flex items-center gap-2 shrink-0">
          <button
            onClick={onToggleLang}
            className="px-2.5 py-1.5 text-xs font-mono font-medium rounded-md border border-slate-700 bg-slate-900 text-slate-300 hover:text-white hover:border-slate-600 transition-colors flex items-center gap-1.5"
            aria-label="Toggle Language"
          >
            <Globe className="w-3.5 h-3.5" />
            <span>{lang === 'ar' ? 'English' : 'عربي'}</span>
          </button>

          <button
            onClick={onOpenExporter}
            className="px-3 py-1.5 text-xs font-semibold rounded-md bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition-colors flex items-center gap-1.5 shadow-sm shadow-cyan-500/20 whitespace-nowrap shrink-0"
          >
            <Code className="w-3.5 h-3.5 stroke-[2.4]" />
            <span>{lang === 'ar' ? 'كود C/C++' : 'C/C++ SDK'}</span>
          </button>
        </div>
      </div>

      {/* Compact Mobile Navigation Strip */}
      <nav className="flex md:hidden items-center gap-1 overflow-x-auto pt-2.5 mt-2 border-t border-slate-800/70 text-xs font-medium">
        {(
          [
            ['replay', lang === 'ar' ? 'الإعادة' : 'Replay'],
            ['audit', lang === 'ar' ? 'الحقب' : 'Audit'],
            ['root_cause', lang === 'ar' ? 'السلامة' : 'Shield'],
            ['spec', '.crystal'],
            ['docs', lang === 'ar' ? 'التوثيق' : 'Docs'],
            ['challenge', lang === 'ar' ? 'التحدي' : 'Challenge'],
          ] as [AppTab, string][]
        ).map(([tabId, label]) => (
          <button
            key={tabId}
            onClick={() => onSelectTab(tabId)}
            dir={tabId === 'spec' ? 'ltr' : undefined}
            className={`px-2.5 py-1 rounded-md whitespace-nowrap shrink-0 ${
              currentTab === tabId
                ? 'bg-slate-800 text-cyan-300 font-semibold'
                : 'text-slate-400 hover:text-white'
            }`}
          >
            {label}
          </button>
        ))}
      </nav>
    </header>
  );
};
