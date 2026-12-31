// SPDX-License-Identifier: Apache-2.0
import React, { useState } from 'react';
import { ShieldCheck, Copy, Check, Terminal, FileCode, Cpu, AlertTriangle, Shield } from 'lucide-react';
import { RootCauseCategory, ScenarioIncident } from '../types/flightRecord';

interface RootCausePanelProps {
  scenario: ScenarioIncident;
  lang: 'ar' | 'en';
}

const ALL_CATEGORIES: {
  key: RootCauseCategory;
  labelEn: string;
  labelAr: string;
  descEn: string;
  descAr: string;
}[] = [
  {
    key: 'SOFTWARE_FAULT',
    labelEn: 'SOFTWARE_FAULT',
    labelAr: 'SOFTWARE_FAULT (خلل منطقي داخلي)',
    descEn: 'Internal firmware logic, race condition, or ISR priority error',
    descAr: 'خطأ في المنطق البرمجي الداخلي أو أولويات المقاطعات',
  },
  {
    key: 'EXTERNAL_INTERFERENCE',
    labelEn: 'EXTERNAL_INTERFERENCE',
    labelAr: 'EXTERNAL_INTERFERENCE (تداخل أو صدمة خارجية)',
    descEn: 'EMI burst, grid voltage surge, or external bus corruption',
    descAr: 'تداخل كهرومغناطيسي EMI أو صدمة جهد كهربائي أو عطل حساس',
  },
  {
    key: 'HUMAN_OPERATION',
    labelEn: 'HUMAN_OPERATION',
    labelAr: 'HUMAN_OPERATION (تشغيل بشري)',
    descEn: 'Operator override, manual SCADA setpoint, or misconfiguration',
    descAr: 'تجاوز يدوي من المشغّل أو تعديل إعدادات أثناء التشغيل',
  },
  {
    key: 'ENVIRONMENTAL',
    labelEn: 'ENVIRONMENTAL',
    labelAr: 'ENVIRONMENTAL (ظروف بيئية)',
    descEn: 'Temperature, vibration, or pressure exceeding operating envelope',
    descAr: 'حرارة أو ضغط أو اهتزاز خارج نطاق المواصفة القياسية',
  },
  {
    key: 'INDETERMINATE',
    labelEn: 'INDETERMINATE',
    labelAr: 'INDETERMINATE (بيانات غير كافية)',
    descEn: 'Insufficient telemetry or truncated brownout epoch',
    descAr: 'بيانات غير مكتملة أو انقطاع مفاجئ قبل إغلاق الحقبة',
  },
];

export const RootCausePanel: React.FC<RootCausePanelProps> = ({ scenario, lang }) => {
  const [copied, setCopied] = useState(false);

  const handleCopy = () => {
    navigator.clipboard.writeText(scenario.cPatchSnippet);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const { classification } = scenario;
  const isNoSoftwareFault = classification.primary !== 'SOFTWARE_FAULT';

  return (
    <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 lg:p-6 shadow-lg mb-6 space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="flex items-center gap-2.5">
          <Shield className="w-5 h-5 text-cyan-400" />
          <div>
            <h2 className="text-base font-bold text-white">
              {lang === 'ar'
                ? 'درع الامتثال للسلامة وتصنيف السبب الجذري (Safety Compliance Shield)'
                : 'Safety Compliance Shield & Root Cause Classification'}
            </h2>
            <p className="text-xs text-slate-400">
              {lang === 'ar'
                ? 'توثيق حيادي يفصل بين الخطأ البرمجي والتدخل الخارجي والتشغيل البشري كدليل قانوني وهندسي.'
                : 'Impartial forensic classification distinguishing firmware logic from external interference and operator actions.'}
            </p>
          </div>
        </div>
        <span
          className={`px-3 py-1 rounded-md font-mono text-xs font-bold border ${
            isNoSoftwareFault
              ? 'bg-emerald-950/40 border-emerald-500/50 text-emerald-300'
              : 'bg-amber-950/40 border-amber-500/50 text-amber-300'
          }`}
        >
          {isNoSoftwareFault
            ? lang === 'ar'
              ? 'براءة البرمجيات: سبب خارجي'
              : 'PRIMARY: EXTERNAL / NON-SW'
            : lang === 'ar'
            ? 'السبب الرئيسي: خلل برمجي'
            : 'PRIMARY: SOFTWARE_FAULT'}
        </span>
      </div>

      {/* Explicit Root Cause Classification Matrix */}
      <div className="bg-slate-950 rounded-xl border border-slate-800 p-4 lg:p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <span className="text-xs font-mono font-bold text-cyan-400">
            ROOT CAUSE CLASSIFICATION (CRYSTAL SPEC v0.1)
          </span>
          <span className="text-[11px] font-mono text-slate-500">
            [X] Primary · [+] Contributing · [ ] Cleared
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-2.5 mb-4" dir="ltr">
          {ALL_CATEGORIES.map(cat => {
            const isPrimary = classification.primary === cat.key;
            const isContrib = classification.contributing.includes(cat.key);
            return (
              <div
                key={cat.key}
                className={`p-3 rounded-lg border text-left transition-colors ${
                  isPrimary
                    ? 'bg-cyan-950/40 border-cyan-500/70 text-cyan-100'
                    : isContrib
                    ? 'bg-amber-950/20 border-amber-500/40 text-amber-100'
                    : 'bg-slate-900/60 border-slate-800/80 text-slate-500'
                }`}
              >
                <div className="flex items-center justify-between font-mono text-[11px] font-bold mb-1" dir="ltr">
                  <span>{isPrimary ? '[X]' : isContrib ? '[+]' : '[ ]'}</span>
                  <span className="truncate ms-1.5">{cat.key}</span>
                </div>
                <p
                  className={`text-[11px] leading-snug font-sans opacity-90 ${
                    lang === 'ar' ? 'text-right' : 'text-left'
                  }`}
                  dir={lang === 'ar' ? 'rtl' : 'ltr'}
                >
                  {lang === 'ar' ? cat.descAr : cat.descEn}
                </p>
              </div>
            );
          })}
        </div>

        {/* Non-Negligence Statement */}
        <div
          className={`p-3.5 rounded-lg border text-xs leading-relaxed flex items-start gap-2.5 ${
            isNoSoftwareFault
              ? 'bg-emerald-950/25 border-emerald-500/40 text-emerald-200'
              : 'bg-slate-900 border-slate-800 text-slate-200'
          }`}
        >
          <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
          <div>
            <strong className="block mb-0.5 text-white">
              {lang === 'ar' ? 'شهادة التوثيق والامتثال:' : 'Compliance & Attribution Statement:'}
            </strong>
            <span>
              {lang === 'ar'
                ? classification.nonNegligenceStatement.ar
                : classification.nonNegligenceStatement.en}
            </span>
          </div>
        </div>
      </div>

      {/* Bottom 2-Column Diagnosis + C Patch */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Left: Forensic Diagnosis */}
        <div className="space-y-4">
          <div className="bg-slate-950 p-4 rounded-xl border border-slate-800">
            <div className="flex items-center gap-2 text-xs font-bold text-red-400 mb-2">
              <AlertTriangle className="w-4 h-4" />
              <span>{lang === 'ar' ? 'السبب الجذري الموثق (Root Cause):' : 'Documented Root Cause:'}</span>
            </div>
            <p className="text-sm text-slate-200 leading-relaxed font-sans">
              {lang === 'ar' ? scenario.rootCause.ar : scenario.rootCause.en}
            </p>
          </div>

          <div className="bg-slate-950 p-4 rounded-xl border border-slate-800">
            <div className="flex items-center gap-2 text-xs font-bold text-cyan-400 mb-2">
              <Cpu className="w-4 h-4" />
              <span>{lang === 'ar' ? 'المعمارية العتادية المتأثرة:' : 'Target Hardware Envelope:'}</span>
            </div>
            <div className="grid grid-cols-2 gap-2 text-xs font-mono">
              <div className="p-2 rounded bg-slate-900 border border-slate-800">
                <span className="text-slate-500 block text-[10px]">Architecture</span>
                <span className="text-slate-200 font-bold">{scenario.targetMCU}</span>
              </div>
              <div className="p-2 rounded bg-slate-900 border border-slate-800">
                <span className="text-slate-500 block text-[10px]">Core Frequency</span>
                <span className="text-slate-200 font-bold">{scenario.clockSpeedMHz} MHz</span>
              </div>
            </div>
          </div>
        </div>

        {/* Right: C/C++ Firmware Patch Snippet */}
        <div className="bg-slate-950 rounded-xl border border-slate-800 overflow-hidden flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between px-4 py-2.5 bg-slate-900 border-b border-slate-800">
              <div className="flex items-center gap-2">
                <FileCode className="w-4 h-4 text-emerald-400" />
                <span className="text-xs font-mono text-slate-300">firmware_patch.c</span>
              </div>
              <button
                onClick={handleCopy}
                className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white text-xs font-mono transition-colors flex items-center gap-1.5"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copied ? (lang === 'ar' ? 'تم النسخ!' : 'Copied!') : (lang === 'ar' ? 'نسخ الشفرة' : 'Copy Patch')}</span>
              </button>
            </div>
            <pre className="p-4 text-xs font-mono text-emerald-300 leading-relaxed overflow-x-auto text-left" dir="ltr">
              <code>{scenario.cPatchSnippet}</code>
            </pre>
          </div>

          <div className="p-3 bg-slate-900/60 border-t border-slate-800 text-[11px] text-slate-400 flex items-center gap-2">
            <Terminal className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>
              {isNoSoftwareFault
                ? lang === 'ar'
                  ? 'الشفرة الحالية مطابقة للمعايير؛ الدليل التشفيري محفوظ في سلسلة الحقب.'
                  : 'Firmware verified compliant; cryptographic proof sealed in Epoch chain.'
                : lang === 'ar'
                ? 'بتطبيق هذا التصحيح في الكود العتادي، يتم تأمين المراقب ومنع تكرار العطل.'
                : 'Applying this patch enforces the safety invariant and prevents deterministic recurrence.'}
            </span>
          </div>
        </div>
      </div>
    </div>
  );
};
