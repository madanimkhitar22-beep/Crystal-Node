// SPDX-License-Identifier: Apache-2.0
import React, { useState, useEffect } from 'react';
import { Lock, ShieldCheck, ShieldAlert, Bug, RefreshCw, Key, Zap, Layers, PowerOff } from 'lucide-react';
import { EofValidationResult, EpochBlock, FlightFrame, TamperAuditResult } from '../types/flightRecord';
import { auditCryptographicChain, auditSimulatedPreset, buildEpochChain, computeEpochBatchingMetrics } from '../engine/crypto';

interface TamperAuditPanelProps {
  frames: FlightFrame[];
  clockSpeedMHz: number;
  onInjectTamper: (targetFrameId: number) => void;
  onRestoreOriginal: () => void;
  isTampered: boolean;
  simulateBrownout: boolean;
  onToggleBrownout: () => void;
  binaryEpochs?: EpochBlock[];
  eofValidation?: EofValidationResult;
  isLoadedBinary?: boolean;
  fileIncompleteFlag?: boolean;
  loadedBuffer?: Uint8Array | null;
  parsedEofOffset?: number;
  lang: 'ar' | 'en';
}

export type AuditBannerTone = 'error' | 'warning' | 'orange' | 'info' | 'success';

export function getHeaderCrcBadge(auditResult: TamperAuditResult): {
  label: 'RECOMPUTED' | 'CONTAINER ONLY' | 'UNVERIFIED';
  tone: 'success' | 'warning';
} {
  if (auditResult.headerCrcVerified) {
    return { label: 'RECOMPUTED', tone: 'success' };
  }
  if (auditResult.epochDigestVerified && auditResult.verificationScope === 'PURE_BINARY') {
    return { label: 'CONTAINER ONLY', tone: 'warning' };
  }
  return { label: 'UNVERIFIED', tone: 'warning' };
}

export function getAuditBannerPresentation(
  auditResult: TamperAuditResult,
  lang: 'ar' | 'en'
): { tone: AuditBannerTone; heading: string; showShieldAlert: boolean; showPowerOff: boolean } {
  const hasBrownout = Boolean(auditResult.brownoutDetected || auditResult.completeness === 'INCOMPLETE_BROWNOUT');
  const integrityStatus = auditResult.integrityCheckStatus ?? (auditResult.integrityValid ? 'VERIFIED' : 'FAILED');

  if (!auditResult.isValid) {
    return {
      tone: 'error',
      heading:
        lang === 'ar'
          ? 'تحذير أمني: فشل التحقق من النزاهة أو البنية!'
          : 'Verification Failed: Integrity or Structural Error!',
      showShieldAlert: true,
      showPowerOff: false,
    };
  }

  // Always preserve unverified / simulated / partial status ahead of brownout completeness labels
  if (auditResult.verificationScope === 'SIMULATED_PRESET') {
    return {
      tone: hasBrownout ? 'orange' : 'info',
      heading:
        lang === 'ar'
          ? `سيناريو محاكاة (غير موثق — NOT VERIFIED): فحص في الذاكرة فقط${hasBrownout ? ' · INCOMPLETE_BROWNOUT' : ''}`
          : `Simulated Preset (NOT VERIFIED): In-Memory Check Only${hasBrownout ? ' · INCOMPLETE_BROWNOUT' : ''}`,
      showShieldAlert: false,
      showPowerOff: hasBrownout,
    };
  }

  if (auditResult.verificationScope === 'WEB_ARCHIVE') {
    return {
      tone: hasBrownout ? 'orange' : 'warning',
      heading:
        lang === 'ar'
          ? `تحقق جزئي (Web Archive · النزاهة NOT VERIFIED): F13${hasBrownout ? ' · غير مكتمل (INCOMPLETE_BROWNOUT_EOF)' : ''}`
          : `Partial Verification (Web Archive · Integrity NOT VERIFIED · F13)${hasBrownout ? ' · INCOMPLETE (INCOMPLETE_BROWNOUT_EOF)' : ''}`,
      showShieldAlert: false,
      showPowerOff: hasBrownout,
    };
  }

  if (auditResult.completeness === 'EMPTY' || (auditResult.verificationScope === 'EMPTY' && integrityStatus !== 'VERIFIED')) {
    return {
      tone: hasBrownout ? 'orange' : 'info',
      heading:
        lang === 'ar'
          ? `سجل فارغ: ذيل EOF صالح (0 إطار، النزاهة غير موثقة)${hasBrownout ? ' · INCOMPLETE_BROWNOUT_EOF' : ''}`
          : `Empty Recording: Raw EOF Valid (0 Frames, Integrity NOT VERIFIED)${hasBrownout ? ' · INCOMPLETE_BROWNOUT_EOF' : ''}`,
      showShieldAlert: false,
      showPowerOff: hasBrownout,
    };
  }

  if (auditResult.verificationStatus === 'PARTIAL' || !auditResult.headerCrcVerified || integrityStatus !== 'VERIFIED') {
    return {
      tone: hasBrownout ? 'orange' : 'warning',
      heading:
        lang === 'ar'
          ? `تحقق جزئي (Pure Binary — ترويسة الحاوية فقط): ${hasBrownout ? 'غير مكتمل (INCOMPLETE_BROWNOUT_EOF)' : 'ترويسة EpochBlock.rawHeaderBytes مفقودة'}`
          : `Partial Verification (Pure Binary — Container Header Only)${hasBrownout ? ' · INCOMPLETE (INCOMPLETE_BROWNOUT_EOF)' : ' · EpochBlock.rawHeaderBytes Omitted'}`,
      showShieldAlert: false,
      showPowerOff: hasBrownout,
    };
  }

  if (hasBrownout) {
    return {
      tone: 'orange',
      heading:
        lang === 'ar'
          ? 'نزاهة داخلية سليمة (Pure Binary) — سجل غير مكتمل (INCOMPLETE_BROWNOUT_EOF)'
          : 'Integrity Valid (Pure Binary) — INCOMPLETE Recording (INCOMPLETE_BROWNOUT_EOF)',
      showShieldAlert: false,
      showPowerOff: true,
    };
  }

  return {
    tone: 'success',
    heading:
      lang === 'ar'
        ? 'تم التحقق الكامل: النزاهة الداخلية والسجل المكتمل سليمان'
        : 'Verified: Integrity & Complete Recording Confirmed',
    showShieldAlert: false,
    showPowerOff: false,
  };
}

export function getEpochFrameStatusDisplay(params: {
  auditResult: TamperAuditResult | null;
  isLoadedBinary: boolean;
  isPureBinaryHint: boolean;
  frameTampered: boolean;
  epochIncompleteBrownout: boolean;
  storedMerkleValid?: boolean;
  storedHeaderCrcValid?: boolean;
  lang: 'ar' | 'en';
}): {
  epochHashTone: 'emerald' | 'amber' | 'red' | 'slate';
  label: string;
  labelTone: 'emerald' | 'amber' | 'orange' | 'red' | 'slate';
} {
  const {
    auditResult,
    isLoadedBinary,
    isPureBinaryHint,
    frameTampered,
    epochIncompleteBrownout,
    storedMerkleValid,
    storedHeaderCrcValid,
    lang,
  } = params;

  const isSimulated =
    auditResult?.verificationScope === 'SIMULATED_PRESET' || !isLoadedBinary;
  const isPureBinary =
    auditResult && auditResult.verificationScope !== 'EMPTY'
      ? auditResult.verificationScope === 'PURE_BINARY'
      : isPureBinaryHint;

  // Never show emerald Sealed or emerald Epoch Hash when the active audit failed
  if (auditResult && !auditResult.isValid) {
    if (frameTampered) {
      return {
        epochHashTone: 'red',
        label: lang === 'ar' ? 'تلاعب مُكتشف!' : 'Tampered!',
        labelTone: 'amber',
      };
    }
    return {
      epochHashTone: 'red',
      label: isSimulated
        ? lang === 'ar'
          ? 'فشل التدقيق (محاكاة)'
          : 'Audit Failed (Simulated)'
        : isPureBinary
        ? lang === 'ar'
          ? 'فشل التدقيق (Pure Binary)'
          : 'Audit Failed (Pure Binary)'
        : lang === 'ar'
        ? 'فشل التدقيق (أرشيف)'
        : 'Audit Failed (Archive)',
      labelTone: 'red',
    };
  }

  if (frameTampered) {
    return {
      epochHashTone: 'amber',
      label: lang === 'ar' ? 'تلاعب مُكتشف!' : 'Tampered!',
      labelTone: 'amber',
    };
  }

  if (!isLoadedBinary) {
    return {
      epochHashTone: 'slate',
      label: epochIncompleteBrownout
        ? lang === 'ar'
          ? 'محاكاة (غير مكتمل)'
          : 'Preset (Incomplete)'
        : lang === 'ar'
        ? 'محاكاة'
        : 'Preset (Simulated)',
      labelTone: epochIncompleteBrownout ? 'orange' : 'slate',
    };
  }

  // Active audit passed with container-only Pure Binary header fallback (PARTIAL)
  if (auditResult && isPureBinary && auditResult.isValid && auditResult.verificationStatus === 'PARTIAL') {
    return {
      epochHashTone: 'amber',
      label: epochIncompleteBrownout
        ? lang === 'ar'
          ? 'جزئي (ترويسة الحاوية · غير مكتمل)'
          : 'Partial (Container Only · Incomplete)'
        : lang === 'ar'
        ? 'جزئي (ترويسة الحاوية فقط)'
        : 'Partial (Container Only)',
      labelTone: epochIncompleteBrownout ? 'orange' : 'amber',
    };
  }

  // Stored metadata or active audit indicates non-fully-verified state
  if (storedMerkleValid !== true || storedHeaderCrcValid !== true || !isPureBinary) {
    if (isPureBinary) {
      return {
        epochHashTone: 'amber',
        label: epochIncompleteBrownout
          ? lang === 'ar'
            ? 'غير موثق (Pure Binary · غير مكتمل)'
            : 'Unverified (Pure Binary · Incomplete)'
          : lang === 'ar'
          ? 'غير موثق (Pure Binary)'
          : 'Unverified (Pure Binary)',
        labelTone: epochIncompleteBrownout ? 'orange' : 'amber',
      };
    }
    return {
      epochHashTone: 'amber',
      label: epochIncompleteBrownout
        ? lang === 'ar'
          ? 'غير موثق بالكامل (أرشيف · غير مكتمل)'
          : 'Unverified (Archive · Incomplete)'
        : lang === 'ar'
        ? 'غير موثق بالكامل (أرشيف)'
        : 'Unverified (Archive)',
      labelTone: epochIncompleteBrownout ? 'orange' : 'amber',
    };
  }

  // R01F-04: Distinguish stored metadata passed pre-audit vs active audit verified (including brownout epochs)
  if (auditResult && auditResult.isValid && auditResult.integrityCheckStatus === 'VERIFIED') {
    if (epochIncompleteBrownout) {
      return {
        epochHashTone: 'emerald',
        label: lang === 'ar' ? 'جزئي (غير مكتمل)' : 'Partial (Incomplete Epoch)',
        labelTone: 'orange',
      };
    }
    return {
      epochHashTone: 'emerald',
      label: lang === 'ar' ? 'موثق ✓' : 'Sealed ✓',
      labelTone: 'emerald',
    };
  }

  return {
    epochHashTone: 'slate',
    label: epochIncompleteBrownout
      ? lang === 'ar'
        ? 'بيانات مخزنة (لم يُدقَّق بعد · غير مكتمل)'
        : 'Stored (Not Audited · Incomplete)'
      : lang === 'ar'
      ? 'بيانات مخزنة (لم يُدقَّق بعد)'
      : 'Stored (Not Audited)',
    labelTone: epochIncompleteBrownout ? 'orange' : 'slate',
  };
}

export const TamperAuditPanel: React.FC<TamperAuditPanelProps> = ({
  frames,
  clockSpeedMHz,
  onInjectTamper,
  onRestoreOriginal,
  isTampered,
  simulateBrownout,
  onToggleBrownout,
  binaryEpochs,
  eofValidation,
  isLoadedBinary = false,
  fileIncompleteFlag = false,
  loadedBuffer = null,
  parsedEofOffset,
  lang,
}) => {
  const [auditResult, setAuditResult] = useState<TamperAuditResult | null>(null);

  useEffect(() => {
    setAuditResult(null);
  }, [
    frames,
    binaryEpochs,
    isLoadedBinary,
    loadedBuffer,
    eofValidation,
    fileIncompleteFlag,
    parsedEofOffset,
    simulateBrownout,
  ]);

  const isPureBinaryHint =
    isLoadedBinary &&
    (frames.some(f => f.rawFrameBytes !== undefined) ||
      Boolean(binaryEpochs?.some(ep => ep.rawHeaderBytes !== undefined)));

  const epochs = binaryEpochs && binaryEpochs.length > 0
    ? binaryEpochs.map(ep => ({
        ...ep,
        frames: frames.filter(f => (f.epochIndex ?? 0) === ep.epochIndex),
      }))
    : buildEpochChain(frames, 3, simulateBrownout);
  const batchMetrics = computeEpochBatchingMetrics(clockSpeedMHz);

  const handleRunAudit = () => {
    const result = isLoadedBinary
      ? auditCryptographicChain(
          frames,
          3,
          fileIncompleteFlag,
          binaryEpochs,
          eofValidation,
          loadedBuffer ?? undefined,
          parsedEofOffset
        )
      : auditSimulatedPreset(frames, 3, simulateBrownout);
    setAuditResult(result);
  };

  return (
    <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 lg:p-6 shadow-lg mb-6">
      {/* Header Row */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4 mb-5">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <Lock className="w-5 h-5 text-cyan-400" />
            <h2 className="text-base font-bold text-white">
              {lang === 'ar'
                ? 'محرك التدقيق الهرمي وتجميع الحقب (Epoch Batching)'
                : '3-Tier Epoch Batching & Tamper-Evident Ledger'}
            </h2>
          </div>
          <p className="text-xs text-slate-400">
            {lang === 'ar'
              ? 'المستوى 1: فحص CRC32C لكل إطار (~10 دورات) · المستوى 2: هاش حقبة SHA-256 المتسلسل · المستوى 3: حماية Brownout.'
              : 'Tier 1: Per-frame CRC32C (~10 cycles) · Tier 2: Chained Epoch Hash (SHA-256) · Tier 3: Power-loss Brownout EOF.'}
          </p>
        </div>

        {/* Action Buttons */}
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={onToggleBrownout}
            disabled={isLoadedBinary}
            title={
              isLoadedBinary
                ? lang === 'ar'
                  ? 'معطّل أثناء تدقيق ملف ثنائي محمّل'
                  : 'Disabled when inspecting a loaded binary file'
                : undefined
            }
            className={`px-3 py-2 text-xs font-semibold rounded-lg border transition-colors flex items-center gap-1.5 ${
              isLoadedBinary
                ? 'bg-slate-900 border-slate-800 text-slate-500 cursor-not-allowed opacity-60'
                : simulateBrownout
                ? 'bg-orange-950/50 border-orange-500/70 text-orange-300'
                : 'bg-slate-950 border-slate-700 text-slate-300 hover:border-slate-600'
            }`}
          >
            <PowerOff className="w-3.5 h-3.5" />
            <span>
              {isLoadedBinary
                ? fileIncompleteFlag
                  ? lang === 'ar'
                    ? 'علم الملف: INCOMPLETE_EPOCH'
                    : 'File Flag: INCOMPLETE_EPOCH'
                  : lang === 'ar'
                  ? 'المحاكاة معطّلة (ملف محمّل)'
                  : 'Simulation Disabled (Loaded File)'
                : simulateBrownout
                ? lang === 'ar'
                  ? 'انقطاع طاقة: INCOMPLETE_EPOCH'
                  : 'Brownout: INCOMPLETE_EPOCH'
                : lang === 'ar'
                ? 'محاكاة انقطاع طاقة (Brownout)'
                : 'Simulate Power-Loss Brownout'}
            </span>
          </button>

          {isTampered ? (
            <button
              onClick={onRestoreOriginal}
              className="px-3.5 py-2 text-xs font-semibold rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white transition-colors flex items-center gap-1.5 shadow-sm shadow-emerald-600/20"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>{lang === 'ar' ? 'استعادة السلسلة الأصلية' : 'Restore Original Chain'}</span>
            </button>
          ) : (
            <button
              onClick={() => onInjectTamper(2)}
              className="px-3.5 py-2 text-xs font-semibold rounded-lg border border-amber-500/50 bg-amber-950/30 hover:bg-amber-900/40 text-amber-300 transition-colors flex items-center gap-1.5"
            >
              <Bug className="w-3.5 h-3.5 text-amber-400" />
              <span>{lang === 'ar' ? 'محاكاة تلاعب في الإطار #2' : 'Inject Tamper in Frame #2'}</span>
            </button>
          )}

          <button
            onClick={handleRunAudit}
            className="px-4 py-2 text-xs font-semibold rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition-colors flex items-center gap-1.5 shadow-sm shadow-cyan-500/20"
          >
            <ShieldCheck className="w-4 h-4 stroke-[2.4]" />
            <span>{lang === 'ar' ? 'فحص النزاهة الآن' : 'Verify Epochs & CRC'}</span>
          </button>
        </div>
      </div>

      {/* Crypto Overhead Savings Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 mb-6 font-mono text-xs">
        <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800">
          <div className="text-[10px] text-slate-500 mb-1">
            {lang === 'ar' ? 'المستوى 1: تكلفة فحص الإطار (CRC32C)' : 'Tier 1: Per-Frame CRC32C Latency'}
          </div>
          <div className="text-cyan-300 font-bold text-sm tabular-nums inline-block" dir="ltr">~{batchMetrics.frameCrcNs} ns / frame</div>
        </div>
        <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800">
          <div className="text-[10px] text-slate-500 mb-1">
            {lang === 'ar' ? 'المستوى 2: SHA-256 لكل 64 إطاراً' : 'Tier 2: Batched Epoch SHA-256'}
          </div>
          <div className="text-slate-200 font-bold text-sm tabular-nums inline-block" dir="ltr">
            {batchMetrics.epochBatchedUs} µs <span className="text-slate-500 text-xs font-normal">(vs {batchMetrics.perFrameSha256Us} µs)</span>
          </div>
        </div>
        <div className="bg-slate-950 p-3.5 rounded-lg border border-emerald-500/30">
          <div className="text-[10px] text-slate-500 mb-1 flex items-center gap-1">
            <Zap className="w-3 h-3 text-emerald-400" />
            <span>{lang === 'ar' ? 'وفر دورات المعالج (CPU Cycle Savings)' : 'Crypto CPU Cycle Savings'}</span>
          </div>
          <div className="text-emerald-400 font-bold text-sm tabular-nums">
            {batchMetrics.cycleSavingsPercent}% {lang === 'ar' ? 'أسرع على' : 'Saved @'} {clockSpeedMHz}MHz
          </div>
        </div>
      </div>

      {/* Audit Result Banner */}
      {auditResult && (() => {
        const banner = getAuditBannerPresentation(auditResult, lang);
        const hdrBadge = getHeaderCrcBadge(auditResult);
        const integrityStatus = auditResult.integrityCheckStatus ?? (auditResult.integrityValid ? 'VERIFIED' : 'FAILED');
        return (
        <div
          className={`p-4 rounded-xl border mb-6 transition-all ${
            banner.tone === 'error'
              ? 'bg-red-950/40 border-red-500/60 text-red-200'
              : banner.tone === 'orange'
              ? 'bg-orange-950/30 border-orange-500/60 text-orange-200'
              : banner.tone === 'warning'
              ? 'bg-amber-950/25 border-amber-500/50 text-amber-100'
              : banner.tone === 'info'
              ? 'bg-slate-950/80 border-cyan-500/40 text-cyan-100'
              : 'bg-emerald-950/30 border-emerald-500/50 text-emerald-200'
          }`}
        >
          <div className="flex items-start gap-3">
            {banner.showShieldAlert ? (
              <ShieldAlert className="w-5 h-5 text-red-400 shrink-0 mt-0.5" />
            ) : banner.showPowerOff ? (
              <PowerOff className="w-5 h-5 text-orange-400 shrink-0 mt-0.5" />
            ) : (
              <ShieldCheck
                className={`w-5 h-5 shrink-0 mt-0.5 ${
                  banner.tone === 'warning'
                    ? 'text-amber-400'
                    : banner.tone === 'info'
                    ? 'text-cyan-400'
                    : 'text-emerald-400'
                }`}
              />
            )}
            <div className="flex-1 min-w-0">
              <h4 className="text-sm font-bold mb-1">{banner.heading}</h4>
              <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] font-mono text-slate-300 mb-2" dir="ltr">
                <span>
                  Integrity:{' '}
                  <strong
                    className={
                      integrityStatus === 'VERIFIED'
                        ? 'text-emerald-300'
                        : integrityStatus === 'NOT_VERIFIED'
                        ? 'text-amber-300'
                        : 'text-red-300'
                    }
                  >
                    {integrityStatus === 'VERIFIED'
                      ? 'PASS'
                      : integrityStatus === 'NOT_VERIFIED'
                      ? 'NOT VERIFIED'
                      : 'FAIL'}
                  </strong>
                </span>
                <span>
                  Structure:{' '}
                  <strong className={auditResult.structureValid ? 'text-emerald-300' : 'text-red-300'}>
                    {auditResult.structureValid ? 'PASS' : 'FAIL'}
                  </strong>
                </span>
                <span>
                  Completeness:{' '}
                  <strong
                    className={
                      auditResult.completeness === 'COMPLETE'
                        ? 'text-emerald-300'
                        : auditResult.completeness === 'INCOMPLETE_BROWNOUT'
                        ? 'text-orange-300'
                        : auditResult.completeness === 'EMPTY'
                        ? 'text-cyan-300'
                        : 'text-red-300'
                    }
                  >
                    {auditResult.completeness}
                  </strong>
                </span>
                <span>
                  EOF:{' '}
                  <strong
                    className={
                      auditResult.eofCheckStatus === 'VERIFIED' || auditResult.eofVerified
                        ? 'text-emerald-300'
                        : auditResult.eofCheckStatus === 'FAILED'
                        ? 'text-red-300'
                        : 'text-slate-400'
                    }
                  >
                    {auditResult.eofCheckStatus === 'VERIFIED' || auditResult.eofVerified
                      ? 'VERIFIED'
                      : auditResult.eofCheckStatus === 'FAILED'
                      ? 'FAILED'
                      : auditResult.eofCheckStatus === 'NOT_APPLICABLE' ||
                        auditResult.verificationScope === 'SIMULATED_PRESET'
                      ? 'N/A (SIMULATED)'
                      : 'NOT CHECKED'}
                  </strong>
                </span>
                <span>
                  Digest:{' '}
                  <strong
                    className={
                      auditResult.epochDigestVerified
                        ? 'text-emerald-300'
                        : auditResult.verificationScope === 'SIMULATED_PRESET'
                        ? 'text-slate-400'
                        : 'text-amber-300'
                    }
                  >
                    {auditResult.epochDigestVerified
                      ? 'VERIFIED'
                      : auditResult.verificationScope === 'SIMULATED_PRESET'
                      ? 'SIMULATED'
                      : 'UNVERIFIED'}
                  </strong>
                </span>
                <span>
                  HdrCRC:{' '}
                  <strong className={hdrBadge.tone === 'success' ? 'text-emerald-300' : 'text-amber-300'}>
                    {hdrBadge.label}
                  </strong>
                </span>
              </div>
              <p className="text-xs text-slate-300 mb-2">
                {lang === 'ar' ? auditResult.explanation.ar : auditResult.explanation.en}
              </p>
              {auditResult.limitations && auditResult.limitations.length > 0 && (
                <ul className="text-[11px] text-amber-200/90 list-disc list-inside mb-2 space-y-0.5">
                  {auditResult.limitations.map((lim, idx) => (
                    <li key={idx}>{lim}</li>
                  ))}
                </ul>
              )}
              {auditResult.expectedHash && (
                <div className="text-[11px] font-mono bg-slate-950/80 p-2.5 rounded border border-slate-800 space-y-1" dir="ltr">
                  <div className="truncate">
                    <span className="text-slate-500">Observed Digest: </span>
                    <span className="text-red-400">{auditResult.actualHash}</span>
                  </div>
                  <div className="truncate">
                    <span className="text-slate-500">Recomputed Valid: </span>
                    <span className="text-emerald-400">{auditResult.expectedHash}</span>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
        );
      })()}

      {/* Epoch Blocks Visualization */}
      <div className="space-y-4">
        <div className="text-xs font-bold text-slate-300 flex items-center justify-between">
          <span className="flex items-center gap-1.5">
            <Layers className="w-4 h-4 text-cyan-400" />
            <span>{lang === 'ar' ? 'الحقب التشفيرية المتسلسلة (Chained Epoch Hash Blocks):' : 'Chained Epoch Hash Blocks:'}</span>
          </span>
          <span className="text-slate-500 font-mono text-[11px]" dir="ltr">
            {epochs.length} Epochs · {frames.length} Frames
          </span>
        </div>

        {epochs.map(epoch => {
          const epochHeaderDisplay = getEpochFrameStatusDisplay({
            auditResult,
            isLoadedBinary,
            isPureBinaryHint,
            frameTampered: epoch.frames.some(f => Boolean(f.isTampered)),
            epochIncompleteBrownout: epoch.incompleteBrownout,
            storedMerkleValid: epoch.merkleValid,
            storedHeaderCrcValid: epoch.headerCrcValid,
            lang,
          });
          return (
          <div
            key={epoch.epochIndex}
            className={`rounded-xl border p-4 ${
              auditResult && !auditResult.isValid
                ? 'bg-red-950/15 border-red-500/40'
                : epoch.incompleteBrownout
                ? 'bg-orange-950/10 border-orange-500/40'
                : 'bg-slate-950/70 border-slate-800'
            }`}
          >
            {/* Epoch Header */}
            <div className="flex flex-wrap items-center justify-between gap-2 pb-3 mb-3 border-b border-slate-800/80 font-mono text-xs" dir="ltr">
              <div className="flex items-center gap-3">
                <span className="font-bold text-cyan-300">EPOCH #{epoch.epochIndex}</span>
                <span className="text-slate-400">
                  Frames {epoch.startFrameId}–{epoch.startFrameId + epoch.frameCount - 1} ({epoch.frameCount})
                </span>
                {epoch.incompleteBrownout && (
                  <span className="text-orange-400 font-bold">[FLAG: INCOMPLETE_EPOCH]</span>
                )}
              </div>
              <div className="flex items-center gap-4 text-[11px]">
                <span className="text-slate-400">
                  Hdr CRC32C: <strong className="text-slate-200">{epoch.headerCrc32c}</strong>
                </span>
                <span className="text-slate-400 truncate max-w-[210px]" title={epoch.merkleRoot}>
                  Epoch Hash:{' '}
                  <strong
                    className={
                      epochHeaderDisplay.epochHashTone === 'emerald'
                        ? 'text-emerald-300'
                        : epochHeaderDisplay.epochHashTone === 'red'
                        ? 'text-red-300'
                        : epochHeaderDisplay.epochHashTone === 'amber'
                        ? 'text-amber-300'
                        : 'text-slate-300'
                    }
                  >
                    {epoch.merkleRoot.slice(0, 14)}…
                  </strong>
                </span>
              </div>
            </div>

            {/* Frames inside Epoch */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              {epoch.frames.map(frame => {
                const isBreach = !frame.invariantCheck.passed;
                const frameStatus = getEpochFrameStatusDisplay({
                  auditResult,
                  isLoadedBinary,
                  isPureBinaryHint,
                  frameTampered: Boolean(frame.isTampered),
                  epochIncompleteBrownout: epoch.incompleteBrownout,
                  storedMerkleValid: epoch.merkleValid,
                  storedHeaderCrcValid: epoch.headerCrcValid,
                  lang,
                });
                return (
                  <div
                    key={frame.frameId}
                    className={`p-3 rounded-lg border font-mono text-xs transition-colors ${
                      frame.isTampered
                        ? 'bg-amber-950/20 border-amber-500/60'
                        : isBreach
                        ? 'bg-red-950/15 border-red-500/40'
                        : 'bg-slate-900/90 border-slate-800'
                    }`}
                  >
                    <div className="flex items-center justify-between mb-1.5" dir="ltr">
                      <div className="flex items-center gap-1.5">
                        <Key className="w-3 h-3 text-cyan-400" />
                        <span className="font-bold text-slate-200">Frame #{frame.frameId}</span>
                      </div>
                      <span className="text-[10px] text-slate-500 tabular-nums">
                        +{frame.timestampUs.toLocaleString()} µs
                      </span>
                    </div>

                    <div className="space-y-1 text-[10px]" dir="ltr">
                      <div className="flex justify-between">
                        <span className="text-slate-500">CRC32C:</span>
                        <span className="text-slate-300">{frame.crc32c || '—'}</span>
                      </div>
                      <div className="flex justify-between truncate">
                        <span className="text-slate-500">Hash:</span>
                        <span className={frame.isTampered ? 'text-amber-400 font-bold' : 'text-cyan-300'}>
                          {frame.blockHash.slice(0, 14)}…
                        </span>
                      </div>
                    </div>

                    <div className="mt-2 pt-2 border-t border-slate-800/80 flex items-center justify-between text-[11px]">
                      <span className="text-slate-400 font-mono text-[10px]">{frame.eventType}</span>
                      <span
                        className={
                          frameStatus.labelTone === 'emerald'
                            ? 'text-emerald-400 font-sans'
                            : frameStatus.labelTone === 'red'
                            ? 'text-red-400 font-sans font-semibold'
                            : frameStatus.labelTone === 'orange'
                            ? 'text-orange-400 font-sans font-semibold'
                            : frameStatus.labelTone === 'amber'
                            ? 'text-amber-300 font-sans font-semibold'
                            : 'text-slate-400 font-sans'
                        }
                      >
                        {frameStatus.label}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
          );
        })}
      </div>
    </div>
  );
};
