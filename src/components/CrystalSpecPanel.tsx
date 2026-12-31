// SPDX-License-Identifier: Apache-2.0
import React, { useRef, useState } from 'react';
import { Binary, Download, Upload, CheckCircle2, AlertTriangle, PowerOff, PlayCircle, Cpu } from 'lucide-react';
import { FlightFrame, ScenarioIncident } from '../types/flightRecord';
import {
  CrystalBinaryInspection,
  decodeCrystalBinary,
  encodeCrystalBinary,
} from '../engine/crystalBinary';
import { auditCryptographicChain } from '../engine/crypto';
import { TamperAuditResult } from '../types/flightRecord';

export function getSpecImportAlert(
  audit: TamperAuditResult,
  meta: {
    modeBadge: string;
    sourceName: string;
    byteLength: number;
    frameCount: number;
    epochCount: number;
  },
  lang: 'ar' | 'en'
): { tone: 'success' | 'warning' | 'error'; text: string; isBrownout?: boolean } {
  const hasBrownout = Boolean(audit.brownoutDetected || audit.completeness === 'INCOMPLETE_BROWNOUT');
  const integrityStatus = audit.integrityCheckStatus ?? (audit.integrityValid ? 'VERIFIED' : 'FAILED');
  const { modeBadge, sourceName, byteLength, frameCount, epochCount } = meta;

  if (!audit.isValid) {
    return {
      tone: 'error',
      isBrownout: false,
      text:
        lang === 'ar'
          ? `تم فك تشفير ${sourceName} لكن رُصد خلل في النزاهة أو البنية: ${audit.explanation.ar}`
          : `Decoded ${sourceName}, but verification failed: ${audit.explanation.en}`,
    };
  }

  if (audit.completeness === 'EMPTY') {
    return {
      tone: 'warning',
      isBrownout: hasBrownout,
      text:
        lang === 'ar'
          ? `سجل فارغ (${modeBadge} · النزاهة غير موثقة): ${sourceName} (0 إطارات، ذيل EOF صالح${hasBrownout ? ' · INCOMPLETE_BROWNOUT_EOF' : ''}).`
          : `Empty recording (${modeBadge} · Integrity NOT VERIFIED): ${sourceName} (0 frames, canonical EOF valid${hasBrownout ? ' · INCOMPLETE_BROWNOUT_EOF' : ''}).`,
    };
  }

  if (
    audit.verificationScope === 'WEB_ARCHIVE' ||
    !audit.epochDigestVerified ||
    integrityStatus !== 'VERIFIED'
  ) {
    return {
      tone: 'warning',
      isBrownout: hasBrownout,
      text:
        lang === 'ar'
          ? `تحقق جزئي (${modeBadge} — PARTIAL · النزاهة NOT VERIFIED · F13)${hasBrownout ? ' · غير مكتمل (INCOMPLETE_BROWNOUT_EOF)' : ''}: تم استيراد ${sourceName} (${byteLength} بايت، ${frameCount} إطارات، ${epochCount} حقب، ذيل EOF خام صالح).`
          : `Partially Verified (${modeBadge} — PARTIAL · Integrity NOT VERIFIED · F13)${hasBrownout ? ' · INCOMPLETE (INCOMPLETE_BROWNOUT_EOF)' : ''}: imported ${sourceName} (${byteLength}B, ${frameCount} frames, ${epochCount} epochs, raw EOF valid).`,
    };
  }

  if (audit.verificationStatus === 'PARTIAL' || !audit.headerCrcVerified) {
    return {
      tone: 'warning',
      isBrownout: hasBrownout,
      text:
        lang === 'ar'
          ? `تحقق جزئي (${modeBadge} — ترويسة الحاوية فقط، EpochBlock.rawHeaderBytes مفقودة)${hasBrownout ? ' · غير مكتمل (INCOMPLETE_BROWNOUT_EOF)' : ''}: ${sourceName} (${byteLength} بايت، ${frameCount} إطارات، ${epochCount} حقب).`
          : `Partially Verified (${modeBadge} — Container Header Only, EpochBlock.rawHeaderBytes omitted)${hasBrownout ? ' · INCOMPLETE (INCOMPLETE_BROWNOUT_EOF)' : ''}: ${sourceName} (${byteLength}B, ${frameCount} frames, ${epochCount} epochs).`,
    };
  }

  if (hasBrownout) {
    return {
      tone: 'warning',
      isBrownout: true,
      text:
        lang === 'ar'
          ? `نزاهة داخلية سليمة — لكن السجل غير مكتمل (INCOMPLETE_BROWNOUT_EOF) (${modeBadge}): ${sourceName} (${byteLength} بايت، ${frameCount} إطارات، ${epochCount} حقب SHA-256 متسلسلة).`
          : `Integrity valid — RECORDING INCOMPLETE (INCOMPLETE_BROWNOUT_EOF) (${modeBadge}): ${sourceName} (${byteLength}B, ${frameCount} frames, ${epochCount} chained SHA-256 epochs).`,
    };
  }

  return {
    tone: 'success',
    isBrownout: false,
    text:
      lang === 'ar'
        ? `تم التحقق الكامل (${modeBadge}) واستيراد ${sourceName} (${byteLength} بايت، ${frameCount} إطارات، ${epochCount} حقب SHA-256 متسلسلة).`
        : `Verified (${modeBadge}, COMPLETE) & imported ${sourceName} (${byteLength}B, ${frameCount} frames, ${epochCount} chained SHA-256 epochs).`,
  };
}

interface CrystalSpecPanelProps {
  scenario: ScenarioIncident;
  frames: FlightFrame[];
  simulateBrownout: boolean;
  onToggleBrownout: () => void;
  loadedInspection?: CrystalBinaryInspection | null;
  loadedBuffer?: Uint8Array | null;
  onLoadDecodedScenario: (
    decodedScenario: ScenarioIncident,
    brownoutFlag: boolean,
    inspection: CrystalBinaryInspection,
    rawBuffer: Uint8Array
  ) => void;
  onOpenReplay?: () => void;
  lang: 'ar' | 'en';
}

export const CrystalSpecPanel: React.FC<CrystalSpecPanelProps> = ({
  scenario,
  frames,
  simulateBrownout,
  onToggleBrownout,
  loadedInspection,
  loadedBuffer,
  onLoadDecodedScenario,
  onOpenReplay,
  lang,
}) => {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [statusMsg, setStatusMsg] = useState<{ tone: 'success' | 'warning' | 'error'; text: string; isBrownout?: boolean } | null>(null);
  const [isLoadingSample, setIsLoadingSample] = useState(false);

  const isLoadedFile = Boolean(loadedInspection && loadedBuffer);
  const encoded = isLoadedFile
    ? { buffer: loadedBuffer!, inspection: loadedInspection! }
    : encodeCrystalBinary(scenario, frames, {
        epochSize: 3,
        simulateBrownout,
      });
  const { inspection, buffer } = encoded;

  const processBinaryBytes = (bytes: Uint8Array, sourceName: string) => {
    const decoded = decodeCrystalBinary(bytes);
    const audit = auditCryptographicChain(
      decoded.scenario.frames,
      3,
      decoded.inspection.flags.incompleteEpoch,
      decoded.epochs,
      decoded.inspection.eofValidation,
      bytes,
      decoded.inspection.parsedEofOffset
    );

    const modeBadge = decoded.inspection.isPureBinary ? 'Pure Binary C99' : 'Web Archive';
    setStatusMsg(
      getSpecImportAlert(
        audit,
        {
          modeBadge,
          sourceName,
          byteLength: bytes.length,
          frameCount: decoded.scenario.frames.length,
          epochCount: decoded.epochs.length,
        },
        lang
      )
    );

    onLoadDecodedScenario(
      decoded.scenario,
      decoded.inspection.flags.incompleteEpoch,
      decoded.inspection,
      bytes
    );
  };

  const handleDownloadBinary = () => {
    const copy = new Uint8Array(buffer.length);
    copy.set(buffer);
    const blob = new Blob([copy.buffer], { type: 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${scenario.id}.crystal`;
    a.click();
    URL.revokeObjectURL(url);
    const fileInvalidEof = !inspection.eofValidation.isValid || inspection.eofStatus === 'INVALID_EOF';
    const fileBrownout = inspection.flags.incompleteEpoch || inspection.eofStatus === 'INCOMPLETE_BROWNOUT_EOF';
    const fileUnverifiedArchive = !inspection.isPureBinary;
    setStatusMsg({
      tone: fileInvalidEof ? 'error' : fileBrownout || fileUnverifiedArchive ? 'warning' : 'success',
      isBrownout: !fileInvalidEof && fileBrownout,
      text:
        lang === 'ar'
          ? `تم تصدير الملف الثنائي ${scenario.id}.crystal (${inspection.totalBytes} بايت)${
              fileInvalidEof
                ? ' — تحذير: ذيل EOF غير صالح.'
                : fileBrownout
                ? ' — موسوم كسجل غير مكتمل (INCOMPLETE_BROWNOUT_EOF).'
                : fileUnverifiedArchive
                ? ' — أرشيف ويب (ترويسة الحقبة الخام والملخص القياسي غير متحقق منهما وفق F13).'
                : '.'
            }`
          : `Exported ${scenario.id}.crystal (${inspection.totalBytes} bytes)${
              fileInvalidEof
                ? ' — WARNING: invalid EOF trailer.'
                : fileBrownout
                ? ' — flagged INCOMPLETE_BROWNOUT_EOF.'
                : fileUnverifiedArchive
                ? ' — Web Archive (raw header CRC & normative digest unverified per F13).'
                : '.'
            }`,
    });
  };

  const handleImportFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const arrayBuf = await file.arrayBuffer();
      processBinaryBytes(new Uint8Array(arrayBuf), file.name);
    } catch (err: any) {
      setStatusMsg({
        tone: 'error',
        text: err?.message || 'Failed to parse .crystal binary file.',
      });
    } finally {
      e.target.value = '';
    }
  };

  const handleLoadC99Sample = async () => {
    setIsLoadingSample(true);
    try {
      const resp = await fetch('/samples/turbine_valve_capture.crystal');
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status} fetching C99 sample binary`);
      }
      const arr = new Uint8Array(await resp.arrayBuffer());
      processBinaryBytes(arr, 'turbine_valve_capture.crystal');
    } catch (err: any) {
      setStatusMsg({
        tone: 'error',
        text: err?.message || 'Could not load C99 capture sample.',
      });
    } finally {
      setIsLoadingSample(false);
    }
  };

  const handleRoundTripTest = () => {
    processBinaryBytes(buffer, `${scenario.id}.crystal`);
    if (onOpenReplay) onOpenReplay();
  };

  return (
    <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 lg:p-6 shadow-lg mb-6 space-y-6">
      {/* Header & Binary Actions */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="flex items-center gap-2.5">
          <Binary className="w-5 h-5 text-cyan-400" />
          <div>
            <h2 className="text-base font-bold text-white">
              {lang === 'ar'
                ? 'مواصفة Crystal Node الثنائية (v0.1 .crystal Binary Spec)'
                : 'Crystal Node Binary Specification v0.1 (.crystal)'}
            </h2>
            <p className="text-xs text-slate-400">
              {lang === 'ar'
                ? 'استيراد وتحليل مباشر للملفات الثنائية الصرفة (Pure Binary) الخارجة من مكتبة C99 أو الحزم المصدرة.'
                : 'Direct Uint8Array decoder & verifier for Pure Binary C99 .crystal captures (64B Header + 48B Chained Epoch Headers + EOF CRC32C).'}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={handleLoadC99Sample}
            disabled={isLoadingSample}
            className="px-3.5 py-2 text-xs font-semibold rounded-lg border border-emerald-500/60 bg-emerald-950/40 hover:bg-emerald-900/50 text-emerald-300 transition-colors flex items-center gap-1.5"
          >
            <Cpu className="w-3.5 h-3.5 text-emerald-400" />
            <span>
              {lang === 'ar'
                ? 'تحميل عينة C99 حقيقية (.crystal)'
                : 'Load Real C99 Binary (.crystal)'}
            </span>
          </button>

          <input
            ref={fileInputRef}
            type="file"
            accept=".crystal,.bin"
            onChange={handleImportFile}
            className="hidden"
          />
          <button
            onClick={() => fileInputRef.current?.click()}
            className="px-3.5 py-2 text-xs font-semibold rounded-lg border border-slate-700 bg-slate-950 hover:bg-slate-800 text-slate-200 transition-colors flex items-center gap-1.5"
          >
            <Upload className="w-3.5 h-3.5 text-cyan-400" />
            <span>{lang === 'ar' ? 'رفع ملف .crystal' : 'Import .crystal'}</span>
          </button>

          <button
            onClick={onToggleBrownout}
            disabled={isLoadedFile}
            title={
              isLoadedFile
                ? lang === 'ar'
                  ? 'معطّل أثناء عرض ملف ثنائي محمّل'
                  : 'Disabled while inspecting a loaded binary file'
                : undefined
            }
            className={`px-3 py-2 text-xs font-semibold rounded-lg border transition-colors flex items-center gap-1.5 ${
              isLoadedFile
                ? 'bg-slate-900 border-slate-800 text-slate-500 cursor-not-allowed opacity-60'
                : simulateBrownout
                ? 'bg-orange-950/50 border-orange-500/70 text-orange-300'
                : 'bg-slate-950 border-slate-700 text-slate-300 hover:border-slate-600'
            }`}
          >
            <PowerOff className="w-3.5 h-3.5" />
            <span>
              {isLoadedFile
                ? inspection.flags.incompleteEpoch
                  ? 'File Flag: INCOMPLETE_EPOCH'
                  : 'Simulation: Disabled'
                : simulateBrownout
                ? 'INCOMPLETE_EPOCH: ON'
                : 'Brownout: OFF'}
            </span>
          </button>

          <button
            onClick={handleRoundTripTest}
            className="px-3.5 py-2 text-xs font-semibold rounded-lg border border-cyan-500/40 bg-cyan-950/30 hover:bg-cyan-900/40 text-cyan-300 transition-colors flex items-center gap-1.5"
          >
            <PlayCircle className="w-3.5 h-3.5" />
            <span>{lang === 'ar' ? 'فك التشفير والإعادة' : 'Decode & Replay'}</span>
          </button>

          <button
            onClick={handleDownloadBinary}
            className="px-4 py-2 text-xs font-semibold rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition-colors flex items-center gap-1.5 shadow-sm shadow-cyan-500/20"
          >
            <Download className="w-4 h-4 stroke-[2.4]" />
            <span>{lang === 'ar' ? 'تنزيل .crystal' : 'Download .crystal'}</span>
          </button>
        </div>
      </div>

      {/* Status Alert */}
      {statusMsg && (
        <div
          className={`p-3.5 rounded-lg border text-xs flex flex-wrap items-center justify-between gap-2.5 ${
            statusMsg.tone === 'success'
              ? 'bg-emerald-950/30 border-emerald-500/50 text-emerald-200'
              : statusMsg.tone === 'warning'
              ? 'bg-orange-950/30 border-orange-500/60 text-orange-200'
              : 'bg-red-950/40 border-red-500/60 text-red-200'
          }`}
        >
          <div className="flex items-center gap-2.5">
            {statusMsg.tone === 'success' ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            ) : statusMsg.tone === 'warning' && statusMsg.isBrownout ? (
              <PowerOff className="w-4 h-4 text-orange-400 shrink-0" />
            ) : statusMsg.tone === 'warning' ? (
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
            ) : (
              <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" />
            )}
            <span>{statusMsg.text}</span>
          </div>
          {statusMsg.tone !== 'error' && onOpenReplay && (
            <button
              onClick={onOpenReplay}
              className={`px-3 py-1 rounded font-bold text-[11px] transition-colors ${
                statusMsg.tone === 'warning'
                  ? 'bg-orange-500 hover:bg-orange-400 text-slate-950'
                  : 'bg-emerald-500 hover:bg-emerald-400 text-slate-950'
              }`}
            >
              {lang === 'ar' ? 'فتح في محرك الإعادة →' : 'Open in Replay →'}
            </button>
          )}
        </div>
      )}

      {/* 64-Byte File Header + Hex Dump */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-950 rounded-xl border border-slate-800 p-4" dir="ltr">
          <div className="flex items-center justify-between border-b border-slate-800 pb-2.5 mb-3 font-mono text-xs">
            <span className="text-cyan-400 font-bold">
              FILE HEADER (64 BYTES) · {inspection.isPureBinary ? 'PURE BINARY C99' : 'WEB ARCHIVE'}
            </span>
            <span className="text-slate-400 tabular-nums">{inspection.totalBytes} bytes total</span>
          </div>

          <div className="grid grid-cols-2 gap-2 font-mono text-[11px] mb-4">
            <div className="p-2 rounded bg-slate-900 border border-slate-800">
              <span className="text-slate-500 block text-[10px]">Magic (12B)</span>
              <span className="text-emerald-300 font-bold">{inspection.magic}</span>
            </div>
            <div className="p-2 rounded bg-slate-900 border border-slate-800">
              <span className="text-slate-500 block text-[10px]">Version (2B)</span>
              <span className="text-slate-200 font-bold">{inspection.version}</span>
            </div>
            <div className="p-2 rounded bg-slate-900 border border-slate-800">
              <span className="text-slate-500 block text-[10px]">Arch (1B) · Clock (4B)</span>
              <span className="text-slate-200 font-bold">
                {inspection.arch} · {inspection.clockMHz}MHz
              </span>
            </div>
            <div className="p-2 rounded bg-slate-900 border border-slate-800">
              <span className="text-slate-500 block text-[10px]">Start_Timestamp (8B)</span>
              <span className="text-slate-200 font-bold tabular-nums">
                {inspection.startTimestampUs.toLocaleString()} µs
              </span>
            </div>
            <div className="p-2 rounded bg-slate-900 border border-slate-800">
              <span className="text-slate-500 block text-[10px]">Total_Epochs / Frames</span>
              <span className="text-cyan-300 font-bold tabular-nums">
                {inspection.totalEpochs} Epochs / {inspection.totalFrames} Frames
              </span>
            </div>
            <div className="p-2 rounded bg-slate-900 border border-slate-800">
              <span className="text-slate-500 block text-[10px]">EOF Trailer (16B)</span>
              <span
                className={`font-bold ${
                  !inspection.eofValidation.isValid
                    ? 'text-red-400'
                    : inspection.eofStatus === 'INCOMPLETE_BROWNOUT_EOF'
                    ? 'text-orange-400'
                    : 'text-emerald-400'
                }`}
              >
                {inspection.eofStatus}
                {inspection.trailingByteCount > 0 ? ` (+${inspection.trailingByteCount}B)` : ''}{' '}
                {!inspection.eofValidation.isValid
                  ? '(INVALID ✗)'
                  : inspection.eofStatus === 'INCOMPLETE_BROWNOUT_EOF'
                  ? '(CRC OK · INCOMPLETE)'
                  : '(CRC OK)'}
              </span>
            </div>
          </div>

          <div className="text-[10px] font-mono text-slate-500 mb-1.5">RAW HEADER HEX DUMP (0x0000 – 0x003F):</div>
          <pre className="p-3 rounded-lg bg-slate-900 border border-slate-800 text-[11px] font-mono text-cyan-200 overflow-x-auto leading-relaxed">
            {inspection.headerHexDump.join('\n')}
          </pre>
        </div>

        {/* Epoch Binary Layout Table */}
        <div className="bg-slate-950 rounded-xl border border-slate-800 p-4 flex flex-col justify-between" dir="ltr">
          <div>
            <div className="flex items-center justify-between border-b border-slate-800 pb-2.5 mb-3 font-mono text-xs">
              <span className="text-cyan-400 font-bold">EPOCH BLOCKS (48B HEADER + STRUCT FRAMES)</span>
              <span className="text-slate-400">CRC32C + SHA-256</span>
            </div>

            <div className="space-y-2.5 font-mono text-xs mb-4">
              {inspection.epochs.map(ep => {
                const fileEofInvalid =
                  !inspection.eofValidation.isValid || inspection.eofStatus === 'INVALID_EOF';
                const epochChecksFailed =
                  ep.merkleValid === false || ep.headerCrcValid === false;
                return (
                  <div
                    key={ep.epochIndex}
                    className={`p-3 rounded-lg border ${
                      epochChecksFailed
                        ? 'bg-red-950/25 border-red-500/60'
                        : fileEofInvalid
                        ? 'bg-amber-950/20 border-amber-500/50'
                        : ep.incompleteBrownout
                        ? 'bg-orange-950/20 border-orange-500/50'
                        : 'bg-slate-900 border-slate-800'
                    }`}
                  >
                    <div className="flex items-center justify-between mb-1.5">
                      <span className="font-bold text-slate-200">
                        Epoch #{ep.epochIndex} @ offset 0x{ep.byteOffset.toString(16).padStart(4, '0').toUpperCase()}
                      </span>
                      <span className="text-cyan-300 tabular-nums">
                        {ep.frameCount} Frames (Start #{ep.startFrameId})
                      </span>
                    </div>
                    <div className="text-[10px] text-slate-400 space-y-0.5">
                      <div className="truncate">Chained_Epoch_Hash (32B): {ep.merkleRootHex}</div>
                      <div className="flex justify-between">
                        <span>CRC32C_Header (4B): 0x{ep.headerCrc32cHex.toUpperCase()}</span>
                        <span
                          className={
                            epochChecksFailed || fileEofInvalid
                              ? 'text-red-400 font-bold'
                              : ep.incompleteBrownout
                              ? 'text-orange-400 font-bold'
                              : !inspection.isPureBinary || ep.headerCrcValid !== true || ep.merkleValid !== true
                              ? 'text-slate-400 font-semibold'
                              : 'text-emerald-400'
                          }
                        >
                          {epochChecksFailed
                            ? 'CHECKSUM FAIL'
                            : !inspection.isPureBinary
                            ? fileEofInvalid
                              ? 'ARCHIVE (UNVERIFIED) · EOF INVALID'
                              : ep.incompleteBrownout
                              ? 'ARCHIVE (UNVERIFIED) · INCOMPLETE_EPOCH'
                              : 'ARCHIVE (UNVERIFIED)'
                            : fileEofInvalid
                            ? ep.headerCrcValid === true && ep.merkleValid === true
                              ? 'EPOCH OK · EOF INVALID'
                              : 'UNVERIFIED · EOF INVALID'
                            : ep.incompleteBrownout
                            ? 'INCOMPLETE_EPOCH'
                            : ep.headerCrcValid !== true || ep.merkleValid !== true
                            ? 'UNVERIFIED'
                            : 'SEALED ✓'}
                        </span>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800 text-[11px] font-mono text-slate-400">
            Active Flags: [{inspection.flags.pureBinary ? 'X' : ' '}] PURE_BINARY · [X] EPOCH_BATCHED_SHA256 ·{' '}
            <span className={inspection.flags.incompleteEpoch ? 'text-orange-400 font-bold' : ''}>
              [{inspection.flags.incompleteEpoch ? 'X' : ' '}] INCOMPLETE_EPOCH
            </span>
          </div>
        </div>
      </div>
    </div>
  );
};
