// SPDX-License-Identifier: Apache-2.0
import React, { useState } from 'react';
import { X, Copy, Check, Download, Shield, Terminal } from 'lucide-react';

import crystalNodeH from '../../crystal_node/include/crystal_node.h?raw';
import crystalNodeC from '../../crystal_node/src/crystal_node.c?raw';
import crystalCrc32cC from '../../crystal_node/src/crystal_crc32c.c?raw';
import crystalSha256C from '../../crystal_node/src/crystal_sha256.c?raw';
import crystalBinaryEncoderC from '../../crystal_node/src/crystal_binary_encoder.c?raw';
import crystalFlashWriterC from '../../crystal_node/src/crystal_flash_writer.c?raw';
import crystalPortC from '../../crystal_node/src/crystal_port.c?raw';
import turbineMainC from '../../crystal_node/examples/turbine_valve/main.c?raw';
import cmakeListsTxt from '../../crystal_node/CMakeLists.txt?raw';

interface FirmwareExporterModalProps {
  isOpen: boolean;
  onClose: () => void;
  lang: 'ar' | 'en';
}

type SdkFileKey =
  | 'crystal_node.h'
  | 'crystal_node.c'
  | 'crystal_crc32c.c'
  | 'crystal_sha256.c'
  | 'crystal_binary_encoder.c'
  | 'crystal_flash_writer.c'
  | 'crystal_port.c'
  | 'main.c'
  | 'CMakeLists.txt';

const SDK_FILES: { key: SdkFileKey; label: string; downloadName: string; content: string }[] = [
  { key: 'crystal_node.h', label: 'include/crystal_node.h', downloadName: 'crystal_node.h', content: crystalNodeH },
  { key: 'crystal_node.c', label: 'src/crystal_node.c', downloadName: 'crystal_node.c', content: crystalNodeC },
  { key: 'crystal_crc32c.c', label: 'src/crystal_crc32c.c', downloadName: 'crystal_crc32c.c', content: crystalCrc32cC },
  { key: 'crystal_sha256.c', label: 'src/crystal_sha256.c', downloadName: 'crystal_sha256.c', content: crystalSha256C },
  { key: 'crystal_binary_encoder.c', label: 'src/crystal_binary_encoder.c', downloadName: 'crystal_binary_encoder.c', content: crystalBinaryEncoderC },
  { key: 'crystal_flash_writer.c', label: 'src/crystal_flash_writer.c', downloadName: 'crystal_flash_writer.c', content: crystalFlashWriterC },
  { key: 'crystal_port.c', label: 'src/crystal_port.c', downloadName: 'crystal_port.c', content: crystalPortC },
  { key: 'main.c', label: 'examples/turbine_valve/main.c', downloadName: 'main.c', content: turbineMainC },
  { key: 'CMakeLists.txt', label: 'CMakeLists.txt', downloadName: 'CMakeLists.txt', content: cmakeListsTxt },
];

export const FirmwareExporterModal: React.FC<FirmwareExporterModalProps> = ({
  isOpen,
  onClose,
  lang,
}) => {
  const [targetMcu, setTargetMcu] = useState<'HOST_GCC' | 'ESP32' | 'STM32'>('ESP32');
  const [bufferDepth, setBufferDepth] = useState<number>(256);
  const [copied, setCopied] = useState<boolean>(false);
  const [activeFile, setActiveFile] = useState<SdkFileKey>('crystal_node.h');

  if (!isOpen) return null;

  const selectedEntry = SDK_FILES.find(f => f.key === activeFile) || SDK_FILES[0];

  const compileCommand =
    targetMcu === 'HOST_GCC'
      ? `gcc -std=c99 -Wall -Wextra -Werror -DCRYSTAL_RING_BUFFER_FRAMES=${bufferDepth} -Icrystal_node/include crystal_node/src/*.c crystal_node/examples/turbine_valve/main.c -o turbine_valve && ./turbine_valve capture.crystal`
      : targetMcu === 'ESP32'
      ? `idf.py build -DCRYSTAL_TARGET=ESP32 -DCRYSTAL_RING_BUFFER_FRAMES=${bufferDepth} -DESP_PLATFORM=1`
      : `arm-none-eabi-gcc -std=c99 -mcpu=cortex-m4 -mthumb -DUSE_HAL_DRIVER -DCRYSTAL_RING_BUFFER_FRAMES=${bufferDepth} -Icrystal_node/include crystal_node/src/*.c -c`;

  const handleCopy = () => {
    navigator.clipboard.writeText(selectedEntry.content);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleDownloadSingle = () => {
    const blob = new Blob([selectedEntry.content], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = selectedEntry.downloadName;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleDownloadAllBundle = () => {
    const combined = SDK_FILES.map(
      f => `/* ==================== FILE: ${f.label} ==================== */\n${f.content}\n`
    ).join('\n');
    const blob = new Blob([combined], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'crystal_node_sdk_v0.1_c99_bundle.txt';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm animate-in fade-in">
      <div className="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-4xl overflow-hidden shadow-2xl flex flex-col max-h-[90vh]">
        {/* Header */}
        <div className="flex items-center justify-between p-4 lg:p-5 border-b border-slate-800">
          <div className="flex items-center gap-2.5">
            <Shield className="w-5 h-5 text-cyan-400" />
            <div>
              <h3 className="text-sm font-bold text-white">
                {lang === 'ar'
                  ? 'مكتبة C99 القياسية القابلة للتصريف (Crystal Node SDK v0.1)'
                  : 'Compilable C99 Embedded SDK (Crystal Node v0.1)'}
              </h3>
              <p className="text-xs text-slate-400">
                {lang === 'ar'
                  ? 'مكتبة حقيقية خالية من التبعيات (Castagnoli CRC32C + FIPS 180-4 SHA-256 + محرك .crystal الثنائي).'
                  : 'Zero-dependency C99 sources: Castagnoli CRC32C, FIPS 180-4 SHA-256, Flash writer & .crystal binary encoder.'}
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            aria-label="Close SDK modal"
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Target Build Configuration & Compile Command */}
        <div className="p-4 bg-slate-950/60 border-b border-slate-800 space-y-3 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="text-slate-400 block mb-1 font-mono">
                {lang === 'ar' ? 'الهدف / المصرّف (Target):' : 'Target Toolchain:'}
              </label>
              <select
                value={targetMcu}
                onChange={e => setTargetMcu(e.target.value as 'HOST_GCC' | 'ESP32' | 'STM32')}
                dir="ltr"
                className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-slate-200 text-xs font-mono focus:border-cyan-500 focus:outline-none"
              >
                <option value="ESP32">ESP32 / ESP-IDF (FreeRTOS + esp_partition)</option>
                <option value="STM32">STM32 HAL (ARM Cortex-M4/M7 + DWT)</option>
                <option value="HOST_GCC">POSIX Host GCC/Clang (-std=c99 -Werror)</option>
              </select>
            </div>

            <div>
              <label className="text-slate-400 block mb-1 font-mono">
                {lang === 'ar' ? 'عمق المخزن الحلقي:' : 'Ring Buffer Depth:'}
              </label>
              <select
                value={bufferDepth}
                onChange={e => setBufferDepth(Number(e.target.value))}
                dir="ltr"
                className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-slate-200 text-xs font-mono focus:border-cyan-500 focus:outline-none"
              >
                <option value={256}>256 Frames (Pure Binary RAM Ring)</option>
                <option value={512}>512 Frames (Pure Binary RAM Ring)</option>
                <option value={1024}>1024 Frames (Pure Binary RAM Ring)</option>
              </select>
            </div>
          </div>

          <div className="flex items-center gap-2 p-2.5 rounded-lg bg-slate-900 border border-slate-800 font-mono text-[11px] text-emerald-300 overflow-x-auto" dir="ltr">
            <Terminal className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <code className="whitespace-nowrap">{compileCommand}</code>
          </div>
        </div>

        {/* File Selector Tabs & Actions */}
        <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 bg-slate-950 border-b border-slate-800">
          <div className="flex flex-wrap items-center gap-1.5" dir="ltr">
            {SDK_FILES.map(file => (
              <button
                key={file.key}
                onClick={() => setActiveFile(file.key)}
                className={`px-2.5 py-1 rounded text-[11px] font-mono transition-colors ${
                  activeFile === file.key
                    ? 'bg-slate-800 text-cyan-300 font-bold border border-cyan-500/40'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
                }`}
              >
                {file.key}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={handleCopy}
              className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white text-xs font-mono transition-colors flex items-center gap-1.5"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? 'Copied' : 'Copy'}</span>
            </button>
            <button
              onClick={handleDownloadSingle}
              className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-cyan-300 text-xs font-mono transition-colors flex items-center gap-1.5"
            >
              <Download className="w-3.5 h-3.5" />
              <span>{selectedEntry.downloadName}</span>
            </button>
            <button
              onClick={handleDownloadAllBundle}
              className="px-3 py-1 rounded bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-bold transition-colors flex items-center gap-1.5"
            >
              <Download className="w-3.5 h-3.5 stroke-[2.4]" />
              <span>{lang === 'ar' ? 'تنزيل الحزمة الكاملة' : 'Download All C99'}</span>
            </button>
          </div>
        </div>

        {/* Code View */}
        <div className="p-4 bg-slate-950 overflow-y-auto flex-1 font-mono text-xs leading-relaxed text-slate-300 text-left" dir="ltr">
          <div className="text-[10px] text-slate-500 mb-2 pb-1.5 border-b border-slate-900">
            crystal_node/{selectedEntry.label}
          </div>
          <pre>
            <code>{selectedEntry.content}</code>
          </pre>
        </div>
      </div>
    </div>
  );
};
