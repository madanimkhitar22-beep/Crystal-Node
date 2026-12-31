// SPDX-License-Identifier: Apache-2.0
import React, { useState, useEffect, useRef } from 'react';
import { Header, AppTab } from './components/Header';
import { TimelineScrubber } from './components/TimelineScrubber';
import { HardwareInspector } from './components/HardwareInspector';
import { TamperAuditPanel } from './components/TamperAuditPanel';
import { RootCausePanel } from './components/RootCausePanel';
import { CrystalSpecPanel } from './components/CrystalSpecPanel';
import { BugChallengeModal } from './components/BugChallengeModal';
import { FirmwareExporterModal } from './components/FirmwareExporterModal';
import { DocsPortal } from './components/DocsPortal';
import { SCENARIOS } from './engine/scenarios';
import { calculateCompressionMetrics } from './engine/compressor';
import { computeEpochBatchingMetrics, injectTampering } from './engine/crypto';
import { CrystalBinaryInspection } from './engine/crystalBinary';
import { FlightFrame, ScenarioIncident } from './types/flightRecord';
import { Zap, ShieldAlert, HardDrive, Cpu, ArrowRight, ShieldCheck } from 'lucide-react';

export default function App() {
  const [lang, setLang] = useState<'ar' | 'en'>('ar');
  const [activeTab, setActiveTab] = useState<AppTab>('replay');
  const [scenarioId, setScenarioId] = useState<string>('steam-turbine-priority-inversion');
  const [currentFrameIndex, setCurrentFrameIndex] = useState<number>(0);
  const [isPlaying, setIsPlaying] = useState<boolean>(false);
  const [playbackSpeed, setPlaybackSpeed] = useState<number>(1);
  const [isExporterOpen, setIsExporterOpen] = useState<boolean>(false);
  const [simulateBrownout, setSimulateBrownout] = useState<boolean>(false);

  // Dynamic scenario frame state (can have simulated tamper or decoded .crystal applied)
  const [activeScenario, setActiveScenario] = useState<ScenarioIncident>(() => SCENARIOS[0]);
  const [frames, setFrames] = useState<FlightFrame[]>(() => SCENARIOS[0].frames);
  const [isTampered, setIsTampered] = useState<boolean>(false);
  const [loadedInspection, setLoadedInspection] = useState<CrystalBinaryInspection | null>(null);
  const [loadedBuffer, setLoadedBuffer] = useState<Uint8Array | null>(null);

  // Sync preset scenario selection cleanly
  const handleSelectPresetScenario = (id: string) => {
    const found = SCENARIOS.find(s => s.id === id) || SCENARIOS[0];
    setScenarioId(id);
    setActiveScenario(found);
    setFrames(found.frames);
    setCurrentFrameIndex(0);
    setIsPlaying(false);
    setIsTampered(false);
    setLoadedInspection(null);
    setLoadedBuffer(null);
  };

  // Sync HTML dir & lang attributes
  useEffect(() => {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr';
  }, [lang]);

  // Playback timer
  const playTimerRef = useRef<any>(null);
  useEffect(() => {
    if (isPlaying) {
      const intervalMs = Math.max(200, 1000 / playbackSpeed);
      playTimerRef.current = setInterval(() => {
        setCurrentFrameIndex(prev => {
          if (prev >= frames.length - 1) {
            setIsPlaying(false);
            return prev;
          }
          return prev + 1;
        });
      }, intervalMs);
    } else {
      if (playTimerRef.current) clearInterval(playTimerRef.current);
    }
    return () => {
      if (playTimerRef.current) clearInterval(playTimerRef.current);
    };
  }, [isPlaying, playbackSpeed, frames.length]);

  const handleToggleLang = () => {
    setLang(l => (l === 'ar' ? 'en' : 'ar'));
  };

  const handleJumpToAnomaly = () => {
    const breachIdx = frames.findIndex(f => !f.invariantCheck.passed || f.eventType === 'SYSTEM_PANIC');
    if (breachIdx !== -1) {
      setCurrentFrameIndex(breachIdx);
    }
  };

  const handleReset = () => {
    setCurrentFrameIndex(0);
    setIsPlaying(false);
  };

  const handleInjectTamper = (targetFrameId: number) => {
    const altered = injectTampering(frames, targetFrameId);
    setFrames(altered);
    setIsTampered(true);
    // Move to tampered frame to inspect
    const idx = altered.findIndex(f => f.frameId === targetFrameId);
    if (idx !== -1) setCurrentFrameIndex(idx);
  };

  const handleRestoreOriginal = () => {
    if (activeScenario.isPureBinary) {
      setFrames(activeScenario.frames);
      setIsTampered(false);
      return;
    }
    const found = SCENARIOS.find(s => s.id === scenarioId) || SCENARIOS[0];
    setFrames(found.frames);
    setIsTampered(false);
  };

  const handleLoadChallengeScenario = (newScenarioId: string) => {
    handleSelectPresetScenario(newScenarioId);
    setActiveTab('replay');
  };

  const handleLoadDecodedScenario = (
    decodedScenario: ScenarioIncident,
    brownoutFlag: boolean,
    inspection: CrystalBinaryInspection,
    rawBuffer: Uint8Array
  ) => {
    setActiveScenario(decodedScenario);
    setFrames(decodedScenario.frames);
    setSimulateBrownout(brownoutFlag);
    setLoadedInspection(inspection);
    setLoadedBuffer(rawBuffer);
    setCurrentFrameIndex(0);
    setIsPlaying(false);
    setIsTampered(decodedScenario.frames.some(f => f.isTampered));
  };

  const currentFrame = frames[currentFrameIndex] || frames[0];
  const previousFrame = currentFrameIndex > 0 ? frames[currentFrameIndex - 1] : undefined;
  const compressionMetrics = calculateCompressionMetrics(frames);
  const batchMetrics = computeEpochBatchingMetrics(activeScenario.clockSpeedMHz);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col font-sans">
      {/* Top Bar Contract compliant header */}
      <Header
        currentTab={activeTab}
        onSelectTab={setActiveTab}
        lang={lang}
        onToggleLang={handleToggleLang}
        onOpenExporter={() => setIsExporterOpen(true)}
      />

      <main className="flex-1 max-w-7xl w-full mx-auto px-4 lg:px-8 py-6">
        {/* Scenario Selector & KPI Strip */}
        {activeTab !== 'docs' && <div className="mb-6">
          <div className="flex flex-wrap items-center justify-between gap-4 mb-4">
            <div>
              <div className="text-xs font-mono text-cyan-400 mb-1">
                {lang === 'ar' ? 'سجلات الصناديق السوداء الصناعية:' : 'Active Flight Recorder Archive:'}
              </div>
              <h1 className="text-xl lg:text-2xl font-bold text-white tracking-tight">
                {lang === 'ar' ? activeScenario.title.ar : activeScenario.title.en}
              </h1>
            </div>

            {/* Scenario Switcher Tabs */}
            <div className="flex flex-wrap items-center gap-1.5 p-1 bg-slate-900 rounded-lg border border-slate-800">
              {SCENARIOS.map(sc => {
                const isSelected = !loadedInspection && scenarioId === sc.id;
                return (
                  <button
                    key={sc.id}
                    onClick={() => handleSelectPresetScenario(sc.id)}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                      isSelected
                        ? 'bg-cyan-500 text-slate-950 font-bold shadow-sm'
                        : 'text-slate-400 hover:text-white hover:bg-slate-800/80'
                    }`}
                  >
                    {sc.targetMCU.split('_')[0]} : {sc.id.split('-')[1]}
                  </button>
                );
              })}
            </div>
          </div>

          {/* KPI Strip */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 font-mono text-xs">
            <div className="bg-slate-900/80 p-3 rounded-lg border border-slate-800 flex items-center gap-2.5">
              <Cpu className="w-4 h-4 text-cyan-400 shrink-0" />
              <div className="min-w-0">
                <span className="text-[10px] text-slate-500 block">Target MCU · Clock</span>
                <span className="text-slate-200 font-bold truncate block" dir="ltr">
                  {activeScenario.targetMCU} · {activeScenario.clockSpeedMHz} MHz
                </span>
              </div>
            </div>

            <div className="bg-slate-900/80 p-3 rounded-lg border border-slate-800 flex items-center gap-2.5">
              <Zap className="w-4 h-4 text-amber-400 shrink-0" />
              <div>
                <span className="text-[10px] text-slate-500 block">Epoch Batching Savings</span>
                <span className="text-amber-300 font-bold tabular-nums inline-block" dir="ltr">-{batchMetrics.cycleSavingsPercent}% Cycles</span>
              </div>
            </div>

            <div className="bg-slate-900/80 p-3 rounded-lg border border-slate-800 flex items-center gap-2.5">
              <HardDrive className="w-4 h-4 text-emerald-400 shrink-0" />
              <div>
                <span className="text-[10px] text-slate-500 block">Delta Compression</span>
                <span className="text-emerald-300 font-bold tabular-nums inline-block" dir="ltr">
                  -{compressionMetrics.compressionRatioPercent}% Saved
                </span>
              </div>
            </div>

            <div className="bg-slate-900/80 p-3 rounded-lg border border-slate-800 flex items-center gap-2.5">
              {activeScenario.classification.primary === 'SOFTWARE_FAULT' ? (
                <ShieldAlert className="w-4 h-4 text-red-400 shrink-0" />
              ) : (
                <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
              )}
              <div className="min-w-0">
                <span className="text-[10px] text-slate-500 block">Root Classification</span>
                <span
                  className={`font-bold truncate block ${
                    activeScenario.classification.primary === 'SOFTWARE_FAULT' ? 'text-red-300' : 'text-emerald-300'
                  }`}
                >
                  {activeScenario.classification.primary}
                </span>
              </div>
            </div>
          </div>
        </div>}

        {/* View Routing */}
        {activeTab === 'replay' && (
          <>
            {/* Deterministic Timeline Scrubber */}
            <TimelineScrubber
              frames={frames}
              currentFrameIndex={currentFrameIndex}
              onSelectFrame={setCurrentFrameIndex}
              isPlaying={isPlaying}
              onTogglePlay={() => setIsPlaying(p => !p)}
              playbackSpeed={playbackSpeed}
              onChangeSpeed={setPlaybackSpeed}
              onJumpToAnomaly={handleJumpToAnomaly}
              onReset={handleReset}
              lang={lang}
            />

            {/* Deep Hardware State Inspector */}
            <HardwareInspector
              currentFrame={currentFrame}
              previousFrame={previousFrame}
              lang={lang}
            />

            {/* Incident Summary & Fast Action Bar */}
            <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4 flex flex-wrap items-center justify-between gap-4">
              <p className="text-xs text-slate-300 max-w-2xl font-sans leading-relaxed">
                {lang === 'ar' ? activeScenario.summary.ar : activeScenario.summary.en}
              </p>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => setActiveTab('audit')}
                  className="px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300 transition-colors flex items-center gap-1.5 border border-slate-700"
                >
                  <span>{lang === 'ar' ? 'فحص السلسلة التشفيرية' : 'Audit Chained Epoch Hash'}</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
                <button
                  onClick={() => setActiveTab('root_cause')}
                  className="px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition-colors flex items-center gap-1.5 shadow-sm"
                >
                  <span>{lang === 'ar' ? 'استعراض تصحيح C++' : 'View Firmware Patch'}</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          </>
        )}

        {activeTab === 'audit' && (
          <TamperAuditPanel
            frames={frames}
            clockSpeedMHz={activeScenario.clockSpeedMHz}
            onInjectTamper={handleInjectTamper}
            onRestoreOriginal={handleRestoreOriginal}
            isTampered={isTampered}
            simulateBrownout={simulateBrownout}
            onToggleBrownout={() => setSimulateBrownout(b => !b)}
            binaryEpochs={activeScenario.binaryEpochs}
            eofValidation={loadedInspection?.eofValidation ?? activeScenario.eofValidation}
            isLoadedBinary={Boolean(loadedInspection)}
            fileIncompleteFlag={Boolean(loadedInspection?.flags.incompleteEpoch)}
            loadedBuffer={loadedBuffer}
            parsedEofOffset={loadedInspection?.parsedEofOffset}
            lang={lang}
          />
        )}

        {activeTab === 'root_cause' && (
          <RootCausePanel
            scenario={activeScenario}
            lang={lang}
          />
        )}

        {activeTab === 'spec' && (
          <CrystalSpecPanel
            scenario={activeScenario}
            frames={frames}
            simulateBrownout={simulateBrownout}
            onToggleBrownout={() => setSimulateBrownout(b => !b)}
            loadedInspection={loadedInspection}
            loadedBuffer={loadedBuffer}
            onLoadDecodedScenario={handleLoadDecodedScenario}
            onOpenReplay={() => setActiveTab('replay')}
            lang={lang}
          />
        )}

        {activeTab === 'challenge' && (
          <BugChallengeModal
            onLoadChallengeScenario={handleLoadChallengeScenario}
            lang={lang}
          />
        )}

        {activeTab === 'docs' && (
          <DocsPortal lang={lang} />
        )}
      </main>

      {/* Firmware Exporter Modal */}
      <FirmwareExporterModal
        isOpen={isExporterOpen || activeTab === 'sdk'}
        onClose={() => {
          setIsExporterOpen(false);
          if (activeTab === 'sdk') setActiveTab('replay');
        }}
        lang={lang}
      />
    </div>
  );
}
