// SPDX-License-Identifier: Apache-2.0
import React from 'react';
import { Play, Pause, SkipBack, SkipForward, AlertTriangle, RotateCcw, FastForward } from 'lucide-react';
import { FlightFrame } from '../types/flightRecord';

interface TimelineScrubberProps {
  frames: FlightFrame[];
  currentFrameIndex: number;
  onSelectFrame: (index: number) => void;
  isPlaying: boolean;
  onTogglePlay: () => void;
  playbackSpeed: number;
  onChangeSpeed: (speed: number) => void;
  onJumpToAnomaly: () => void;
  onReset: () => void;
  lang: 'ar' | 'en';
}

export const TimelineScrubber: React.FC<TimelineScrubberProps> = ({
  frames,
  currentFrameIndex,
  onSelectFrame,
  isPlaying,
  onTogglePlay,
  playbackSpeed,
  onChangeSpeed,
  onJumpToAnomaly,
  onReset,
  lang,
}) => {
  const currentFrame = frames[currentFrameIndex] || frames[0];
  const totalFrames = frames.length;

  const handleStepBack = () => {
    if (currentFrameIndex > 0) {
      onSelectFrame(currentFrameIndex - 1);
    }
  };

  const handleStepForward = () => {
    if (currentFrameIndex < totalFrames - 1) {
      onSelectFrame(currentFrameIndex + 1);
    }
  };

  return (
    <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 lg:p-5 shadow-lg mb-6">
      {/* Top row: Transport Controls + Timestamp + Speed */}
      <div className="flex flex-wrap items-center justify-between gap-4 mb-4">
        {/* Controls */}
        <div className="flex items-center gap-2">
          <button
            onClick={onReset}
            className="p-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white transition-colors border border-slate-700/60"
            title={lang === 'ar' ? 'إعادة للبداية' : 'Reset to Start'}
            aria-label="Reset to Start"
          >
            <RotateCcw className="w-4 h-4" />
          </button>

          <button
            onClick={handleStepBack}
            disabled={currentFrameIndex === 0}
            className="p-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white disabled:opacity-40 disabled:hover:bg-slate-800 transition-colors border border-slate-700/60"
            title={lang === 'ar' ? 'إطار سابق' : 'Step Backward'}
            aria-label="Step Backward"
          >
            <SkipBack className="w-4 h-4" />
          </button>

          <button
            onClick={onTogglePlay}
            className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold transition-colors flex items-center gap-2 shadow-sm shadow-cyan-500/20"
            aria-label={isPlaying ? 'Pause Replay' : 'Start Replay'}
          >
            {isPlaying ? (
              <>
                <Pause className="w-4 h-4 fill-current" />
                <span className="text-xs">{lang === 'ar' ? 'إيقاف مؤقت' : 'Pause'}</span>
              </>
            ) : (
              <>
                <Play className="w-4 h-4 fill-current" />
                <span className="text-xs">{lang === 'ar' ? 'تشغيل حتمي' : 'Play Replay'}</span>
              </>
            )}
          </button>

          <button
            onClick={handleStepForward}
            disabled={currentFrameIndex === totalFrames - 1}
            className="p-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white disabled:opacity-40 disabled:hover:bg-slate-800 transition-colors border border-slate-700/60"
            title={lang === 'ar' ? 'إطار تالٍ' : 'Step Forward'}
            aria-label="Step Forward"
          >
            <SkipForward className="w-4 h-4" />
          </button>

          {/* Speed Selector */}
          <div className="flex items-center gap-1 ms-2 p-1 bg-slate-950/80 rounded-lg border border-slate-800">
            <FastForward className="w-3.5 h-3.5 text-slate-500 ms-1" />
            {[0.5, 1, 2, 5].map(spd => (
              <button
                key={spd}
                onClick={() => onChangeSpeed(spd)}
                className={`px-2 py-0.5 text-xs font-mono rounded transition-colors ${
                  playbackSpeed === spd
                    ? 'bg-cyan-500/20 text-cyan-300 font-bold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {spd}x
              </button>
            ))}
          </div>
        </div>

        {/* Center: Microsecond Timestamp & Frame Counter */}
        <div className="flex items-center gap-4">
          <div className="flex items-center gap-2 text-xs font-mono">
            <span className="text-slate-500">{lang === 'ar' ? 'الإطار:' : 'Frame:'}</span>
            <span className="bg-slate-800 px-2 py-0.5 rounded text-cyan-300 font-bold tabular-nums">
              #{currentFrame.frameId} / {totalFrames}
            </span>
          </div>

          <div className="flex items-center gap-2 text-xs font-mono">
            <span className="text-slate-500">{lang === 'ar' ? 'الوقت العتادي:' : 'HW Timer:'}</span>
            <span className="bg-slate-800 px-2.5 py-0.5 rounded text-white font-bold tabular-nums">
              T + {currentFrame.timestampUs.toLocaleString()} µs
            </span>
          </div>
        </div>

        {/* Action: Jump to Anomaly */}
        <div>
          <button
            onClick={onJumpToAnomaly}
            className="px-3 py-1.5 rounded-lg border border-red-500/40 bg-red-950/30 hover:bg-red-900/40 text-red-300 hover:text-red-200 text-xs font-medium transition-colors flex items-center gap-1.5"
          >
            <AlertTriangle className="w-3.5 h-3.5 text-red-400" />
            <span>{lang === 'ar' ? 'القفز للحظة الخلل' : 'Jump to Invariant Breach'}</span>
          </button>
        </div>
      </div>

      {/* Interactive Timeline Track (Monotonic time is strictly LTR) */}
      <div className="relative pt-2 pb-1" dir="ltr">
        <div className="relative h-3 bg-slate-950 rounded-full overflow-hidden border border-slate-800">
          {/* Progress fill */}
          <div
            className="absolute top-0 bottom-0 left-0 bg-gradient-to-r from-cyan-600 to-blue-500 transition-all duration-150"
            style={{ width: `${((currentFrameIndex + 1) / totalFrames) * 100}%` }}
          />

          {/* Frame Markers */}
          {frames.map((frame, idx) => {
            const pct = (idx / (totalFrames - 1 || 1)) * 100;
            const isBreach = !frame.invariantCheck.passed;
            const isPanic = frame.eventType === 'SYSTEM_PANIC';
            const isTampered = frame.isTampered;
            const isSelected = idx === currentFrameIndex;

            let markerColor = 'bg-slate-600';
            if (isTampered) markerColor = 'bg-amber-400';
            else if (isPanic || isBreach) markerColor = 'bg-red-500';
            else if (frame.eventType === 'INTERRUPT_ISR') markerColor = 'bg-blue-400';

            return (
              <button
                key={frame.frameId}
                onClick={() => onSelectFrame(idx)}
                style={{ left: `${pct}%` }}
                className={`absolute top-1/2 -translate-y-1/2 -translate-x-1/2 w-3 h-3 rounded-full border border-slate-950 transition-transform ${markerColor} ${
                  isSelected ? 'scale-150 ring-2 ring-cyan-400 z-10' : 'hover:scale-125'
                }`}
                title={`Frame #${frame.frameId}: ${frame.eventType} (${frame.timestampUs} µs)`}
                aria-label={`Select Frame #${frame.frameId}`}
              />
            );
          })}
        </div>

        {/* Tick labels */}
        <div className="flex justify-between items-center text-[11px] font-mono text-slate-500 mt-2 px-1">
          <span>0 µs (Boot)</span>
          <span className="text-slate-400">
            {lang === 'ar' ? 'حدث الإطار: ' : 'Active Event: '}
            <strong className="text-cyan-300 font-semibold">{currentFrame.eventType}</strong>
          </span>
          <span>{frames[frames.length - 1]?.timestampUs.toLocaleString()} µs (Terminal)</span>
        </div>
      </div>

      {/* Frame Context Callout */}
      <div className="mt-3.5 pt-3 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex items-center gap-2">
          <span className="text-slate-500 font-mono">{lang === 'ar' ? 'الدالة النشطة:' : 'Callsite:'}</span>
          <code className="text-cyan-300 bg-slate-950 px-2 py-0.5 rounded border border-slate-800 font-mono">
            {currentFrame.functionCall || 'kernel_loop()'}
          </code>
        </div>
        <p className="text-slate-300">
          {lang === 'ar' ? currentFrame.eventDescription.ar : currentFrame.eventDescription.en}
        </p>
      </div>
    </div>
  );
};
