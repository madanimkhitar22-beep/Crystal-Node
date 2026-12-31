// SPDX-License-Identifier: Apache-2.0
import React from 'react';
import { Cpu, Activity, Database, CheckCircle2, AlertOctagon, Radio } from 'lucide-react';
import { FlightFrame } from '../types/flightRecord';

interface HardwareInspectorProps {
  currentFrame: FlightFrame;
  previousFrame?: FlightFrame;
  lang: 'ar' | 'en';
}

export const HardwareInspector: React.FC<HardwareInspectorProps> = ({
  currentFrame,
  previousFrame,
  lang,
}) => {
  const { registers, peripherals, memoryDeltas, invariantCheck } = currentFrame;

  // Helper to detect if a register mutated since previous frame
  const isRegMutated = (regKey: keyof typeof registers) => {
    if (!previousFrame) return false;
    return registers[regKey] !== previousFrame.registers[regKey];
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-6">
      {/* ---------------- Column 1: CPU Registers & Flags ---------------- */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 lg:p-5 flex flex-col justify-between shadow-md">
        <div>
          <div className="flex items-center justify-between border-b border-slate-800 pb-3 mb-4">
            <div className="flex items-center gap-2">
              <Cpu className="w-4 h-4 text-cyan-400" />
              <h3 className="text-sm font-bold text-white tracking-wide">
                {lang === 'ar' ? 'مسجلات المعالج (Core Registers)' : 'CPU Core Registers'}
              </h3>
            </div>
            <span className="text-[11px] font-mono text-slate-500">ARM / XTENSA / RISC-V</span>
          </div>

          {/* Register Grid */}
          <div className="grid grid-cols-2 gap-2.5 font-mono text-xs mb-4" dir="ltr">
            {/* PC */}
            <div
              className={`p-2 rounded border transition-colors ${
                isRegMutated('pc')
                  ? 'bg-cyan-950/40 border-cyan-500/50 text-cyan-200'
                  : 'bg-slate-950 border-slate-800 text-slate-300'
              }`}
            >
              <div className="text-[10px] text-slate-500 mb-0.5">PC (Program Counter)</div>
              <div className="font-bold tabular-nums">{registers.pc}</div>
            </div>

            {/* SP */}
            <div
              className={`p-2 rounded border transition-colors ${
                isRegMutated('sp')
                  ? 'bg-amber-950/40 border-amber-500/50 text-amber-200'
                  : 'bg-slate-950 border-slate-800 text-slate-300'
              }`}
            >
              <div className="text-[10px] text-slate-500 mb-0.5">SP (Stack Pointer)</div>
              <div className="font-bold tabular-nums">{registers.sp}</div>
            </div>

            {/* LR */}
            <div
              className={`p-2 rounded border transition-colors ${
                isRegMutated('lr')
                  ? 'bg-cyan-950/40 border-cyan-500/50 text-cyan-200'
                  : 'bg-slate-950 border-slate-800 text-slate-300'
              }`}
            >
              <div className="text-[10px] text-slate-500 mb-0.5">LR (Link Register)</div>
              <div className="font-bold tabular-nums">{registers.lr}</div>
            </div>

            {/* R0 */}
            <div
              className={`p-2 rounded border transition-colors ${
                isRegMutated('r0')
                  ? 'bg-cyan-950/40 border-cyan-500/50 text-cyan-200'
                  : 'bg-slate-950 border-slate-800 text-slate-300'
              }`}
            >
              <div className="text-[10px] text-slate-500 mb-0.5">R0 (Arg/Ret)</div>
              <div className="font-bold tabular-nums">{registers.r0}</div>
            </div>

            {/* R1 */}
            <div
              className={`p-2 rounded border transition-colors ${
                isRegMutated('r1')
                  ? 'bg-cyan-950/40 border-cyan-500/50 text-cyan-200'
                  : 'bg-slate-950 border-slate-800 text-slate-300'
              }`}
            >
              <div className="text-[10px] text-slate-500 mb-0.5">R1</div>
              <div className="font-bold tabular-nums">{registers.r1}</div>
            </div>

            {/* R2 */}
            <div
              className={`p-2 rounded border transition-colors ${
                isRegMutated('r2')
                  ? 'bg-cyan-950/40 border-cyan-500/50 text-cyan-200'
                  : 'bg-slate-950 border-slate-800 text-slate-300'
              }`}
            >
              <div className="text-[10px] text-slate-500 mb-0.5">R2</div>
              <div className="font-bold tabular-nums">{registers.r2}</div>
            </div>

            {/* R3 */}
            <div
              className={`p-2 rounded border transition-colors ${
                isRegMutated('r3')
                  ? 'bg-cyan-950/40 border-cyan-500/50 text-cyan-200'
                  : 'bg-slate-950 border-slate-800 text-slate-300'
              }`}
            >
              <div className="text-[10px] text-slate-500 mb-0.5">R3</div>
              <div className="font-bold tabular-nums">{registers.r3}</div>
            </div>

            {/* R4 */}
            <div
              className={`p-2 rounded border transition-colors ${
                isRegMutated('r4')
                  ? 'bg-cyan-950/40 border-cyan-500/50 text-cyan-200'
                  : 'bg-slate-950 border-slate-800 text-slate-300'
              }`}
            >
              <div className="text-[10px] text-slate-500 mb-0.5">R4</div>
              <div className="font-bold tabular-nums">{registers.r4}</div>
            </div>
          </div>
        </div>

        {/* Status Flags (CPSR) */}
        <div>
          <div className="text-[11px] font-mono text-slate-400 mb-2">
            {lang === 'ar' ? 'أعلام الحالة (ALU Flags):' : 'ALU Flags (CPSR):'}
          </div>
          <div className="flex items-center justify-between gap-1 p-2 bg-slate-950 rounded border border-slate-800 font-mono text-xs">
            <span
              className={`px-2 py-0.5 rounded ${
                registers.flags.zero ? 'bg-cyan-500/20 text-cyan-300 font-bold' : 'text-slate-600'
              }`}
            >
              Z (Zero)
            </span>
            <span
              className={`px-2 py-0.5 rounded ${
                registers.flags.carry ? 'bg-cyan-500/20 text-cyan-300 font-bold' : 'text-slate-600'
              }`}
            >
              C (Carry)
            </span>
            <span
              className={`px-2 py-0.5 rounded ${
                registers.flags.negative ? 'bg-red-500/20 text-red-300 font-bold' : 'text-slate-600'
              }`}
            >
              N (Neg)
            </span>
            <span
              className={`px-2 py-0.5 rounded ${
                registers.flags.overflow ? 'bg-amber-500/20 text-amber-300 font-bold' : 'text-slate-600'
              }`}
            >
              V (Over)
            </span>
            <span
              className={`px-2 py-0.5 rounded ${
                registers.flags.interruptEnabled ? 'bg-emerald-500/20 text-emerald-300 font-bold' : 'text-red-400'
              }`}
            >
              {registers.flags.interruptEnabled ? 'IE (On)' : 'IE (Msk)'}
            </span>
          </div>
        </div>
      </div>

      {/* ---------------- Column 2: Physical I/O & Peripherals ---------------- */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 lg:p-5 flex flex-col justify-between shadow-md">
        <div>
          <div className="flex items-center justify-between border-b border-slate-800 pb-3 mb-4">
            <div className="flex items-center gap-2">
              <Activity className="w-4 h-4 text-emerald-400" />
              <h3 className="text-sm font-bold text-white tracking-wide">
                {lang === 'ar' ? 'الواجهات الفيزيائية والحساسات' : 'I/O & Physical Telemetry'}
              </h3>
            </div>
            <span className="text-[11px] font-mono text-slate-500">ADC / GPIO / PWM</span>
          </div>

          {/* Sensors with Thresholds */}
          <div className="space-y-3 mb-4">
            {Object.entries(peripherals.sensors).map(([key, sensor]) => {
              const isBreach = sensor.safeMax !== undefined && sensor.value > sensor.safeMax;
              const pct = Math.min(100, Math.max(0, ((sensor.value - sensor.min) / (sensor.max - sensor.min)) * 100));

              return (
                <div key={key} className="bg-slate-950 p-2.5 rounded border border-slate-800">
                  <div className="flex justify-between items-center text-xs mb-1">
                    <span className="text-slate-300 font-medium">{sensor.name}</span>
                    <span
                      className={`font-mono font-bold tabular-nums ${
                        isBreach ? 'text-red-400 animate-pulse' : 'text-cyan-300'
                      }`}
                    >
                      {sensor.value.toFixed(1)} {sensor.unit}
                    </span>
                  </div>
                  {/* Gauge bar */}
                  <div className="relative h-2 bg-slate-800 rounded-full overflow-hidden">
                    <div
                      className={`h-full transition-all duration-200 ${
                        isBreach ? 'bg-red-500' : 'bg-gradient-to-r from-cyan-500 to-blue-500'
                      }`}
                      style={{ width: `${pct}%` }}
                    />
                    {sensor.safeMax && (
                      <div
                        className="absolute top-0 bottom-0 w-0.5 bg-amber-400 z-10"
                        style={{
                          left: `${((sensor.safeMax - sensor.min) / (sensor.max - sensor.min)) * 100}%`,
                        }}
                        title={`Safe Limit: ${sensor.safeMax} ${sensor.unit}`}
                      />
                    )}
                  </div>
                </div>
              );
            })}
          </div>

          {/* GPIO Pin states */}
          <div className="mb-4">
            <div className="text-[11px] font-mono text-slate-400 mb-2">
              {lang === 'ar' ? 'حالة منافذ GPIO:' : 'GPIO Pin States:'}
            </div>
            <div className="space-y-1.5">
              {Object.entries(peripherals.gpio).map(([pinKey, pin]) => (
                <div
                  key={pinKey}
                  className="flex items-center justify-between text-xs p-1.5 rounded bg-slate-950 border border-slate-800/80"
                >
                  <div className="flex items-center gap-2">
                    <span
                      className={`w-2.5 h-2.5 rounded-full transition-colors ${
                        pin.state ? 'bg-emerald-400 shadow-sm shadow-emerald-400/50' : 'bg-slate-700'
                      }`}
                    />
                    <span className="font-mono text-slate-400">{pinKey}:</span>
                    <span className="text-slate-200">{pin.label}</span>
                  </div>
                  <span className="font-mono text-[11px] text-slate-500">[{pin.mode}]</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Fieldbus status */}
        <div className="p-2.5 rounded bg-slate-950 border border-slate-800 font-mono text-xs">
          <div className="flex items-center justify-between mb-1">
            <span className="text-slate-400 flex items-center gap-1.5">
              <Radio className="w-3.5 h-3.5 text-blue-400" />
              <span>{peripherals.busStatus.protocol}</span>
            </span>
            <span
              className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                peripherals.busStatus.crcValid
                  ? 'bg-emerald-500/20 text-emerald-300'
                  : 'bg-red-500/20 text-red-300'
              }`}
            >
              {peripherals.busStatus.crcValid ? 'CRC OK' : 'CRC ERROR'}
            </span>
          </div>
          <div className="text-[11px] text-slate-500 truncate" title={peripherals.busStatus.lastPacket}>
            RAW: {peripherals.busStatus.lastPacket}
          </div>
        </div>
      </div>

      {/* ---------------- Column 3: Memory Deltas & Invariant Watchdog ---------------- */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 lg:p-5 flex flex-col justify-between shadow-md">
        <div>
          <div className="flex items-center justify-between border-b border-slate-800 pb-3 mb-4">
            <div className="flex items-center gap-2">
              <Database className="w-4 h-4 text-purple-400" />
              <h3 className="text-sm font-bold text-white tracking-wide">
                {lang === 'ar' ? 'تغيرات الذاكرة والمراقب الأمني' : 'Memory Deltas & Invariants'}
              </h3>
            </div>
            <span className="text-[11px] font-mono text-slate-500">RAM DIFF</span>
          </div>

          {/* Memory Deltas Table */}
          <div className="mb-4">
            <div className="text-[11px] font-mono text-slate-400 mb-2">
              {lang === 'ar' ? 'عناوين الذاكرة المعدلة في هذا الإطار:' : 'Mutated Memory in this Frame:'}
            </div>
            {memoryDeltas.length === 0 ? (
              <div className="p-3 text-center text-xs text-slate-500 font-mono bg-slate-950 rounded border border-slate-800">
                {lang === 'ar' ? 'لا توجد طفرات في خلايا الذاكرة' : 'No RAM mutations in this frame'}
              </div>
            ) : (
              <div className="space-y-1.5 font-mono text-xs" dir="ltr">
                {memoryDeltas.map((delta, i) => (
                  <div key={i} className="p-2 rounded bg-slate-950 border border-slate-800 text-left">
                    <div className="text-cyan-400 font-bold text-[11px] mb-0.5">{delta.address}</div>
                    <div className="flex justify-between items-center text-[11px]">
                      <span className="text-slate-400 truncate max-w-[150px]" title={delta.symbol}>
                        {delta.symbol || 'unmapped_var'}
                      </span>
                      <div className="flex items-center gap-1.5 tabular-nums">
                        <span className="text-slate-500 line-through">{delta.oldValueHex}</span>
                        <span className="text-slate-400">→</span>
                        <span className="text-amber-300 font-bold">{delta.newValueHex}</span>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Hybrid Event Sourcing Traces (ISR / DMA / HW Timer / ADC) */}
          {currentFrame.eventTraces && currentFrame.eventTraces.length > 0 && (
            <div className="mb-4">
              <div className="flex flex-wrap items-center justify-between gap-1.5 text-[11px] font-mono text-slate-400 mb-2">
                <span className="whitespace-nowrap">
                  {lang === 'ar' ? 'تتبع الأحداث العتادية:' : 'Event Sourcing Trace:'}
                </span>
                <span className="text-cyan-400 whitespace-nowrap" dir="ltr">
                  Epoch #{currentFrame.epochIndex ?? 0} · CRC {currentFrame.crc32c || '00000000'}
                </span>
              </div>
              <div className="space-y-1.5 font-mono text-[11px]" dir="ltr">
                {currentFrame.eventTraces.map((trace, idx) => (
                  <div
                    key={idx}
                    className="flex items-center justify-between gap-2 p-2 rounded bg-slate-950 border border-slate-800/80 text-left"
                  >
                    <div className="truncate">
                      <span className="text-cyan-400 font-semibold me-1.5">{trace.kind}</span>
                      <span className="text-slate-300">{trace.detail}</span>
                    </div>
                    <span className="text-slate-400 shrink-0 tabular-nums">
                      {trace.cycles} cyc{trace.priority !== undefined ? ` · P${trace.priority}` : ''}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Safety Invariant Status Box */}
        <div
          className={`p-3.5 rounded-lg border transition-colors ${
            invariantCheck.passed
              ? 'bg-emerald-950/20 border-emerald-500/40 text-emerald-200'
              : 'bg-red-950/30 border-red-500/50 text-red-200'
          }`}
        >
          <div className="flex items-center justify-between mb-1.5">
            <div className="flex items-center gap-1.5">
              {invariantCheck.passed ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
              ) : (
                <AlertOctagon className="w-4 h-4 text-red-400 animate-pulse" />
              )}
              <span className="text-xs font-bold font-mono">
                {invariantCheck.passed
                  ? lang === 'ar'
                    ? 'المراقب الأمني: سليم'
                    : 'Invariant: PASSED'
                  : lang === 'ar'
                  ? 'المراقب الأمني: اختراق أمني!'
                  : 'Invariant: BREACHED!'}
              </span>
            </div>
            <span className="text-[10px] font-mono text-slate-400">{invariantCheck.ruleName}</span>
          </div>

          <code className="block text-[11px] font-mono text-slate-300 bg-slate-950/80 px-2 py-1 rounded border border-slate-800/80 mb-1.5">
            {invariantCheck.expression}
          </code>

          {invariantCheck.violationDetails && (
            <p className="text-xs text-red-300 mt-1 leading-relaxed">
              {lang === 'ar'
                ? invariantCheck.violationDetails.ar
                : invariantCheck.violationDetails.en}
            </p>
          )}
        </div>
      </div>
    </div>
  );
};
