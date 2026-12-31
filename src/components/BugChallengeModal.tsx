// SPDX-License-Identifier: Apache-2.0
import React, { useState } from 'react';
import { Trophy, HelpCircle, CheckCircle2, XCircle, ArrowRight, RotateCcw } from 'lucide-react';
import { BUG_CHALLENGES } from '../engine/scenarios';

interface BugChallengeModalProps {
  onLoadChallengeScenario: (scenarioId: string) => void;
  lang: 'ar' | 'en';
}

export const BugChallengeModal: React.FC<BugChallengeModalProps> = ({
  onLoadChallengeScenario,
  lang,
}) => {
  const [selectedChallengeIdx, setSelectedChallengeIdx] = useState(0);
  const [selectedOptionId, setSelectedOptionId] = useState<string | null>(null);
  const [hasSubmitted, setHasSubmitted] = useState(false);
  const [score, setScore] = useState(0);

  const challenge = BUG_CHALLENGES[selectedChallengeIdx];
  const selectedOption = challenge.options.find(opt => opt.id === selectedOptionId);

  const handleSubmit = () => {
    if (!selectedOptionId) return;
    setHasSubmitted(true);
    if (selectedOption?.isCorrect) {
      setScore(s => s + 100);
    }
  };

  const handleNextChallenge = () => {
    setHasSubmitted(false);
    setSelectedOptionId(null);
    if (selectedChallengeIdx < BUG_CHALLENGES.length - 1) {
      setSelectedChallengeIdx(idx => idx + 1);
    } else {
      setSelectedChallengeIdx(0);
    }
  };

  const handleInspectInReplay = () => {
    onLoadChallengeScenario(challenge.scenarioId);
  };

  return (
    <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 lg:p-6 shadow-lg mb-6">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4 mb-6">
        <div className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-amber-500/20 text-amber-400 flex items-center justify-center border border-amber-500/30">
            <Trophy className="w-4 h-4" />
          </div>
          <div>
            <h2 className="text-base font-bold text-white">
              {lang === 'ar' ? 'تحدي المهندسين: لغز الأعطال الخفية (Bug Challenge)' : 'Embedded Bug Challenge Sandbox'}
            </h2>
            <p className="text-xs text-slate-400">
              {lang === 'ar'
                ? 'استخدم مسجلات وحالات الصندوق الأسود لتشخيص العطل وإثبات السبب الجذري.'
                : 'Scrub register frames and memory deltas to diagnose elusive embedded Heisenbugs.'}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3">
          <div className="text-xs font-mono bg-slate-950 px-3 py-1.5 rounded-lg border border-slate-800 flex items-center gap-2">
            <span className="text-slate-400">{lang === 'ar' ? 'النقاط المكتسبة:' : 'Score:'}</span>
            <span className="text-amber-400 font-bold tabular-nums">{score} PTS</span>
          </div>

          <button
            onClick={handleInspectInReplay}
            className="px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition-colors flex items-center gap-1.5"
          >
            <span>{lang === 'ar' ? 'فحص السجل في شاشة الإعادة' : 'Open in Replay'}</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Challenge Card */}
      <div className="bg-slate-950 p-5 rounded-xl border border-slate-800 mb-6">
        <div className="flex items-center justify-between text-xs text-slate-400 mb-2">
          <span className="font-mono text-cyan-400 font-bold">
            {lang === 'ar' ? `التحدي #${selectedChallengeIdx + 1} من ${BUG_CHALLENGES.length}` : `Challenge ${selectedChallengeIdx + 1} of ${BUG_CHALLENGES.length}`}
          </span>
          <span className="font-mono bg-slate-900 px-2 py-0.5 rounded border border-slate-800">
            Target: {challenge.targetMcu}
          </span>
        </div>

        <h3 className="text-sm font-bold text-white mb-2">{challenge.incidentTitle}</h3>
        <p className="text-xs text-slate-300 leading-relaxed mb-5 font-sans">
          {challenge.incidentDescription}
        </p>

        {/* Hypothesis Options */}
        <div className="space-y-2.5 mb-6">
          <div className="text-xs font-bold text-slate-400 mb-1 flex items-center gap-1.5">
            <HelpCircle className="w-3.5 h-3.5 text-cyan-400" />
            <span>{lang === 'ar' ? 'حدد الفرضية التشخيصية الصحيحة:' : 'Select Diagnostic Root-Cause Hypothesis:'}</span>
          </div>

          {challenge.options.map(option => {
            const isSelected = selectedOptionId === option.id;
            let optionStyle = 'bg-slate-900 border-slate-800 text-slate-200 hover:border-slate-700';

            if (hasSubmitted) {
              if (option.isCorrect) {
                optionStyle = 'bg-emerald-950/40 border-emerald-500/80 text-emerald-200';
              } else if (isSelected && !option.isCorrect) {
                optionStyle = 'bg-red-950/40 border-red-500/80 text-red-200';
              }
            } else if (isSelected) {
              optionStyle = 'bg-cyan-950/40 border-cyan-500 text-cyan-100 ring-1 ring-cyan-500';
            }

            return (
              <button
                key={option.id}
                disabled={hasSubmitted}
                onClick={() => setSelectedOptionId(option.id)}
                className={`w-full text-start p-3.5 rounded-lg border text-xs transition-all flex items-start gap-3 ${optionStyle}`}
              >
                <span className="w-5 h-5 rounded-full border border-current flex items-center justify-center shrink-0 mt-0.5 text-[10px] font-mono font-bold">
                  {option.id.split('-')[1]?.toUpperCase()}
                </span>
                <span className="leading-relaxed">{option.hypothesis}</span>
              </button>
            );
          })}
        </div>

        {/* Submission / Verdict */}
        {hasSubmitted ? (
          <div
            className={`p-4 rounded-xl border mb-4 ${
              selectedOption?.isCorrect
                ? 'bg-emerald-950/30 border-emerald-500/50 text-emerald-200'
                : 'bg-red-950/30 border-red-500/50 text-red-200'
            }`}
          >
            <div className="flex items-start gap-3">
              {selectedOption?.isCorrect ? (
                <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
              ) : (
                <XCircle className="w-5 h-5 text-red-400 shrink-0 mt-0.5" />
              )}
              <div>
                <h4 className="text-sm font-bold mb-1">
                  {selectedOption?.isCorrect
                    ? lang === 'ar'
                      ? 'تشخيص عبقري وصحيح 100%! (+100 نقطة)'
                      : 'Brilliant Diagnosis! +100 Points'
                    : lang === 'ar'
                    ? 'تشخيص غير دقيق. راجع مسجلات الإطارات مجدداً.'
                    : 'Incorrect hypothesis. Check register states again.'}
                </h4>
                <p className="text-xs text-slate-300 leading-relaxed font-sans">
                  {selectedOption?.explanation}
                </p>
              </div>
            </div>

            <div className="mt-4 flex justify-end">
              <button
                onClick={handleNextChallenge}
                className="px-4 py-2 text-xs font-semibold rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition-colors flex items-center gap-1.5"
              >
                <span>{lang === 'ar' ? 'التحدي التالي' : 'Next Challenge'}</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        ) : (
          <button
            onClick={handleSubmit}
            disabled={!selectedOptionId}
            className="w-full py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-40 disabled:hover:bg-cyan-500 text-slate-950 font-bold text-xs transition-colors shadow-sm shadow-cyan-500/20"
          >
            {lang === 'ar' ? 'تأكيد التشخيص الهندسي' : 'Submit Forensic Verdict'}
          </button>
        )}
      </div>
    </div>
  );
};
