import type { RiskLevel } from '../types/scanner';

interface TrustScoreGaugeProps {
  score: number;
  riskLevel: RiskLevel;
}

export function TrustScoreGauge({ score, riskLevel }: TrustScoreGaugeProps) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const radius = 32;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (clamped / 100) * circumference;

  const strokeColor =
    riskLevel === 'Safe'
      ? '#10B981'
      : riskLevel === 'Suspicious'
      ? '#F59E0B'
      : '#EF4444';

  const textColor =
    riskLevel === 'Safe'
      ? 'text-emerald-400'
      : riskLevel === 'Suspicious'
      ? 'text-amber-400'
      : 'text-red-400';

  return (
    <div
      className="flex items-center gap-3.5 shrink-0"
      aria-label={`Trust Score ${clamped} out of 100 (${riskLevel})`}
    >
      <div className="relative w-20 h-20 flex items-center justify-center">
        <svg className="w-20 h-20 -rotate-90" viewBox="0 0 80 80" aria-hidden="true">
          <circle
            cx="40"
            cy="40"
            r={radius}
            fill="none"
            stroke="#1E293B"
            strokeWidth="6"
          />
          <circle
            cx="40"
            cy="40"
            r={radius}
            fill="none"
            stroke={strokeColor}
            strokeWidth="6"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className={`font-mono text-xl font-semibold tabular-nums leading-none ${textColor}`}>
            {clamped}
          </span>
          <span className="text-[11px] text-slate-400 mt-0.5 tabular-nums">/ 100</span>
        </div>
      </div>
      <div className="hidden sm:block">
        <div className="text-xs font-medium text-slate-400">Trust Score</div>
        <div className="text-sm font-semibold text-slate-100 mt-0.5">
          {riskLevel === 'Safe'
            ? 'Clean Asset'
            : riskLevel === 'Suspicious'
            ? 'Review Advised'
            : 'High Risk'}
        </div>
      </div>
    </div>
  );
}
