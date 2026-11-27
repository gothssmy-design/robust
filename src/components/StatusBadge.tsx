import { AlertTriangle, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { RiskLevel } from '../types/scanner';

interface StatusBadgeProps {
  riskLevel: RiskLevel;
  size?: 'sm' | 'md' | 'lg';
}

export function StatusBadge({ riskLevel, size = 'md' }: StatusBadgeProps) {
  const styles: Record<RiskLevel, string> = {
    Safe: 'text-emerald-400 border-emerald-500/35 bg-emerald-500/10',
    Suspicious: 'text-amber-400 border-amber-500/35 bg-amber-500/10',
    Malicious: 'text-red-400 border-red-500/35 bg-red-500/10',
  };

  const sizeClasses =
    size === 'lg'
      ? 'px-3.5 py-1.5 text-sm gap-2'
      : size === 'sm'
      ? 'px-2 py-0.5 text-xs gap-1.5'
      : 'px-2.5 py-1 text-xs gap-1.5';

  const iconSize = size === 'lg' ? 'w-4 h-4' : 'w-3.5 h-3.5';

  const Icon =
    riskLevel === 'Safe'
      ? ShieldCheck
      : riskLevel === 'Suspicious'
      ? AlertTriangle
      : ShieldAlert;

  return (
    <span
      className={`inline-flex items-center font-medium rounded-md border whitespace-nowrap shrink-0 ${styles[riskLevel]} ${sizeClasses}`}
    >
      <Icon className={iconSize} aria-hidden="true" />
      <span>{riskLevel}</span>
    </span>
  );
}
