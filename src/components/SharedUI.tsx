import { CheckCircle2, Clock, ShieldAlert, XCircle } from 'lucide-react';
import { evaluatePasswordStrength } from '../lib/format';

export function BrandMark({ compact = false }: { compact?: boolean }) {
  return (
    <div className="flex items-center gap-2.5 select-none whitespace-nowrap shrink-0">
      <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-gradient-to-br from-blue-500 to-violet-600 shadow-lg shadow-blue-900/40 ring-1 ring-white/15">
        <svg viewBox="0 0 24 24" className="h-4.5 w-4.5 text-white" fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
          <rect x="9.5" y="10" width="5" height="4.5" rx="1" />
          <path d="M10.5 10V8.5a1.5 1.5 0 0 1 3 0V10" />
        </svg>
      </div>
      {!compact && (
        <span className="font-[family-name:var(--font-display)] text-lg font-bold tracking-tight text-white">
          SecretShare
        </span>
      )}
    </div>
  );
}

export function StatusLabel({
  status,
}: {
  status: 'active' | 'expired' | 'revoked' | 'exhausted' | 'destroyed' | 'info' | 'warning' | 'critical';
}) {
  switch (status) {
    case 'active':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 whitespace-nowrap">
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          Active
        </span>
      );
    case 'expired':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-400 whitespace-nowrap">
          <Clock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          Expired
        </span>
      );
    case 'revoked':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-400 whitespace-nowrap">
          <XCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          Revoked
        </span>
      );
    case 'exhausted':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-300 whitespace-nowrap">
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          Limit reached
        </span>
      );
    case 'destroyed':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-400 whitespace-nowrap">
          <XCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          Destroyed
        </span>
      );
    case 'critical':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-400 whitespace-nowrap">
          <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          Alert
        </span>
      );
    case 'warning':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-400 whitespace-nowrap">
          <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          Warning
        </span>
      );
    default:
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-300 whitespace-nowrap">
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          Info
        </span>
      );
  }
}

export function PasswordStrengthMeter({
  password,
  showChecks = true,
}: {
  password: string;
  showChecks?: boolean;
}) {
  const { score, label, checks } = evaluatePasswordStrength(password);
  const barColors = [
    'bg-rose-500',
    'bg-rose-500',
    'bg-amber-500',
    'bg-blue-400',
    'bg-blue-500',
    'bg-emerald-400',
  ];
  const textColor =
    score <= 1
      ? 'text-rose-400'
      : score === 2
        ? 'text-amber-400'
        : score <= 4
          ? 'text-blue-300'
          : 'text-emerald-400';

  return (
    <div className="space-y-2 pt-1">
      <div className="flex items-center justify-between text-xs">
        <span className="text-slate-400">Password strength</span>
        <span className={`font-medium ${password ? textColor : 'text-slate-500'}`}>{label}</span>
      </div>
      <div className="grid grid-cols-5 gap-1.5" aria-hidden="true">
        {[1, 2, 3, 4, 5].map((idx) => (
          <div
            key={idx}
            className={`h-1.5 rounded-full transition-colors duration-200 ${
              password && score >= idx ? barColors[score] : 'bg-white/[0.08]'
            }`}
          />
        ))}
      </div>
      {showChecks && password.length > 0 && (
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-1 pt-1">
          {checks.map((item) => (
            <div
              key={item.label}
              className={`flex items-center gap-1.5 text-xs ${
                item.ok ? 'text-emerald-400' : 'text-slate-500'
              }`}
            >
              <span aria-hidden="true">{item.ok ? '✓' : '·'}</span>
              <span>{item.label}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
