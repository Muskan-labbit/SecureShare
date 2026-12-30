export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  const idx = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  const value = bytes / Math.pow(1024, idx);
  return `${value >= 100 || idx === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[idx]}`;
}

export function formatDateTime(iso: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString('en-US', {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatRelativeTime(iso: string): string {
  const diffMs = Date.now() - new Date(iso).getTime();
  const absSec = Math.floor(Math.abs(diffMs) / 1000);
  const future = diffMs < 0;

  let text = '';
  if (absSec < 60) text = `${absSec}s`;
  else if (absSec < 3600) text = `${Math.floor(absSec / 60)}m`;
  else if (absSec < 86400) text = `${Math.floor(absSec / 3600)}h`;
  else text = `${Math.floor(absSec / 86400)}d`;

  return future ? `in ${text}` : `${text} ago`;
}

export function formatCountdown(expiresAt: string, nowMs: number): string {
  const diff = new Date(expiresAt).getTime() - nowMs;
  if (diff <= 0) return 'Expired';
  const totalSec = Math.floor(diff / 1000);
  const days = Math.floor(totalSec / 86400);
  const hours = Math.floor((totalSec % 86400) / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  if (days > 0) return `${days}d ${hours}h ${mins}m`;
  if (hours > 0) return `${hours}h ${String(mins).padStart(2, '0')}m ${String(secs).padStart(2, '0')}s`;
  return `${String(mins).padStart(2, '0')}m ${String(secs).padStart(2, '0')}s`;
}

export function evaluatePasswordStrength(password: string): {
  score: number;
  label: string;
  valid: boolean;
  checks: Array<{ label: string; ok: boolean }>;
} {
  const checks = [
    { label: 'At least 10 characters', ok: password.length >= 10 },
    { label: 'Lowercase letter (a-z)', ok: /[a-z]/.test(password) },
    { label: 'Uppercase letter (A-Z)', ok: /[A-Z]/.test(password) },
    { label: 'Number (0-9)', ok: /[0-9]/.test(password) },
    { label: 'Special symbol (!@#$…)', ok: /[^A-Za-z0-9]/.test(password) },
  ];
  const score = checks.filter((c) => c.ok).length;
  const labels = ['Very Weak', 'Weak', 'Fair', 'Good', 'Strong', 'Very Strong'];
  return {
    score,
    label: password.length === 0 ? 'Empty' : labels[score],
    valid: password.length >= 10 && score >= 4,
    checks,
  };
}

export function generateStrongPassword(length = 16): string {
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const lower = 'abcdefghijkmnpqrstuvwxyz';
  const digits = '23456789';
  const symbols = '!@#$%^&*-_=+';
  const all = upper + lower + digits + symbols;
  const buf = new Uint32Array(length);
  crypto.getRandomValues(buf);
  const chars = [
    upper[buf[0] % upper.length],
    lower[buf[1] % lower.length],
    digits[buf[2] % digits.length],
    symbols[buf[3] % symbols.length],
  ];
  for (let i = 4; i < length; i++) {
    chars.push(all[buf[i] % all.length]);
  }
  // Fisher-Yates shuffle using CSPRNG
  const shuf = new Uint32Array(length);
  crypto.getRandomValues(shuf);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = shuf[i] % (i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

export const ALLOWED_EXTENSIONS_LABEL = '.pdf, .docx, .xlsx, .pptx, .csv, .txt, .json, .png, .jpg, .webp, .zip';
