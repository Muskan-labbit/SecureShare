import path from 'node:path';

export const ALLOWED_EXTENSIONS = [
  '.pdf',
  '.docx',
  '.doc',
  '.xlsx',
  '.xls',
  '.pptx',
  '.csv',
  '.txt',
  '.md',
  '.json',
  '.png',
  '.jpg',
  '.jpeg',
  '.webp',
  '.zip',
] as const;

export const ALLOWED_EXTENSION_SET = new Set<string>(ALLOWED_EXTENSIONS);

const BLOCKED_EXTENSIONS = new Set<string>([
  '.exe',
  '.dll',
  '.bat',
  '.cmd',
  '.sh',
  '.ps1',
  '.msi',
  '.js',
  '.mjs',
  '.cjs',
  '.html',
  '.htm',
  '.svg',
  '.php',
  '.py',
  '.rb',
  '.jar',
]);

export const HARD_MAX_UPLOAD_MB = 25;
export const HARD_MAX_UPLOAD_BYTES = HARD_MAX_UPLOAD_MB * 1024 * 1024;
export const DEFAULT_STORAGE_QUOTA_BYTES = 250 * 1024 * 1024; // 250 MB per workspace

export function sanitizeDisplayFilename(rawName: string): string {
  const base = path.basename(rawName || 'confidential-file').replace(/[\u0000-\u001f\u007f<>:"/\\|?*]+/g, '_').trim();
  const collapsed = base.replace(/\s+/g, ' ').replace(/^\.+/, '');
  if (!collapsed) return 'confidential-file.bin';
  return collapsed.slice(0, 140);
}

export function extractSafeExtension(filename: string): string {
  const ext = path.extname(filename).toLowerCase();
  if (ext.length > 10) return '';
  return ext;
}

export function validateUploadFileType(filename: string): { ok: true; extension: string } | { ok: false; reason: string } {
  const ext = extractSafeExtension(filename);
  if (!ext) {
    return { ok: false, reason: 'File must have a recognized extension (e.g., .pdf, .docx, .png, .zip).' };
  }
  if (BLOCKED_EXTENSIONS.has(ext)) {
    return { ok: false, reason: `Executable or script file type (${ext}) is blocked by security policy.` };
  }
  if (!ALLOWED_EXTENSION_SET.has(ext)) {
    return { ok: false, reason: `File type (${ext}) is not in the allowed upload policy list.` };
  }
  return { ok: true, extension: ext };
}

export function maskIpAddress(rawIp: string): string {
  const cleaned = (rawIp || 'unknown').replace(/^::ffff:/, '').trim();
  if (cleaned === '::1' || cleaned === '127.0.0.1') return '127.0.0.x';
  const v4Parts = cleaned.split('.');
  if (v4Parts.length === 4) {
    return `${v4Parts[0]}.${v4Parts[1]}.${v4Parts[2]}.x`;
  }
  if (cleaned.includes(':')) {
    const segs = cleaned.split(':').filter(Boolean);
    return `${segs.slice(0, 3).join(':')}:xxxx`;
  }
  return 'hidden';
}

export function checkPasswordStrength(password: string): {
  valid: boolean;
  score: number;
  label: string;
  issues: string[];
} {
  const issues: string[] = [];
  if (password.length < 10) issues.push('At least 10 characters required.');
  if (!/[a-z]/.test(password)) issues.push('Include a lowercase letter.');
  if (!/[A-Z]/.test(password)) issues.push('Include an uppercase letter.');
  if (!/[0-9]/.test(password)) issues.push('Include a number.');
  if (!/[^A-Za-z0-9]/.test(password)) issues.push('Include a special character.');

  const score = Math.max(0, 5 - issues.length);
  const labels = ['Very Weak', 'Weak', 'Fair', 'Good', 'Strong', 'Very Strong'];
  return {
    valid: password.length >= 10 && score >= 4,
    score,
    label: labels[score] || 'Weak',
    issues,
  };
}

interface RateBucket {
  hits: number[];
}

export class SlidingWindowRateLimiter {
  private buckets = new Map<string, RateBucket>();

  public check(key: string, maxRequests: number, windowMs: number): { allowed: boolean; remaining: number; retryAfterSec: number } {
    const now = Date.now();
    const cutoff = now - windowMs;
    const bucket = this.buckets.get(key) ?? { hits: [] };
    bucket.hits = bucket.hits.filter((ts) => ts > cutoff);

    if (bucket.hits.length >= maxRequests) {
      const oldest = bucket.hits[0] ?? now;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
      this.buckets.set(key, bucket);
      return { allowed: false, remaining: 0, retryAfterSec };
    }

    return { allowed: true, remaining: maxRequests - bucket.hits.length, retryAfterSec: 0 };
  }

  public record(key: string, windowMs: number): void {
    const now = Date.now();
    const cutoff = now - windowMs;
    const bucket = this.buckets.get(key) ?? { hits: [] };
    bucket.hits = bucket.hits.filter((ts) => ts > cutoff);
    bucket.hits.push(now);
    this.buckets.set(key, bucket);
  }

  public reset(key: string): void {
    this.buckets.delete(key);
  }

  public cleanup(maxAgeMs = 60 * 60 * 1000): void {
    const cutoff = Date.now() - maxAgeMs;
    for (const [key, bucket] of this.buckets.entries()) {
      bucket.hits = bucket.hits.filter((ts) => ts > cutoff);
      if (bucket.hits.length === 0) {
        this.buckets.delete(key);
      }
    }
  }
}

export function resolveSafeBlobPath(baseDir: string, fileId: string): string {
  if (!/^[a-zA-Z0-9_-]{8,64}$/.test(fileId)) {
    throw new Error('Invalid file identifier format.');
  }
  const resolvedBase = path.resolve(baseDir);
  const target = path.resolve(resolvedBase, `${fileId}.enc`);
  if (!target.startsWith(resolvedBase + path.sep)) {
    throw new Error('Path traversal rejected.');
  }
  return target;
}
