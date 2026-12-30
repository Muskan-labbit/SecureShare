import { useEffect, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Clock,
  Download,
  Eye,
  EyeOff,
  FileKey2,
  Lock,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { formatBytes, formatCountdown, formatDateTime } from '../lib/format';
import type { PublicShareInfo } from '../types';
import { BrandMark } from './SharedUI';

const CUBE_VISUAL = '/src/assets/images/empty_vault_art_1798603494520.jpg';

interface ReceiverViewProps {
  shareToken: string;
  onBackToApp: () => void;
  hasSession: boolean;
}

export function ReceiverView({ shareToken, onBackToApp, hasSession }: ReceiverViewProps) {
  const [info, setInfo] = useState<PublicShareInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [downloadResult, setDownloadResult] = useState<{
    fileName: string;
    sha256Prefix: string;
    destroyed: boolean;
    remaining: number;
  } | null>(null);
  const [nowMs, setNowMs] = useState(Date.now());
  const [imgFailed, setImgFailed] = useState(false);

  async function loadShareInfo() {
    setLoading(true);
    setError(null);
    try {
      const data = await api.getPublicShare(shareToken);
      setInfo(data);
    } catch (err) {
      setInfo({
        status: 'not_found',
        message: err instanceof ApiError ? err.message : 'Unable to verify this sharing link.',
      });
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadShareInfo();
  }, [shareToken]);

  useEffect(() => {
    const timer = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);

  async function handleDownload(e: FormEvent) {
    e.preventDefault();
    if (!password.trim()) {
      setError('Enter the receiver password provided by the sender.');
      return;
    }
    setVerifying(true);
    setError(null);
    try {
      const result = await api.verifyAndDownload(shareToken, password);
      const url = URL.createObjectURL(result.blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = result.fileName;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);

      setDownloadResult({
        fileName: result.fileName,
        sha256Prefix: result.sha256Prefix,
        destroyed: result.destroyed,
        remaining: result.remaining,
      });
      setPassword('');
      // Refresh share status to reflect incremented count or self-destruction
      void loadShareInfo();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to verify password or decrypt file.');
    } finally {
      setVerifying(false);
    }
  }

  const countdownText =
    info?.status === 'active' && info.expiresAt ? formatCountdown(info.expiresAt, nowMs) : null;
  const expiredLive = countdownText === 'Expired';

  return (
    <div className="vault-bg min-h-screen flex flex-col">
      <header className="w-full max-w-6xl mx-auto px-6 py-5 flex items-center justify-between gap-4">
        <BrandMark />
        <button
          type="button"
          onClick={onBackToApp}
          className="inline-flex items-center gap-2 text-xs font-medium text-slate-300 hover:text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          {hasSession ? 'Back to dashboard' : 'Sign in to SecretShare'}
        </button>
      </header>

      <main className="flex-1 flex items-center justify-center p-4 sm:p-6 pb-14">
        <div className="w-full max-w-4xl grid grid-cols-1 md:grid-cols-12 rounded-2xl overflow-hidden glass-panel items-stretch">
          {/* Left Visual Column */}
          <div className="md:col-span-5 relative bg-[#070b18] flex flex-col justify-between p-7 overflow-hidden min-h-[220px]">
            {!imgFailed ? (
              <img
                src={CUBE_VISUAL}
                alt="Encrypted smoked glass cryptographic cube"
                referrerPolicy="no-referrer"
                onError={() => setImgFailed(true)}
                className="absolute inset-0 h-full w-full object-cover object-center opacity-80"
              />
            ) : (
              <div className="absolute inset-0 bg-gradient-to-br from-blue-950 via-[#0a1024] to-violet-950" />
            )}
            <div className="absolute inset-0 bg-gradient-to-t from-[#060913] via-[#060913]/45 to-[#060913]/20" />
            <div className="relative z-10 text-xs font-medium text-blue-300">
              Secure Transfer
            </div>
            <div className="relative z-10 space-y-2 pt-16">
              <div className="font-[family-name:var(--font-mono)] text-xs text-slate-300">
                AES-256-GCM · SHA-256 verified
              </div>
              <p className="text-xs leading-relaxed text-slate-400">
                Access is checked server-side against expiration time, download cap, and sender
                password before decryption occurs.
              </p>
            </div>
          </div>

          {/* Right Action Column */}
          <div className="md:col-span-7 p-7 sm:p-9 bg-[#0a1020]/90 flex flex-col justify-center">
            {loading ? (
              <div className="space-y-4 animate-pulse">
                <div className="h-5 w-40 rounded bg-white/10" />
                <div className="h-8 w-3/4 rounded bg-white/10" />
                <div className="h-20 w-full rounded bg-white/5" />
                <div className="h-11 w-full rounded bg-white/10" />
              </div>
            ) : downloadResult ? (
              <div className="space-y-5">
                <div className="flex items-center gap-3">
                  <div className="h-10 w-10 rounded-full bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center">
                    <CheckCircle2 className="h-5 w-5 text-emerald-400" aria-hidden="true" />
                  </div>
                  <div>
                    <h1 className="text-xl font-semibold text-white">File decrypted & downloaded</h1>
                    <p className="text-xs text-slate-400">
                      Integrity check passed · SHA-256 prefix{' '}
                      <span className="font-[family-name:var(--font-mono)] text-slate-200">
                        {downloadResult.sha256Prefix}…
                      </span>
                    </p>
                  </div>
                </div>

                <div className="rounded-lg border border-white/[0.08] bg-white/[0.03] p-4 space-y-2 text-sm">
                  <div className="flex justify-between gap-4">
                    <span className="text-slate-400">File</span>
                    <span className="text-white font-medium truncate">{downloadResult.fileName}</span>
                  </div>
                  <div className="flex justify-between gap-4">
                    <span className="text-slate-400">Remaining downloads</span>
                    <span className="font-[family-name:var(--font-mono)] tabular-nums text-white">
                      {downloadResult.remaining}
                    </span>
                  </div>
                  <div className="flex justify-between gap-4">
                    <span className="text-slate-400">Payload status</span>
                    <span className={downloadResult.destroyed ? 'text-rose-400 font-medium' : 'text-emerald-400 font-medium'}>
                      {downloadResult.destroyed ? 'Self-destructed & shredded' : 'Still available until expiry'}
                    </span>
                  </div>
                </div>

                {!downloadResult.destroyed && downloadResult.remaining > 0 && (
                  <button
                    type="button"
                    onClick={() => setDownloadResult(null)}
                    className="inline-flex items-center justify-center rounded-lg border border-white/[0.12] px-4 py-2 text-sm font-medium text-slate-200 hover:bg-white/[0.06] transition-colors cursor-pointer"
                  >
                    Download again
                  </button>
                )}
              </div>
            ) : info?.status !== 'active' || expiredLive ? (
              <div className="space-y-4">
                <div className="flex items-center gap-3">
                  <div className="h-11 w-11 rounded-full bg-rose-500/15 border border-rose-500/30 flex items-center justify-center">
                    {info?.status === 'expired' || expiredLive ? (
                      <Clock className="h-5 w-5 text-amber-400" aria-hidden="true" />
                    ) : (
                      <XCircle className="h-5 w-5 text-rose-400" aria-hidden="true" />
                    )}
                  </div>
                  <div>
                    <h1 className="text-xl font-semibold text-white">
                      {info?.status === 'expired' || expiredLive
                        ? 'This link has expired'
                        : info?.status === 'exhausted'
                          ? 'Download limit reached'
                          : info?.status === 'destroyed'
                            ? 'File permanently destroyed'
                            : info?.status === 'revoked'
                              ? 'Link revoked by sender'
                              : 'Link unavailable'}
                    </h1>
                    {info?.label && (
                      <p className="text-xs text-slate-400">{info.label}</p>
                    )}
                  </div>
                </div>

                <p className="text-sm text-slate-300 leading-relaxed">
                  {info?.message ||
                    'Access to this file has been revoked according to its security policy.'}
                </p>

                {info?.expiresAt && (
                  <div className="text-xs text-slate-400 font-[family-name:var(--font-mono)]">
                    Expiration timestamp: {formatDateTime(info.expiresAt)}
                  </div>
                )}

                <button
                  type="button"
                  onClick={onBackToApp}
                  className="mt-2 inline-flex items-center gap-2 rounded-lg border border-white/[0.12] px-4 py-2 text-sm font-medium text-slate-200 hover:bg-white/[0.06] transition-colors cursor-pointer"
                >
                  <ArrowLeft className="h-4 w-4" aria-hidden="true" />
                  Return to SecretShare
                </button>
              </div>
            ) : (
              <form onSubmit={handleDownload} className="space-y-5">
                <div className="space-y-1.5">
                  <div className="flex items-center gap-2 text-xs text-slate-400">
                    <span>{info.label || 'Confidential file'}</span>
                    {info.isSample && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="text-violet-300">Sample</span>
                      </>
                    )}
                  </div>
                  <h1 className="text-xl sm:text-2xl font-semibold text-white break-words">
                    {info.fileName}
                  </h1>
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-400 font-[family-name:var(--font-mono)] tabular-nums">
                    <span>{formatBytes(info.sizeBytes || 0)}</span>
                    <span aria-hidden="true">·</span>
                    <span>{info.algorithm}</span>
                    <span aria-hidden="true">·</span>
                    <span>SHA-256 {info.sha256Prefix}…</span>
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-4 py-3.5 border-y border-white/[0.08]">
                  <div>
                    <div className="text-xs text-slate-400">Time remaining</div>
                    <div className="font-[family-name:var(--font-mono)] tabular-nums text-sm font-medium text-amber-300 mt-0.5">
                      {countdownText}
                    </div>
                  </div>
                  <div>
                    <div className="text-xs text-slate-400">Downloads left</div>
                    <div className="font-[family-name:var(--font-mono)] tabular-nums text-sm font-medium text-white mt-0.5">
                      {info.remainingDownloads} of {info.maxDownloads}
                      {info.oneTime ? ' (one-time)' : ''}
                    </div>
                  </div>
                </div>

                {info.keyAvailable === false && (
                  <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
                    <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
                    <span>
                      Server runtime key rotated after restart. Configure{' '}
                      <span className="font-[family-name:var(--font-mono)]">MASTER_ENCRYPTION_KEY</span>{' '}
                      to persist decryption across restarts.
                    </span>
                  </div>
                )}

                {error && (
                  <div
                    role="alert"
                    className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-200"
                  >
                    {error}
                  </div>
                )}

                <div className="space-y-1.5">
                  <label htmlFor="receiver-password" className="block text-xs font-medium text-slate-300">
                    Receiver password
                  </label>
                  <div className="relative">
                    <Lock className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500" aria-hidden="true" />
                    <input
                      id="receiver-password"
                      type={showPassword ? 'text' : 'password'}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      required
                      placeholder="Enter password shared by the sender"
                      className="w-full rounded-lg border border-white/[0.1] bg-[#060a16] pl-10 pr-11 py-2.5 text-sm text-white placeholder:text-slate-500 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/25"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((prev) => !prev)}
                      aria-label={showPassword ? 'Hide password' : 'Show password'}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1.5 text-slate-400 hover:text-white transition-colors"
                    >
                      {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                </div>

                <button
                  type="submit"
                  disabled={verifying || info.keyAvailable === false}
                  className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-60 disabled:cursor-not-allowed px-5 py-2.5 text-sm font-medium text-white transition-colors glow-accent cursor-pointer"
                >
                  {verifying ? (
                    <>
                      <FileKey2 className="h-4 w-4" aria-hidden="true" />
                      Verifying & decrypting…
                    </>
                  ) : (
                    <>
                      <Download className="h-4 w-4" aria-hidden="true" />
                      Decrypt & download file
                    </>
                  )}
                </button>

                <div className="flex items-center gap-2 text-xs text-slate-500">
                  <ShieldCheck className="h-4 w-4 text-blue-400 shrink-0" aria-hidden="true" />
                  <span>
                    Failed attempts are logged and locked after 5 tries within 5 minutes.
                  </span>
                </div>
              </form>
            )}
          </div>
        </div>
      </main>
    </div>
  );
}
