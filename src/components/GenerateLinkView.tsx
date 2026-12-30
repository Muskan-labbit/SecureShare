import { useEffect, useState, type FormEvent } from 'react';
import { Check, Copy, ExternalLink, KeyRound, Link2, RefreshCw } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { formatBytes, formatDateTime, generateStrongPassword } from '../lib/format';
import type { CreatedLinkResult, SecuritySettings, StoredFileView } from '../types';
import { PasswordStrengthMeter } from './SharedUI';

interface GenerateLinkViewProps {
  token: string;
  files: StoredFileView[];
  preselectedFileId: string | null;
  settings: SecuritySettings;
  onLinkCreated: (res: CreatedLinkResult) => void;
  onOpenReceiver: (rawToken: string) => void;
  onCopyText: (text: string, label: string) => void;
  onGoToUpload: () => void;
}

const EXPIRY_PRESETS = [
  { label: '5 minutes', minutes: 5 },
  { label: '1 hour', minutes: 60 },
  { label: '24 hours', minutes: 1440 },
  { label: 'Custom', minutes: -1 },
];

export function GenerateLinkView({
  token,
  files,
  preselectedFileId,
  settings,
  onLinkCreated,
  onOpenReceiver,
  onCopyText,
  onGoToUpload,
}: GenerateLinkViewProps) {
  const activeFiles = files.filter((f) => f.status === 'active' && f.keyAvailable);
  const [fileId, setFileId] = useState(preselectedFileId || activeFiles[0]?.id || '');
  const [label, setLabel] = useState('');
  const [preset, setPreset] = useState<number>(settings.defaultExpiryMinutes || 60);
  const [customMinutes, setCustomMinutes] = useState(180);
  const [oneTime, setOneTime] = useState(settings.defaultMaxDownloads === 1);
  const [maxDownloads, setMaxDownloads] = useState(settings.defaultMaxDownloads || 1);
  const [selfDestruct, setSelfDestruct] = useState(settings.autoDeleteAfterExhaust);
  const [password, setPassword] = useState(() => generateStrongPassword(14));
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [created, setCreated] = useState<CreatedLinkResult | null>(null);
  const [copiedUrl, setCopiedUrl] = useState(false);

  useEffect(() => {
    if (preselectedFileId && activeFiles.some((f) => f.id === preselectedFileId)) {
      setFileId(preselectedFileId);
    } else if (!activeFiles.some((f) => f.id === fileId) && activeFiles[0]) {
      setFileId(activeFiles[0].id);
    }
  }, [preselectedFileId, files]);

  useEffect(() => {
    const selected = activeFiles.find((f) => f.id === fileId);
    if (selected && !label) {
      setLabel(`Share: ${selected.originalName}`);
    }
  }, [fileId]);

  const effectiveMinutes = preset === -1 ? Math.max(1, Math.min(43200, customMinutes)) : preset;

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (!fileId) {
      setError('Select an active encrypted file first.');
      return;
    }
    const minPw = settings.requireStrongReceiverPassword ? 8 : 6;
    if (password.length < minPw) {
      setError(`Receiver password must be at least ${minPw} characters.`);
      return;
    }

    setCreating(true);
    try {
      const result = await api.createLink(token, {
        fileId,
        label: label.trim() || 'Confidential transfer',
        expiresInMinutes: effectiveMinutes,
        maxDownloads: oneTime ? 1 : Math.max(1, Math.min(500, maxDownloads)),
        oneTime,
        selfDestructOnExhaust: selfDestruct,
        password,
      });
      setCreated(result);
      setCopiedUrl(false);
      onLinkCreated(result);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to generate sharing link.');
    } finally {
      setCreating(false);
    }
  }

  function handleCopyLink() {
    if (!created) return;
    onCopyText(created.shareUrl, 'Sharing link');
    setCopiedUrl(true);
    setTimeout(() => setCopiedUrl(false), 2000);
  }

  return (
    <div className="max-w-4xl space-y-6">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight text-white">Generate secure link</h1>
        <p className="text-sm text-slate-400">
          Create a random 192-bit sharing token with server-enforced expiration, download caps, and
          password verification.
        </p>
      </div>

      {activeFiles.length === 0 ? (
        <div className="glass-panel rounded-xl p-8 text-center space-y-4">
          <p className="text-sm text-slate-300">
            No active encrypted files are available to share right now.
          </p>
          <button
            type="button"
            onClick={onGoToUpload}
            className="inline-flex items-center gap-2 rounded-lg bg-blue-600 hover:bg-blue-500 px-5 py-2.5 text-sm font-medium text-white transition-colors cursor-pointer"
          >
            Upload a file first
          </button>
        </div>
      ) : (
        <form onSubmit={handleSubmit} className="glass-panel rounded-xl p-6 sm:p-8 space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
            <div className="space-y-1.5">
              <label htmlFor="link-file" className="block text-xs font-medium text-slate-300">
                Encrypted file
              </label>
              <select
                id="link-file"
                value={fileId}
                onChange={(e) => {
                  setFileId(e.target.value);
                  const found = activeFiles.find((f) => f.id === e.target.value);
                  if (found) setLabel(`Share: ${found.originalName}`);
                }}
                className="w-full rounded-lg border border-white/[0.1] bg-[#060a16] px-3.5 py-2.5 text-sm text-white focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/25"
              >
                {activeFiles.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.originalName} ({formatBytes(f.sizeBytes)})
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="link-label" className="block text-xs font-medium text-slate-300">
                Link label (internal reference)
              </label>
              <input
                id="link-label"
                type="text"
                required
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="e.g., Legal Counsel Review"
                className="w-full rounded-lg border border-white/[0.1] bg-[#060a16] px-3.5 py-2.5 text-sm text-white placeholder:text-slate-500 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/25"
              />
            </div>
          </div>

          {/* Expiration Presets */}
          <div className="space-y-2.5">
            <label className="block text-xs font-medium text-slate-300">Link expiration</label>
            <div className="flex flex-wrap gap-2">
              {EXPIRY_PRESETS.map((opt) => (
                <button
                  key={opt.label}
                  type="button"
                  onClick={() => setPreset(opt.minutes)}
                  className={`px-4 py-2 text-xs font-medium rounded-lg border transition-colors cursor-pointer whitespace-nowrap ${
                    preset === opt.minutes
                      ? 'bg-blue-600/25 border-blue-500/50 text-blue-100'
                      : 'bg-white/[0.02] border-white/[0.08] text-slate-400 hover:text-white'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
            {preset === -1 && (
              <div className="flex items-center gap-3 pt-1">
                <input
                  type="number"
                  min={1}
                  max={43200}
                  value={customMinutes}
                  onChange={(e) => setCustomMinutes(Number(e.target.value))}
                  className="w-32 rounded-lg border border-white/[0.1] bg-[#060a16] px-3 py-2 text-sm font-[family-name:var(--font-mono)] tabular-nums text-white focus:border-blue-500 focus:outline-none"
                />
                <span className="text-xs text-slate-400">minutes (max 30 days / 43,200 min)</span>
              </div>
            )}
          </div>

          {/* Download Limits & Self-Destruct */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-5 pt-2 border-t border-white/[0.06]">
            <div className="space-y-3">
              <label className="flex items-start gap-3 cursor-pointer">
                <input
                  type="checkbox"
                  checked={oneTime}
                  onChange={(e) => {
                    setOneTime(e.target.checked);
                    if (e.target.checked) setMaxDownloads(1);
                  }}
                  className="mt-0.5 h-4 w-4 rounded border-white/20 bg-[#060a16] text-blue-600 focus:ring-blue-500"
                />
                <div>
                  <div className="text-sm font-medium text-slate-200">One-time download</div>
                  <p className="text-xs text-slate-400">Automatically deactivate after the first download.</p>
                </div>
              </label>

              {!oneTime && (
                <div className="flex items-center gap-3 pl-7">
                  <label htmlFor="max-dl" className="text-xs text-slate-400">
                    Maximum downloads
                  </label>
                  <input
                    id="max-dl"
                    type="number"
                    min={1}
                    max={500}
                    value={maxDownloads}
                    onChange={(e) => setMaxDownloads(Number(e.target.value))}
                    className="w-24 rounded-lg border border-white/[0.1] bg-[#060a16] px-3 py-1.5 text-sm font-[family-name:var(--font-mono)] tabular-nums text-white focus:border-blue-500 focus:outline-none"
                  />
                </div>
              )}
            </div>

            <div>
              <label className="flex items-start gap-3 cursor-pointer">
                <input
                  type="checkbox"
                  checked={selfDestruct}
                  onChange={(e) => setSelfDestruct(e.target.checked)}
                  className="mt-0.5 h-4 w-4 rounded border-white/20 bg-[#060a16] text-blue-600 focus:ring-blue-500"
                />
                <div>
                  <div className="text-sm font-medium text-slate-200">Self-destruct encrypted file</div>
                  <p className="text-xs text-slate-400">
                    Overwrite and delete the encrypted file immediately once download limit is reached.
                  </p>
                </div>
              </label>
            </div>
          </div>

          {/* Receiver Password */}
          <div className="space-y-2 pt-2 border-t border-white/[0.06]">
            <div className="flex items-center justify-between gap-2">
              <label htmlFor="link-pw" className="block text-xs font-medium text-slate-300">
                Receiver password (required before downloading)
              </label>
              <button
                type="button"
                onClick={() => setPassword(generateStrongPassword(16))}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-300 hover:text-blue-200 cursor-pointer"
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                Regenerate
              </button>
            </div>
            <div className="relative">
              <KeyRound className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500" aria-hidden="true" />
              <input
                id="link-pw"
                type="text"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full rounded-lg border border-white/[0.1] bg-[#060a16] pl-10 pr-24 py-2.5 text-sm font-[family-name:var(--font-mono)] text-white focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/25"
              />
              <button
                type="button"
                onClick={() => onCopyText(password, 'Receiver password')}
                className="absolute right-2 top-1/2 -translate-y-1/2 rounded-md border border-white/[0.1] bg-white/[0.05] hover:bg-white/[0.1] px-2.5 py-1 text-xs text-slate-200 cursor-pointer"
              >
                Copy
              </button>
            </div>
            <PasswordStrengthMeter password={password} showChecks={false} />
          </div>

          {error && (
            <div
              role="alert"
              className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-200"
            >
              {error}
            </div>
          )}

          <div className="flex justify-end pt-2 border-t border-white/[0.06]">
            <button
              type="submit"
              disabled={creating}
              className="inline-flex items-center gap-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-60 px-5 py-2.5 text-sm font-medium text-white transition-colors glow-accent cursor-pointer whitespace-nowrap"
            >
              <Link2 className="h-4 w-4" aria-hidden="true" />
              {creating ? 'Generating token…' : 'Generate secure link'}
            </button>
          </div>
        </form>
      )}

      {/* Created Link Result */}
      {created && (
        <div className="glass-panel rounded-xl p-6 space-y-4 border-blue-500/30">
          <div className="space-y-1">
            <h2 className="text-base font-semibold text-white">Temporary link generated</h2>
            <p className="text-xs text-slate-400">
              For security, only a SHA-256 digest of this token is stored on the server. Save the
              link and password now—it will not be displayed again.
            </p>
          </div>

          <div className="flex flex-col sm:flex-row gap-2.5">
            <input
              type="text"
              readOnly
              value={created.shareUrl}
              className="flex-1 rounded-lg border border-white/[0.1] bg-[#060a16] px-3.5 py-2.5 text-xs font-[family-name:var(--font-mono)] text-blue-200"
            />
            <button
              type="button"
              onClick={handleCopyLink}
              className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 px-4 py-2.5 text-xs font-medium text-white transition-colors cursor-pointer whitespace-nowrap"
            >
              {copiedUrl ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
              {copiedUrl ? 'Copied' : 'Copy link'}
            </button>
            <button
              type="button"
              onClick={() => onOpenReceiver(created.rawToken)}
              className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-white/[0.14] hover:bg-white/[0.06] px-4 py-2.5 text-xs font-medium text-slate-100 transition-colors cursor-pointer whitespace-nowrap"
            >
              <ExternalLink className="h-4 w-4" aria-hidden="true" />
              Open receiver view
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-400 font-[family-name:var(--font-mono)] tabular-nums">
            <span>Expires {formatDateTime(created.link.expiresAt)}</span>
            <span aria-hidden="true">·</span>
            <span>
              {created.link.oneTime
                ? 'One-time download'
                : `Max ${created.link.maxDownloads} downloads`}
            </span>
            <span aria-hidden="true">·</span>
            <span>{created.link.selfDestructOnExhaust ? 'Auto-shred enabled' : 'Keep after limit'}</span>
          </div>
        </div>
      )}
    </div>
  );
}
