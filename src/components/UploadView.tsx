import { useRef, useState, type DragEvent, type FormEvent } from 'react';
import { CheckCircle2, FileUp, Link2, Lock, ShieldCheck, X } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { ALLOWED_EXTENSIONS_LABEL, formatBytes, formatDateTime } from '../lib/format';
import type { SecuritySettings, StoredFileView } from '../types';

interface UploadViewProps {
  token: string;
  settings: SecuritySettings;
  onUploaded: (file: StoredFileView) => void;
  onCreateLinkForFile: (fileId: string) => void;
}

const RETENTION_OPTIONS = [
  { label: '1 hour', hours: 1 },
  { label: '24 hours', hours: 24 },
  { label: '3 days', hours: 72 },
  { label: '7 days', hours: 168 },
  { label: '30 days', hours: 720 },
];

export function UploadView({
  token,
  settings,
  onUploaded,
  onCreateLinkForFile,
}: UploadViewProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [retentionHours, setRetentionHours] = useState(settings.retentionHours || 24);
  const [dragging, setDragging] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [progress, setProgress] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [encryptedResult, setEncryptedResult] = useState<StoredFileView | null>(null);

  function pickFile(file: File | undefined | null) {
    setError(null);
    setEncryptedResult(null);
    setProgress(0);
    if (!file) return;
    const maxBytes = settings.maxUploadSizeMb * 1024 * 1024;
    if (file.size === 0) {
      setError('Cannot upload an empty file.');
      return;
    }
    if (file.size > maxBytes) {
      setError(`File exceeds your configured limit of ${settings.maxUploadSizeMb} MB.`);
      return;
    }
    setSelectedFile(file);
  }

  function handleDrop(e: DragEvent<HTMLDivElement>) {
    e.preventDefault();
    setDragging(false);
    pickFile(e.dataTransfer.files?.[0]);
  }

  async function handleEncryptUpload(e: FormEvent) {
    e.preventDefault();
    if (!selectedFile) {
      setError('Select a file first.');
      return;
    }
    setUploading(true);
    setError(null);
    setProgress(5);
    try {
      const res = await api.uploadFileWithProgress(token, selectedFile, retentionHours, (pct) => {
        setProgress(pct);
      });
      setEncryptedResult(res.file);
      setSelectedFile(null);
      onUploaded(res.file);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Encryption upload failed.');
      setProgress(0);
    } finally {
      setUploading(false);
    }
  }

  return (
    <div className="max-w-4xl space-y-6">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight text-white">Secure file upload</h1>
        <p className="text-sm text-slate-400">
          Files are validated on the server and encrypted with AES-256-GCM using a unique per-file
          key before hitting disk.
        </p>
      </div>

      <form onSubmit={handleEncryptUpload} className="glass-panel rounded-xl p-6 sm:p-8 space-y-6">
        {/* Drop Zone */}
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={handleDrop}
          onClick={() => inputRef.current?.click()}
          role="button"
          tabIndex={0}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault();
              inputRef.current?.click();
            }
          }}
          className={`rounded-xl border border-dashed p-10 text-center transition-colors cursor-pointer ${
            dragging
              ? 'border-blue-400 bg-blue-500/10'
              : 'border-white/[0.16] bg-[#060a16]/60 hover:border-blue-400/50 hover:bg-blue-500/[0.04]'
          }`}
        >
          <input
            ref={inputRef}
            type="file"
            className="hidden"
            onChange={(e) => {
              pickFile(e.target.files?.[0]);
              e.target.value = '';
            }}
          />
          <div className="mx-auto mb-3 h-12 w-12 rounded-xl bg-blue-500/15 border border-blue-500/25 flex items-center justify-center">
            <FileUp className="h-6 w-6 text-blue-400" aria-hidden="true" />
          </div>
          <p className="text-sm font-medium text-white">
            Drop a confidential file here, or click to browse
          </p>
          <p className="text-xs text-slate-400 mt-1.5">
            Allowed: {ALLOWED_EXTENSIONS_LABEL} · Max {settings.maxUploadSizeMb} MB
          </p>
        </div>

        {/* Selected File Summary */}
        {selectedFile && (
          <div className="rounded-lg border border-white/[0.08] bg-white/[0.03] px-4 py-3.5 flex items-center justify-between gap-4">
            <div className="min-w-0 space-y-0.5">
              <div className="text-sm font-medium text-white truncate">{selectedFile.name}</div>
              <div className="text-xs text-slate-400 font-[family-name:var(--font-mono)] tabular-nums">
                {formatBytes(selectedFile.size)} · {selectedFile.type || 'binary/detected on server'}
              </div>
            </div>
            <button
              type="button"
              onClick={() => {
                setSelectedFile(null);
                setProgress(0);
              }}
              aria-label="Remove selected file"
              className="p-1.5 text-slate-400 hover:text-white transition-colors cursor-pointer"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        )}

        {/* Retention Policy */}
        <div className="space-y-2.5">
          <label className="block text-xs font-medium text-slate-300">
            Retention period (auto-shred encrypted payload after)
          </label>
          <div className="flex flex-wrap gap-2">
            {RETENTION_OPTIONS.map((opt) => (
              <button
                key={opt.hours}
                type="button"
                onClick={() => setRetentionHours(opt.hours)}
                className={`px-3.5 py-1.5 text-xs font-medium rounded-lg border transition-colors cursor-pointer whitespace-nowrap ${
                  retentionHours === opt.hours
                    ? 'bg-blue-600/25 border-blue-500/50 text-blue-100'
                    : 'bg-white/[0.02] border-white/[0.08] text-slate-400 hover:text-white'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>

        {/* Upload Progress */}
        {(uploading || progress > 0) && (
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="text-slate-300">
                {progress < 100
                  ? 'Uploading & encrypting with AES-256-GCM…'
                  : 'Encrypted and verified'}
              </span>
              <span className="font-[family-name:var(--font-mono)] tabular-nums text-blue-300">
                {progress}%
              </span>
            </div>
            <div className="h-2 rounded-full bg-white/[0.08] overflow-hidden">
              <div
                className="h-full rounded-full bg-gradient-to-r from-blue-500 to-violet-500 transition-all duration-200"
                style={{ width: `${progress}%` }}
              />
            </div>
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

        <div className="flex flex-wrap items-center justify-between gap-4 pt-2 border-t border-white/[0.06]">
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <ShieldCheck className="h-4 w-4 text-blue-400 shrink-0" aria-hidden="true" />
            <span>Executable files (.exe, .sh, .js, .html, .svg) are blocked automatically.</span>
          </div>
          <button
            type="submit"
            disabled={!selectedFile || uploading}
            className="inline-flex items-center gap-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 disabled:cursor-not-allowed px-5 py-2.5 text-sm font-medium text-white transition-colors glow-accent cursor-pointer whitespace-nowrap"
          >
            <Lock className="h-4 w-4" aria-hidden="true" />
            {uploading ? 'Encrypting file…' : 'Encrypt & upload file'}
          </button>
        </div>
      </form>

      {/* Post-Encryption Verification Card */}
      {encryptedResult && (
        <div className="glass-panel rounded-xl p-6 space-y-4 border-emerald-500/25">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <div className="h-10 w-10 rounded-full bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center shrink-0">
                <CheckCircle2 className="h-5 w-5 text-emerald-400" aria-hidden="true" />
              </div>
              <div>
                <h2 className="text-base font-semibold text-white">File encrypted and stored</h2>
                <p className="text-xs text-slate-400">{encryptedResult.originalName}</p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => onCreateLinkForFile(encryptedResult.id)}
              className="inline-flex items-center gap-2 rounded-lg bg-blue-600 hover:bg-blue-500 px-4 py-2 text-xs font-medium text-white transition-colors cursor-pointer whitespace-nowrap"
            >
              <Link2 className="h-4 w-4" aria-hidden="true" />
              Generate secure link
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 pt-3 border-t border-white/[0.06] text-xs">
            <div>
              <div className="text-slate-500">Algorithm</div>
              <div className="font-[family-name:var(--font-mono)] text-slate-200 mt-0.5">
                {encryptedResult.algorithm}
              </div>
            </div>
            <div>
              <div className="text-slate-500">Plaintext / Ciphertext</div>
              <div className="font-[family-name:var(--font-mono)] tabular-nums text-slate-200 mt-0.5">
                {formatBytes(encryptedResult.sizeBytes)} / {formatBytes(encryptedResult.ciphertextSizeBytes)}
              </div>
            </div>
            <div>
              <div className="text-slate-500">SHA-256 fingerprint</div>
              <div className="font-[family-name:var(--font-mono)] text-slate-200 mt-0.5">
                {encryptedResult.sha256Prefix}…
              </div>
            </div>
            <div>
              <div className="text-slate-500">Auto-shred scheduled</div>
              <div className="font-[family-name:var(--font-mono)] text-amber-300 mt-0.5">
                {formatDateTime(encryptedResult.retentionExpiresAt)}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
