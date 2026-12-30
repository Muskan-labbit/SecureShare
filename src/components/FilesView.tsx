import { useMemo, useState } from 'react';
import {
  Ban,
  Copy,
  ExternalLink,
  History,
  Link2,
  Search,
  Trash2,
  Upload,
} from 'lucide-react';
import { formatBytes, formatDateTime, formatRelativeTime } from '../lib/format';
import type { ShareLinkView, StoredFileView } from '../types';
import { StatusLabel } from './SharedUI';

interface FilesViewProps {
  files: StoredFileView[];
  links: ShareLinkView[];
  sessionTokensByLinkId: Record<string, { rawToken: string; shareUrl: string }>;
  onCreateLinkForFile: (fileId: string) => void;
  onDeleteFile: (fileId: string, fileName: string) => Promise<void>;
  onRevokeLink: (linkId: string) => Promise<void>;
  onDeleteLink: (linkId: string) => Promise<void>;
  onOpenReceiver: (rawToken: string) => void;
  onCopyText: (text: string, label: string) => void;
  onViewHistory: (query: string) => void;
  onGoToUpload: () => void;
}

export function FilesView({
  files,
  links,
  sessionTokensByLinkId,
  onCreateLinkForFile,
  onDeleteFile,
  onRevokeLink,
  onDeleteLink,
  onOpenReceiver,
  onCopyText,
  onViewHistory,
  onGoToUpload,
}: FilesViewProps) {
  const [tab, setTab] = useState<'files' | 'links'>('files');
  const [query, setQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'active' | 'expired' | 'revoked' | 'destroyed'>('all');
  const [busyId, setBusyId] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  const filteredFiles = useMemo(() => {
    const q = query.trim().toLowerCase();
    return files.filter((f) => {
      if (statusFilter === 'active' && f.status !== 'active') return false;
      if (statusFilter === 'destroyed' && f.status !== 'destroyed') return false;
      if (q && !f.originalName.toLowerCase().includes(q) && !f.sha256Prefix.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [files, query, statusFilter]);

  const filteredLinks = useMemo(() => {
    const q = query.trim().toLowerCase();
    return links.filter((l) => {
      if (statusFilter !== 'all' && l.status !== statusFilter) return false;
      if (
        q &&
        !l.fileName.toLowerCase().includes(q) &&
        !l.label.toLowerCase().includes(q) &&
        !l.tokenPrefix.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [links, query, statusFilter]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight text-white">My shared files</h1>
          <p className="text-sm text-slate-400">
            Manage AES-256-GCM encrypted uploads, revoke active links immediately, or shred files
            permanently.
          </p>
        </div>
        <button
          type="button"
          onClick={onGoToUpload}
          className="inline-flex items-center gap-2 rounded-lg bg-blue-600 hover:bg-blue-500 px-4 py-2 text-xs font-medium text-white transition-colors cursor-pointer whitespace-nowrap shrink-0 self-start sm:self-auto"
        >
          <Upload className="h-3.5 w-3.5" aria-hidden="true" />
          Upload file
        </button>
      </div>

      {/* Controls Bar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1 p-1 rounded-lg bg-white/[0.04] border border-white/[0.08]">
            <button
              type="button"
              onClick={() => {
                setTab('files');
                setStatusFilter('all');
              }}
              className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                tab === 'files' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              Encrypted files ({files.length})
            </button>
            <button
              type="button"
              onClick={() => {
                setTab('links');
                setStatusFilter('all');
              }}
              className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                tab === 'links' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              Sharing links ({links.length})
            </button>
          </div>

          <div className="flex items-center gap-1 p-1 rounded-lg bg-white/[0.03] border border-white/[0.06]">
            {(tab === 'files'
              ? (['all', 'active', 'destroyed'] as const)
              : (['all', 'active', 'expired', 'revoked'] as const)
            ).map((s) => (
              <button
                key={s}
                type="button"
                onClick={() => setStatusFilter(s)}
                className={`px-2.5 py-1 text-xs font-medium rounded-md capitalize transition-colors cursor-pointer whitespace-nowrap ${
                  statusFilter === s
                    ? 'bg-white/[0.12] text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {s}
              </button>
            ))}
          </div>
        </div>

        <div className="relative w-full lg:w-72">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500" aria-hidden="true" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={tab === 'files' ? 'Search files or SHA-256…' : 'Search links or labels…'}
            className="w-full rounded-lg border border-white/[0.08] bg-[#0a1020] pl-9 pr-3 py-2 text-xs text-white placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
          />
        </div>
      </div>

      {/* Table Container */}
      <div className="glass-panel rounded-xl overflow-hidden">
        {tab === 'files' ? (
          filteredFiles.length === 0 ? (
            <div className="p-10 text-center text-sm text-slate-400">
              No files match the current filter.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-white/[0.08] text-xs font-medium text-slate-400">
                    <th className="py-3 px-5">File</th>
                    <th className="py-3 px-4">Status</th>
                    <th className="py-3 px-4 text-right">Size</th>
                    <th className="py-3 px-4">Uploaded</th>
                    <th className="py-3 px-4">Retention</th>
                    <th className="py-3 px-4 text-right">Links / DL</th>
                    <th className="py-3 px-5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06] text-sm">
                  {filteredFiles.map((file) => {
                    const isConfirming = confirmDeleteId === file.id;
                    return (
                      <tr key={file.id} className="hover:bg-white/[0.025] transition-colors">
                        <td className="py-3.5 px-5 max-w-[280px]">
                          <div className="font-medium text-slate-100 truncate">{file.originalName}</div>
                          <div className="text-xs text-slate-500 font-[family-name:var(--font-mono)] mt-0.5">
                            {file.algorithm} · {file.sha256Prefix}…
                            {file.isSample ? ' · Sample' : ''}
                          </div>
                        </td>
                        <td className="py-3.5 px-4">
                          <StatusLabel status={file.status} />
                          {file.status === 'active' && !file.keyAvailable && (
                            <div className="text-[11px] text-amber-400 mt-0.5">Key rotated</div>
                          )}
                        </td>
                        <td className="py-3.5 px-4 text-right font-[family-name:var(--font-mono)] tabular-nums text-xs text-slate-300 whitespace-nowrap">
                          {formatBytes(file.sizeBytes)}
                        </td>
                        <td className="py-3.5 px-4 font-[family-name:var(--font-mono)] tabular-nums text-xs text-slate-400 whitespace-nowrap">
                          {formatDateTime(file.uploadedAt)}
                        </td>
                        <td className="py-3.5 px-4 font-[family-name:var(--font-mono)] tabular-nums text-xs text-slate-400 whitespace-nowrap">
                          {file.status === 'destroyed'
                            ? file.destroyReason || 'Shredded'
                            : file.retentionExpiresAt
                              ? formatRelativeTime(file.retentionExpiresAt)
                              : '—'}
                        </td>
                        <td className="py-3.5 px-4 text-right font-[family-name:var(--font-mono)] tabular-nums text-xs text-slate-300 whitespace-nowrap">
                          {file.activeLinkCount} active / {file.totalDownloads} dl
                        </td>
                        <td className="py-3.5 px-5 text-right whitespace-nowrap">
                          <div className="inline-flex items-center justify-end gap-1.5">
                            {file.status === 'active' && file.keyAvailable && (
                              <button
                                type="button"
                                onClick={() => onCreateLinkForFile(file.id)}
                                title="Generate secure link"
                                className="inline-flex items-center gap-1 rounded-md border border-white/[0.1] hover:border-blue-400/40 hover:bg-blue-500/15 px-2.5 py-1.5 text-xs text-slate-200 transition-colors cursor-pointer"
                              >
                                <Link2 className="h-3.5 w-3.5" aria-hidden="true" />
                                Share
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => onViewHistory(file.originalName)}
                              title="View history"
                              className="p-1.5 rounded-md border border-white/[0.08] text-slate-400 hover:text-white hover:bg-white/[0.06] transition-colors cursor-pointer"
                            >
                              <History className="h-3.5 w-3.5" />
                            </button>
                            {file.status === 'active' && (
                              isConfirming ? (
                                <button
                                  type="button"
                                  disabled={busyId === file.id}
                                  onClick={async () => {
                                    setBusyId(file.id);
                                    try {
                                      await onDeleteFile(file.id, file.originalName);
                                    } finally {
                                      setBusyId(null);
                                      setConfirmDeleteId(null);
                                    }
                                  }}
                                  className="rounded-md bg-rose-600 hover:bg-rose-500 px-2.5 py-1.5 text-xs font-medium text-white cursor-pointer"
                                >
                                  Confirm shred
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  onClick={() => setConfirmDeleteId(file.id)}
                                  title="Delete and shred file"
                                  className="p-1.5 rounded-md border border-white/[0.08] text-rose-400 hover:bg-rose-500/15 hover:border-rose-500/30 transition-colors cursor-pointer"
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                </button>
                              )
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )
        ) : filteredLinks.length === 0 ? (
          <div className="p-10 text-center text-sm text-slate-400">
            No sharing links match the current filter.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-white/[0.08] text-xs font-medium text-slate-400">
                  <th className="py-3 px-5">Label & file</th>
                  <th className="py-3 px-4">Token</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4">Expires</th>
                  <th className="py-3 px-4 text-right">Downloads</th>
                  <th className="py-3 px-4 text-right">Failed</th>
                  <th className="py-3 px-5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06] text-sm">
                {filteredLinks.map((lnk) => {
                  const cached = sessionTokensByLinkId[lnk.id];
                  return (
                    <tr key={lnk.id} className="hover:bg-white/[0.025] transition-colors">
                      <td className="py-3.5 px-5 max-w-[260px]">
                        <div className="font-medium text-slate-100 truncate">{lnk.label}</div>
                        <div className="text-xs text-slate-500 truncate mt-0.5">
                          {lnk.fileName}
                          {lnk.oneTime ? ' · One-time' : ''}
                          {lnk.isSample ? ' · Sample' : ''}
                        </div>
                      </td>
                      <td className="py-3.5 px-4 font-[family-name:var(--font-mono)] text-xs text-slate-400 whitespace-nowrap">
                        {lnk.tokenPrefix}…
                      </td>
                      <td className="py-3.5 px-4">
                        <StatusLabel status={lnk.status} />
                      </td>
                      <td className="py-3.5 px-4 font-[family-name:var(--font-mono)] tabular-nums text-xs text-slate-400 whitespace-nowrap">
                        {lnk.status === 'active'
                          ? formatRelativeTime(lnk.expiresAt)
                          : formatDateTime(lnk.expiresAt)}
                      </td>
                      <td className="py-3.5 px-4 text-right font-[family-name:var(--font-mono)] tabular-nums text-xs text-slate-300 whitespace-nowrap">
                        {lnk.downloadCount} / {lnk.maxDownloads}
                      </td>
                      <td className="py-3.5 px-4 text-right font-[family-name:var(--font-mono)] tabular-nums text-xs whitespace-nowrap">
                        <span className={lnk.failedAttempts > 0 ? 'text-amber-400' : 'text-slate-500'}>
                          {lnk.failedAttempts}
                        </span>
                      </td>
                      <td className="py-3.5 px-5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center justify-end gap-1.5">
                          {cached && lnk.status === 'active' && (
                            <>
                              <button
                                type="button"
                                onClick={() => onCopyText(cached.shareUrl, 'Sharing link')}
                                title="Copy link"
                                className="p-1.5 rounded-md border border-white/[0.08] text-slate-300 hover:text-white hover:bg-white/[0.06] cursor-pointer"
                              >
                                <Copy className="h-3.5 w-3.5" />
                              </button>
                              <button
                                type="button"
                                onClick={() => onOpenReceiver(cached.rawToken)}
                                title="Open receiver page"
                                className="p-1.5 rounded-md border border-white/[0.08] text-blue-300 hover:bg-blue-500/15 cursor-pointer"
                              >
                                <ExternalLink className="h-3.5 w-3.5" />
                              </button>
                            </>
                          )}
                          {lnk.status === 'active' && (
                            <button
                              type="button"
                              disabled={busyId === lnk.id}
                              onClick={async () => {
                                setBusyId(lnk.id);
                                try {
                                  await onRevokeLink(lnk.id);
                                } finally {
                                  setBusyId(null);
                                }
                              }}
                              className="inline-flex items-center gap-1 rounded-md border border-amber-500/30 text-amber-300 hover:bg-amber-500/15 px-2.5 py-1.5 text-xs cursor-pointer"
                            >
                              <Ban className="h-3.5 w-3.5" aria-hidden="true" />
                              Revoke
                            </button>
                          )}
                          <button
                            type="button"
                            disabled={busyId === lnk.id}
                            onClick={async () => {
                              setBusyId(lnk.id);
                              try {
                                await onDeleteLink(lnk.id);
                              } finally {
                                setBusyId(null);
                              }
                            }}
                            title="Delete link record"
                            className="p-1.5 rounded-md border border-white/[0.08] text-slate-400 hover:text-rose-400 hover:border-rose-500/30 cursor-pointer"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
