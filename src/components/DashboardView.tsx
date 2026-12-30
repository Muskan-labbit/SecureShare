import { useMemo } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  ArrowRight,
  Clock,
  ExternalLink,
  Link2,
  ShieldAlert,
  Upload,
} from 'lucide-react';
import type { SampleTokenHint } from '../lib/api';
import { formatBytes, formatRelativeTime } from '../lib/format';
import type { DashboardData, PageId } from '../types';
import { StatusLabel } from './SharedUI';

interface DashboardViewProps {
  data: DashboardData | null;
  loading: boolean;
  onNavigate: (page: PageId) => void;
  onOpenReceiver: (token: string) => void;
  onSeedSamples: () => void;
  sampleHints: SampleTokenHint[];
  onCopyText: (text: string, label: string) => void;
}

export function DashboardView({
  data,
  loading,
  onNavigate,
  onOpenReceiver,
  onSeedSamples,
  sampleHints,
  onCopyText,
}: DashboardViewProps) {
  const storagePercent = useMemo(() => {
    if (!data) return 0;
    return Math.min(100, Math.round((data.metrics.storageUsedBytes / data.metrics.storageQuotaBytes) * 1000) / 10);
  }, [data]);

  if (loading && !data) {
    return (
      <div className="space-y-6 animate-pulse">
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-28 rounded-xl bg-white/[0.04] border border-white/[0.06]" />
          ))}
        </div>
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          <div className="xl:col-span-8 h-72 rounded-xl bg-white/[0.04] border border-white/[0.06]" />
          <div className="xl:col-span-4 h-72 rounded-xl bg-white/[0.04] border border-white/[0.06]" />
        </div>
      </div>
    );
  }

  if (!data) {
    return null;
  }

  const { metrics, activitySeries, storageByType, recentEvents, suspiciousAlerts, expiringSoon } = data;
  const isEmptyVault = metrics.totalFiles === 0;

  return (
    <div className="space-y-6">
      {/* Sample Quick-Test Strip (only immediately after seeding samples on register) */}
      {sampleHints.length > 0 && (
        <div className="glass-panel rounded-xl p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-violet-500/25">
          <div className="space-y-1">
            <h2 className="text-sm font-semibold text-white">Sample demonstration links ready to test</h2>
            <p className="text-xs text-slate-300">
              Try the receiver download flow immediately using passphrase{' '}
              <button
                type="button"
                onClick={() => onCopyText(sampleHints[0].passphrase, 'Sample passphrase')}
                className="font-[family-name:var(--font-mono)] text-violet-300 hover:text-violet-200 underline underline-offset-2 cursor-pointer"
              >
                {sampleHints[0].passphrase}
              </button>
              . Sample records are labeled and can be deleted anytime.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {sampleHints.map((hint) => (
              <button
                key={hint.token}
                type="button"
                onClick={() => onOpenReceiver(hint.token)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-violet-600/25 hover:bg-violet-600/40 border border-violet-400/30 px-3 py-1.5 text-xs font-medium text-violet-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <span>Open {hint.fileName.split('.')[0]}</span>
                <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Primary KPI Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="glass-panel glass-panel-hover rounded-xl p-5 flex flex-col justify-between gap-3">
          <span className="text-xs font-medium text-slate-400">Total files uploaded</span>
          <div className="flex items-baseline justify-between gap-2">
            <span className="font-[family-name:var(--font-display)] text-3xl font-semibold tabular-nums text-white">
              {metrics.totalFiles}
            </span>
            <span className="text-xs text-slate-400 tabular-nums">
              {metrics.activeFiles} active · {metrics.destroyedFiles} shredded
            </span>
          </div>
        </div>

        <div className="glass-panel glass-panel-hover rounded-xl p-5 flex flex-col justify-between gap-3">
          <span className="text-xs font-medium text-slate-400">Active sharing links</span>
          <div className="flex items-baseline justify-between gap-2">
            <span className="font-[family-name:var(--font-display)] text-3xl font-semibold tabular-nums text-blue-400">
              {metrics.activeLinks}
            </span>
            <span className="text-xs text-slate-400 tabular-nums">
              {expiringSoon.length} tracked
            </span>
          </div>
        </div>

        <div className="glass-panel glass-panel-hover rounded-xl p-5 flex flex-col justify-between gap-3">
          <span className="text-xs font-medium text-slate-400">Expired & revoked links</span>
          <div className="flex items-baseline justify-between gap-2">
            <span className="font-[family-name:var(--font-display)] text-3xl font-semibold tabular-nums text-amber-300">
              {metrics.expiredLinks + metrics.revokedLinks}
            </span>
            <span className="text-xs text-slate-400 tabular-nums">
              {metrics.expiredLinks} expired · {metrics.revokedLinks} revoked
            </span>
          </div>
        </div>

        <div className="glass-panel glass-panel-hover rounded-xl p-5 flex flex-col justify-between gap-3">
          <span className="text-xs font-medium text-slate-400">Total downloads</span>
          <div className="flex items-baseline justify-between gap-2">
            <span className="font-[family-name:var(--font-display)] text-3xl font-semibold tabular-nums text-emerald-400">
              {metrics.totalDownloads}
            </span>
            <span className="text-xs text-slate-400 tabular-nums">
              {metrics.failedAttempts24h} blocked (24h)
            </span>
          </div>
        </div>
      </div>

      {/* Empty State CTA */}
      {isEmptyVault && (
        <div className="glass-panel rounded-xl p-8 flex flex-col md:flex-row items-start md:items-center justify-between gap-6">
          <div className="space-y-2 max-w-xl">
            <h2 className="text-lg font-semibold text-white">Your encrypted vault is empty</h2>
            <p className="text-sm text-slate-400 leading-relaxed">
              Upload your first confidential document to encrypt it with AES-256-GCM and generate a
              self-destructing sharing link, or load 3 sample files for demonstration.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={onSeedSamples}
              className="rounded-lg border border-white/[0.12] hover:bg-white/[0.06] px-4 py-2 text-sm font-medium text-slate-200 transition-colors cursor-pointer whitespace-nowrap"
            >
              Load sample pack
            </button>
            <button
              type="button"
              onClick={() => onNavigate('upload')}
              className="inline-flex items-center gap-2 rounded-lg bg-blue-600 hover:bg-blue-500 px-4 py-2 text-sm font-medium text-white transition-colors glow-accent cursor-pointer whitespace-nowrap"
            >
              <Upload className="h-4 w-4" aria-hidden="true" />
              Upload first file
            </button>
          </div>
        </div>
      )}

      {/* Charts & Storage Row */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
        <div className="xl:col-span-8 glass-panel rounded-xl p-6 flex flex-col justify-between gap-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-white">Access & threat activity (7 days)</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Authorized downloads compared with blocked or failed access attempts
              </p>
            </div>
            <div className="flex items-center gap-4 text-xs text-slate-400">
              <span className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-blue-500" aria-hidden="true" />
                Downloads
              </span>
              <span className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-violet-500" aria-hidden="true" />
                Uploads
              </span>
              <span className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-rose-500" aria-hidden="true" />
                Blocked
              </span>
            </div>
          </div>

          <div className="h-[240px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={activitySeries} margin={{ top: 8, right: 8, left: -24, bottom: 0 }}>
                <defs>
                  <linearGradient id="gradDownloads" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#3B82F6" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#3B82F6" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="gradBlocked" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#F43F5E" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="#F43F5E" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="rgba(255,255,255,0.06)" vertical={false} />
                <XAxis
                  dataKey="label"
                  stroke="#64748b"
                  fontSize={11}
                  tickLine={false}
                  axisLine={false}
                />
                <YAxis
                  stroke="#64748b"
                  fontSize={11}
                  allowDecimals={false}
                  tickLine={false}
                  axisLine={false}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0b1224',
                    borderColor: 'rgba(255,255,255,0.12)',
                    borderRadius: '10px',
                    fontSize: '12px',
                    color: '#e2e8f0',
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="downloads"
                  name="Downloads"
                  stroke="#3B82F6"
                  strokeWidth={2}
                  fill="url(#gradDownloads)"
                />
                <Area
                  type="monotone"
                  dataKey="uploads"
                  name="Uploads"
                  stroke="#8B5CF6"
                  strokeWidth={2}
                  fillOpacity={0}
                />
                <Area
                  type="monotone"
                  dataKey="blocked"
                  name="Blocked / Failed"
                  stroke="#F43F5E"
                  strokeWidth={2}
                  fill="url(#gradBlocked)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="xl:col-span-4 glass-panel rounded-xl p-6 flex flex-col justify-between gap-5">
          <div className="space-y-3">
            <div>
              <h2 className="text-base font-semibold text-white">Encrypted storage usage</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Ciphertext volume held on disk outside public routes
              </p>
            </div>
            <div className="pt-2 space-y-2">
              <div className="flex items-baseline justify-between text-xs tabular-nums">
                <span className="font-[family-name:var(--font-mono)] text-sm font-medium text-white">
                  {formatBytes(metrics.storageUsedBytes)}
                </span>
                <span className="text-slate-400">
                  of {formatBytes(metrics.storageQuotaBytes)} ({storagePercent}%)
                </span>
              </div>
              <div className="h-2 rounded-full bg-white/[0.08] overflow-hidden">
                <div
                  className="h-full rounded-full bg-gradient-to-r from-blue-500 to-violet-500"
                  style={{ width: `${Math.max(metrics.storageUsedBytes > 0 ? 3 : 0, storagePercent)}%` }}
                />
              </div>
            </div>
          </div>

          <div className="h-[140px] w-full">
            {storageByType.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={storageByType.slice(0, 5)} layout="vertical" margin={{ top: 0, right: 10, left: 0, bottom: 0 }}>
                  <XAxis type="number" hide />
                  <YAxis
                    type="category"
                    dataKey="type"
                    width={46}
                    stroke="#94a3b8"
                    fontSize={11}
                    tickLine={false}
                    axisLine={false}
                  />
                  <Tooltip
                    formatter={(val: unknown) => [formatBytes(Number(val) || 0), 'Ciphertext']}
                    contentStyle={{
                      backgroundColor: '#0b1224',
                      borderColor: 'rgba(255,255,255,0.12)',
                      borderRadius: '8px',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="bytes" fill="#6366F1" radius={[0, 4, 4, 0]} barSize={14} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-slate-500 border-t border-white/[0.06]">
                No encrypted payloads stored yet.
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={() => onNavigate('files')}
            className="inline-flex items-center justify-between text-xs font-medium text-blue-300 hover:text-blue-200 pt-3 border-t border-white/[0.06] cursor-pointer"
          >
            <span>Manage encrypted files</span>
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      </div>

      {/* Bottom Split: Suspicious Alerts + Expiring Soon + Recent Activity */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-7 glass-panel rounded-xl p-6 space-y-4">
          <div className="flex items-center justify-between gap-4">
            <h2 className="text-base font-semibold text-white">Recent security activity</h2>
            <button
              type="button"
              onClick={() => onNavigate('history')}
              className="text-xs font-medium text-blue-300 hover:text-blue-200 whitespace-nowrap cursor-pointer"
            >
              View full log
            </button>
          </div>

          {recentEvents.length === 0 ? (
            <p className="text-sm text-slate-500 py-8 text-center">No security events recorded yet.</p>
          ) : (
            <div className="divide-y divide-white/[0.06]">
              {recentEvents.map((ev) => (
                <div key={ev.id} className="py-3 flex items-start justify-between gap-4">
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                      <StatusLabel status={ev.severity} />
                      <span className="text-sm text-slate-200">{ev.summary}</span>
                    </div>
                    <div className="flex flex-wrap items-center gap-x-2 text-xs text-slate-500">
                      {ev.targetName && <span className="text-slate-400 truncate max-w-[260px]">{ev.targetName}</span>}
                      <span aria-hidden="true">·</span>
                      <span className="font-[family-name:var(--font-mono)]">{ev.ipMasked}</span>
                      {ev.isSample && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="text-violet-300/80">Sample</span>
                        </>
                      )}
                    </div>
                  </div>
                  <span className="font-[family-name:var(--font-mono)] tabular-nums text-xs text-slate-500 whitespace-nowrap shrink-0">
                    {formatRelativeTime(ev.timestamp)}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="xl:col-span-5 space-y-5">
          {/* Suspicious Activity Alerts */}
          <div className="glass-panel rounded-xl p-6 space-y-3.5">
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-rose-400" aria-hidden="true" />
              <h2 className="text-base font-semibold text-white">Suspicious activity alerts</h2>
            </div>
            {suspiciousAlerts.length === 0 ? (
              <p className="text-xs text-slate-400 py-3">
                No suspicious attempts or rate-limit triggers detected.
              </p>
            ) : (
              <div className="divide-y divide-white/[0.06]">
                {suspiciousAlerts.slice(0, 3).map((alert) => (
                  <div key={alert.id} className="py-2.5 space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <StatusLabel status={alert.severity} />
                      <span className="font-[family-name:var(--font-mono)] tabular-nums text-xs text-slate-500">
                        {formatRelativeTime(alert.timestamp)}
                      </span>
                    </div>
                    <p className="text-xs text-slate-200 leading-relaxed">{alert.summary}</p>
                    {alert.targetName && (
                      <p className="text-xs text-slate-500">{alert.targetName}</p>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Upcoming Expirations */}
          <div className="glass-panel rounded-xl p-6 space-y-3.5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Clock className="h-4 w-4 text-amber-400" aria-hidden="true" />
                <h2 className="text-base font-semibold text-white">Next expiring links</h2>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('generate-link')}
                className="inline-flex items-center gap-1 text-xs font-medium text-blue-300 hover:text-blue-200 cursor-pointer"
              >
                <Link2 className="h-3.5 w-3.5" aria-hidden="true" />
                New link
              </button>
            </div>
            {expiringSoon.length === 0 ? (
              <p className="text-xs text-slate-400 py-2">No active sharing links right now.</p>
            ) : (
              <div className="divide-y divide-white/[0.06]">
                {expiringSoon.map((lnk) => (
                  <div key={lnk.id} className="py-2.5 flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="text-sm text-slate-200 truncate">{lnk.fileName}</div>
                      <div className="text-xs text-slate-500 tabular-nums">
                        {lnk.downloadCount}/{lnk.maxDownloads} downloads · expires{' '}
                        {formatRelativeTime(lnk.expiresAt)}
                      </div>
                    </div>
                    <span className="font-[family-name:var(--font-mono)] text-xs text-slate-400 shrink-0">
                      {lnk.tokenPrefix}…
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
