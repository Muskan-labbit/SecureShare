import { useEffect, useState } from 'react';
import { RefreshCw, Search, ShieldAlert } from 'lucide-react';
import { api } from '../lib/api';
import { formatDateTime } from '../lib/format';
import type { AuditEventView } from '../types';
import { StatusLabel } from './SharedUI';

interface HistoryViewProps {
  token: string;
  initialQuery?: string;
}

export function HistoryView({ token, initialQuery = '' }: HistoryViewProps) {
  const [events, setEvents] = useState<AuditEventView[]>([]);
  const [severity, setSeverity] = useState<'all' | 'info' | 'warning' | 'critical'>('all');
  const [query, setQuery] = useState(initialQuery);
  const [loading, setLoading] = useState(true);

  async function loadEvents() {
    setLoading(true);
    try {
      const res = await api.audit(token, severity, query);
      setEvents(res.events);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    setQuery(initialQuery);
  }, [initialQuery]);

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadEvents();
    }, 150);
    return () => clearTimeout(timer);
  }, [token, severity, query]);

  const warningCount = events.filter((e) => e.severity === 'warning' || e.severity === 'critical').length;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight text-white">Access history & audit log</h1>
          <p className="text-sm text-slate-400">
            Immutable timeline of uploads, link expirations, successful decryptions, failed password
            attempts, and rate-limit events.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadEvents()}
          className="inline-flex items-center gap-2 rounded-lg border border-white/[0.12] hover:bg-white/[0.06] px-3.5 py-2 text-xs font-medium text-slate-200 transition-colors cursor-pointer self-start sm:self-auto"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          Refresh log
        </button>
      </div>

      {warningCount > 0 && (
        <div className="glass-panel rounded-xl px-5 py-4 flex items-center gap-3 border-amber-500/25">
          <ShieldAlert className="h-5 w-5 text-amber-400 shrink-0" aria-hidden="true" />
          <p className="text-xs sm:text-sm text-slate-200">
            <span className="font-semibold text-amber-300 tabular-nums">{warningCount}</span>{' '}
            warning or alert events appear in the current view (failed passwords, blocked file
            types, or rate-limit pauses).
          </p>
        </div>
      )}

      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-center gap-1 p-1 rounded-lg bg-white/[0.04] border border-white/[0.08] self-start">
          {(['all', 'info', 'warning', 'critical'] as const).map((level) => (
            <button
              key={level}
              type="button"
              onClick={() => setSeverity(level)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md capitalize transition-colors cursor-pointer whitespace-nowrap ${
                severity === level ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              {level === 'critical' ? 'Alerts' : level}
            </button>
          ))}
        </div>

        <div className="relative w-full sm:w-80">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500" aria-hidden="true" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by file, event, or detail…"
            className="w-full rounded-lg border border-white/[0.08] bg-[#0a1020] pl-9 pr-3 py-2 text-xs text-white placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
          />
        </div>
      </div>

      <div className="glass-panel rounded-xl overflow-hidden">
        {loading && events.length === 0 ? (
          <div className="p-8 space-y-3 animate-pulse">
            {[1, 2, 3, 4].map((i) => (
              <div key={i} className="h-10 rounded bg-white/[0.05]" />
            ))}
          </div>
        ) : events.length === 0 ? (
          <div className="p-10 text-center text-sm text-slate-400">
            No audit events match your filter criteria.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-white/[0.08] text-xs font-medium text-slate-400">
                  <th className="py-3 px-5">Timestamp</th>
                  <th className="py-3 px-4">Level</th>
                  <th className="py-3 px-4">Event</th>
                  <th className="py-3 px-4">Target</th>
                  <th className="py-3 px-4">Source IP</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06] text-sm">
                {events.map((ev) => (
                  <tr key={ev.id} className="hover:bg-white/[0.025] transition-colors">
                    <td className="py-3.5 px-5 font-[family-name:var(--font-mono)] tabular-nums text-xs text-slate-400 whitespace-nowrap">
                      {formatDateTime(ev.timestamp)}
                    </td>
                    <td className="py-3.5 px-4">
                      <StatusLabel status={ev.severity} />
                    </td>
                    <td className="py-3.5 px-4 max-w-[420px]">
                      <div className="text-slate-100">{ev.summary}</div>
                      {ev.detail && (
                        <div className="text-xs text-slate-500 mt-0.5">{ev.detail}</div>
                      )}
                    </td>
                    <td className="py-3.5 px-4 text-xs text-slate-300 whitespace-nowrap">
                      {ev.targetName || '—'}
                      {ev.isSample && (
                        <span className="ml-2 text-violet-300/80">· Sample</span>
                      )}
                    </td>
                    <td className="py-3.5 px-4 font-[family-name:var(--font-mono)] text-xs text-slate-400 whitespace-nowrap">
                      {ev.ipMasked}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
