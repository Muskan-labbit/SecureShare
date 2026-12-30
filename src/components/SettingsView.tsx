import { useEffect, useState, type FormEvent } from 'react';
import { CheckCircle2, Info, Save, ShieldCheck } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import type { SecurityPosture, SecuritySettings, UserProfile } from '../types';

interface SettingsViewProps {
  token: string;
  user: UserProfile;
  onUserUpdated: (user: UserProfile) => void;
  onToast: (message: string, kind?: 'info' | 'error') => void;
}

export function SettingsView({ token, user, onUserUpdated, onToast }: SettingsViewProps) {
  const [form, setForm] = useState<SecuritySettings>(user.settings);
  const [posture, setPosture] = useState<SecurityPosture | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setForm(user.settings);
  }, [user.settings]);

  useEffect(() => {
    void api.securityPosture(token).then(setPosture).catch(() => {});
  }, [token]);

  async function handleSave(e: FormEvent) {
    e.preventDefault();
    setSaving(true);
    try {
      const res = await api.updateSettings(token, form);
      onUserUpdated(res.user);
      onToast('Security policy saved.');
    } catch (err) {
      onToast(err instanceof ApiError ? err.message : 'Unable to save settings.', 'error');
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="max-w-4xl space-y-6">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight text-white">Security settings</h1>
        <p className="text-sm text-slate-400">
          Configure default link expiration, automated file shredding policies, and inspect active
          cryptographic safeguards.
        </p>
      </div>

      <form onSubmit={handleSave} className="glass-panel rounded-xl p-6 sm:p-8 space-y-6">
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-5">
          <div className="space-y-1.5">
            <label htmlFor="set-expiry" className="block text-xs font-medium text-slate-300">
              Default link expiration
            </label>
            <select
              id="set-expiry"
              value={form.defaultExpiryMinutes}
              onChange={(e) => setForm({ ...form, defaultExpiryMinutes: Number(e.target.value) })}
              className="w-full rounded-lg border border-white/[0.1] bg-[#060a16] px-3.5 py-2.5 text-sm text-white focus:border-blue-500 focus:outline-none"
            >
              <option value={5}>5 minutes</option>
              <option value={60}>1 hour</option>
              <option value={1440}>24 hours</option>
              <option value={10080}>7 days</option>
            </select>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="set-retention" className="block text-xs font-medium text-slate-300">
              Default file retention (hours)
            </label>
            <input
              id="set-retention"
              type="number"
              min={1}
              max={2160}
              value={form.retentionHours}
              onChange={(e) => setForm({ ...form, retentionHours: Number(e.target.value) })}
              className="w-full rounded-lg border border-white/[0.1] bg-[#060a16] px-3.5 py-2.5 text-sm font-[family-name:var(--font-mono)] tabular-nums text-white focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="set-max-dl" className="block text-xs font-medium text-slate-300">
              Default max downloads per link
            </label>
            <input
              id="set-max-dl"
              type="number"
              min={1}
              max={100}
              value={form.defaultMaxDownloads}
              onChange={(e) => setForm({ ...form, defaultMaxDownloads: Number(e.target.value) })}
              className="w-full rounded-lg border border-white/[0.1] bg-[#060a16] px-3.5 py-2.5 text-sm font-[family-name:var(--font-mono)] tabular-nums text-white focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="set-max-mb" className="block text-xs font-medium text-slate-300">
              Maximum upload size (MB, max 25)
            </label>
            <input
              id="set-max-mb"
              type="number"
              min={1}
              max={25}
              value={form.maxUploadSizeMb}
              onChange={(e) => setForm({ ...form, maxUploadSizeMb: Number(e.target.value) })}
              className="w-full rounded-lg border border-white/[0.1] bg-[#060a16] px-3.5 py-2.5 text-sm font-[family-name:var(--font-mono)] tabular-nums text-white focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="set-session" className="block text-xs font-medium text-slate-300">
              Session timeout (hours)
            </label>
            <input
              id="set-session"
              type="number"
              min={1}
              max={72}
              value={form.sessionTimeoutHours}
              onChange={(e) => setForm({ ...form, sessionTimeoutHours: Number(e.target.value) })}
              className="w-full rounded-lg border border-white/[0.1] bg-[#060a16] px-3.5 py-2.5 text-sm font-[family-name:var(--font-mono)] tabular-nums text-white focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="set-alert" className="block text-xs font-medium text-slate-300">
              Critical alert threshold (failed password tries)
            </label>
            <input
              id="set-alert"
              type="number"
              min={1}
              max={10}
              value={form.alertThresholdFailedAttempts}
              onChange={(e) =>
                setForm({ ...form, alertThresholdFailedAttempts: Number(e.target.value) })
              }
              className="w-full rounded-lg border border-white/[0.1] bg-[#060a16] px-3.5 py-2.5 text-sm font-[family-name:var(--font-mono)] tabular-nums text-white focus:border-blue-500 focus:outline-none"
            />
          </div>
        </div>

        <div className="space-y-3 pt-4 border-t border-white/[0.06]">
          <label className="flex items-start gap-3 cursor-pointer">
            <input
              type="checkbox"
              checked={form.autoDeleteAfterExhaust}
              onChange={(e) => setForm({ ...form, autoDeleteAfterExhaust: e.target.checked })}
              className="mt-0.5 h-4 w-4 rounded border-white/20 bg-[#060a16] text-blue-600 focus:ring-blue-500"
            />
            <div>
              <div className="text-sm font-medium text-slate-200">
                Auto-shred encrypted file when download limit is reached
              </div>
              <p className="text-xs text-slate-400">
                Default setting for newly created one-time and capped links.
              </p>
            </div>
          </label>

          <label className="flex items-start gap-3 cursor-pointer">
            <input
              type="checkbox"
              checked={form.autoDeleteAfterExpiry}
              onChange={(e) => setForm({ ...form, autoDeleteAfterExpiry: e.target.checked })}
              className="mt-0.5 h-4 w-4 rounded border-white/20 bg-[#060a16] text-blue-600 focus:ring-blue-500"
            />
            <div>
              <div className="text-sm font-medium text-slate-200">
                Auto-shred files once all associated links expire
              </div>
              <p className="text-xs text-slate-400">
                Applies to user-uploaded files 60 seconds after their final active link expires.
              </p>
            </div>
          </label>

          <label className="flex items-start gap-3 cursor-pointer">
            <input
              type="checkbox"
              checked={form.requireStrongReceiverPassword}
              onChange={(e) =>
                setForm({ ...form, requireStrongReceiverPassword: e.target.checked })
              }
              className="mt-0.5 h-4 w-4 rounded border-white/20 bg-[#060a16] text-blue-600 focus:ring-blue-500"
            />
            <div>
              <div className="text-sm font-medium text-slate-200">
                Require minimum 8-character receiver passwords
              </div>
              <p className="text-xs text-slate-400">
                Enforced server-side whenever a sharing link is generated.
              </p>
            </div>
          </label>
        </div>

        <div className="flex justify-end pt-3 border-t border-white/[0.06]">
          <button
            type="submit"
            disabled={saving}
            className="inline-flex items-center gap-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-60 px-5 py-2.5 text-sm font-medium text-white transition-colors glow-accent cursor-pointer"
          >
            <Save className="h-4 w-4" aria-hidden="true" />
            {saving ? 'Saving…' : 'Save security policy'}
          </button>
        </div>
      </form>

      {/* Transparent Security Architecture Verification */}
      {posture && (
        <div className="glass-panel rounded-xl p-6 sm:p-8 space-y-5">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="h-5 w-5 text-blue-400" aria-hidden="true" />
            <h2 className="text-base font-semibold text-white">
              Implemented security architecture
            </h2>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-5 text-xs border-b border-white/[0.06] pb-5">
            <div className="space-y-1.5">
              <div className="text-slate-400">Encryption algorithm</div>
              <div className="font-[family-name:var(--font-mono)] text-slate-100">
                {posture.encryption.algorithm}
              </div>
              <p className="text-slate-400">{posture.encryption.mode}</p>
            </div>
            <div className="space-y-1.5">
              <div className="text-slate-400">Password & token storage</div>
              <div className="font-[family-name:var(--font-mono)] text-slate-100">
                {posture.authentication.comparisonMethod}
              </div>
              <p className="text-slate-400">{posture.authentication.passwordHashing}</p>
            </div>
            <div className="space-y-1.5">
              <div className="text-slate-400">Integrity & AAD binding</div>
              <div className="text-slate-200">{posture.encryption.integrityVerification}</div>
            </div>
            <div className="space-y-1.5">
              <div className="text-slate-400">Master key wrapping source</div>
              <div className="font-[family-name:var(--font-mono)] text-slate-200">
                {posture.encryption.masterKeySource === 'env'
                  ? 'Environment secret (persistent)'
                  : 'In-memory ephemeral CSPRNG key'}
              </div>
            </div>
          </div>

          <div className="divide-y divide-white/[0.06]">
            {posture.protections.map((item) => (
              <div key={item.name} className="py-3 flex items-start gap-3">
                {item.status === 'implemented' ? (
                  <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0 mt-0.5" aria-hidden="true" />
                ) : (
                  <Info className="h-4 w-4 text-violet-300 shrink-0 mt-0.5" aria-hidden="true" />
                )}
                <div className="space-y-0.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-medium text-slate-100">{item.name}</span>
                    <span className="text-xs text-slate-500">
                      · {item.status === 'implemented' ? 'Active on server' : 'Presentation note'}
                    </span>
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">{item.description}</p>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
