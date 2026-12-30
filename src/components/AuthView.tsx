import { useState, type FormEvent } from 'react';
import { ArrowRight, Eye, EyeOff, Lock, Mail, ShieldCheck, User } from 'lucide-react';
import { api, ApiError, type SampleTokenHint } from '../lib/api';
import { evaluatePasswordStrength } from '../lib/format';
import type { UserProfile } from '../types';
import { BrandMark, PasswordStrengthMeter } from './SharedUI';

const AUTH_VISUAL = '/src/assets/images/auth_vault_visual_1798603495180.jpg';

interface AuthViewProps {
  initialMode: 'login' | 'register';
  onModeChange: (mode: 'login' | 'register') => void;
  onAuthenticated: (payload: {
    token: string;
    user: UserProfile;
    sampleLinks?: SampleTokenHint[];
  }) => void;
}

export function AuthView({ initialMode, onModeChange, onAuthenticated }: AuthViewProps) {
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [includeSamples, setIncludeSamples] = useState(true);
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [imgFailed, setImgFailed] = useState(false);

  const isRegister = initialMode === 'register';
  const strength = evaluatePasswordStrength(password);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);

    if (isRegister) {
      if (name.trim().length < 2) {
        setError('Please enter your full name.');
        return;
      }
      if (!strength.valid) {
        setError('Choose a stronger password meeting at least 4 of the 5 security rules.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.');
        return;
      }
    }

    setSubmitting(true);
    try {
      if (isRegister) {
        const res = await api.register({
          name: name.trim(),
          email: email.trim(),
          password,
          includeSamples,
        });
        onAuthenticated({
          token: res.token,
          user: res.user,
          sampleLinks: res.sampleLinks,
        });
      } else {
        const res = await api.login({
          email: email.trim(),
          password,
        });
        onAuthenticated({
          token: res.token,
          user: res.user,
        });
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to reach authentication server.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="vault-bg min-h-screen flex items-center justify-center p-4 sm:p-6 lg:p-10">
      <div className="w-full max-w-[1140px] grid grid-cols-1 lg:grid-cols-12 items-stretch rounded-2xl overflow-hidden glass-panel">
        {/* Left Visual Story Panel */}
        <div className="relative lg:col-span-6 hidden lg:flex flex-col justify-between p-10 overflow-hidden bg-[#070b18]">
          {!imgFailed ? (
            <img
              src={AUTH_VISUAL}
              alt="Frosted obsidian glass monoliths representing encrypted file storage"
              referrerPolicy="no-referrer"
              onError={() => setImgFailed(true)}
              className="absolute inset-0 h-full w-full object-cover object-center opacity-85"
            />
          ) : (
            <div className="absolute inset-0 bg-gradient-to-br from-blue-950 via-[#080d1e] to-violet-950" />
          )}
          <div className="absolute inset-0 bg-gradient-to-t from-[#060913] via-[#060913]/55 to-[#060913]/25" />

          <div className="relative z-10">
            <BrandMark />
          </div>

          <div className="relative z-10 space-y-6">
            <div className="space-y-3">
              <h1 className="text-3xl font-semibold tracking-tight text-white leading-tight">
                Confidential file sharing that expires on your terms.
              </h1>
              <p className="text-sm leading-relaxed text-slate-300 max-w-md">
                Every upload is encrypted server-side with AES-256-GCM envelope keys, locked behind
                random expiring tokens, and permanently shredded when retention ends.
              </p>
            </div>

            <div className="grid grid-cols-2 gap-6 pt-5 border-t border-white/10">
              <div>
                <div className="font-[family-name:var(--font-mono)] text-xs font-medium text-blue-300">
                  AES-256-GCM
                </div>
                <p className="text-xs text-slate-400 mt-1">
                  Per-file 256-bit data keys wrapped before storage
                </p>
              </div>
              <div>
                <div className="font-[family-name:var(--font-mono)] text-xs font-medium text-violet-300">
                  scrypt + SHA-256
                </div>
                <p className="text-xs text-slate-400 mt-1">
                  Salted password hashing and digest-only tokens
                </p>
              </div>
            </div>
          </div>
        </div>

        {/* Right Form Panel */}
        <div className="lg:col-span-6 p-7 sm:p-10 lg:p-12 flex flex-col justify-between bg-[#0a1020]/90">
          <div className="space-y-7">
            <div className="flex items-center justify-between gap-4">
              <div className="lg:hidden">
                <BrandMark />
              </div>
              <div className="flex items-center gap-1 p-1 rounded-lg bg-white/[0.04] border border-white/[0.08] ml-auto">
                <button
                  type="button"
                  onClick={() => {
                    setError(null);
                    onModeChange('login');
                  }}
                  className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                    !isRegister
                      ? 'bg-blue-600 text-white shadow-sm'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Sign in
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setError(null);
                    onModeChange('register');
                  }}
                  className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                    isRegister
                      ? 'bg-blue-600 text-white shadow-sm'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Create account
                </button>
              </div>
            </div>

            <div className="space-y-1.5">
              <h2 className="text-2xl font-semibold tracking-tight text-white">
                {isRegister ? 'Create your secure workspace' : 'Sign in to SecretShare'}
              </h2>
              <p className="text-sm text-slate-400">
                {isRegister
                  ? 'Register with a strong passphrase to encrypt, share, and audit confidential files.'
                  : 'Enter your account credentials to manage encrypted files and active links.'}
              </p>
            </div>

            {error && (
              <div
                role="alert"
                className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-200"
              >
                {error}
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4">
              {isRegister && (
                <div className="space-y-1.5">
                  <label htmlFor="auth-name" className="block text-xs font-medium text-slate-300">
                    Full name
                  </label>
                  <div className="relative">
                    <User className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500" aria-hidden="true" />
                    <input
                      id="auth-name"
                      type="text"
                      required
                      autoComplete="name"
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      placeholder="Alex Mercer"
                      className="w-full rounded-lg border border-white/[0.1] bg-[#060a16] pl-10 pr-4 py-2.5 text-sm text-white placeholder:text-slate-500 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/25"
                    />
                  </div>
                </div>
              )}

              <div className="space-y-1.5">
                <label htmlFor="auth-email" className="block text-xs font-medium text-slate-300">
                  Email address
                </label>
                <div className="relative">
                  <Mail className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500" aria-hidden="true" />
                  <input
                    id="auth-email"
                    type="email"
                    required
                    autoComplete="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="you@organization.com"
                    className="w-full rounded-lg border border-white/[0.1] bg-[#060a16] pl-10 pr-4 py-2.5 text-sm text-white placeholder:text-slate-500 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/25"
                  />
                </div>
              </div>

              <div className="space-y-1.5">
                <label htmlFor="auth-password" className="block text-xs font-medium text-slate-300">
                  Password
                </label>
                <div className="relative">
                  <Lock className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500" aria-hidden="true" />
                  <input
                    id="auth-password"
                    type={showPassword ? 'text' : 'password'}
                    required
                    autoComplete={isRegister ? 'new-password' : 'current-password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={isRegister ? 'At least 10 characters' : 'Enter your password'}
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
                {isRegister && <PasswordStrengthMeter password={password} />}
              </div>

              {isRegister && (
                <>
                  <div className="space-y-1.5">
                    <label htmlFor="auth-confirm" className="block text-xs font-medium text-slate-300">
                      Confirm password
                    </label>
                    <input
                      id="auth-confirm"
                      type={showPassword ? 'text' : 'password'}
                      required
                      autoComplete="new-password"
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      placeholder="Re-enter your password"
                      className="w-full rounded-lg border border-white/[0.1] bg-[#060a16] px-4 py-2.5 text-sm text-white placeholder:text-slate-500 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/25"
                    />
                  </div>

                  <label className="flex items-start gap-2.5 pt-1 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={includeSamples}
                      onChange={(e) => setIncludeSamples(e.target.checked)}
                      className="mt-0.5 h-4 w-4 rounded border-white/20 bg-[#060a16] text-blue-600 focus:ring-blue-500"
                    />
                    <span className="text-xs text-slate-400 leading-relaxed">
                      Include 3 encrypted sample files and audit history entries for demonstration
                      (clearly labeled as Sample; removable anytime).
                    </span>
                  </label>
                </>
              )}

              <button
                type="submit"
                disabled={submitting}
                className="w-full mt-2 inline-flex items-center justify-center gap-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-60 disabled:cursor-not-allowed px-5 py-2.5 text-sm font-medium text-white transition-colors glow-accent cursor-pointer"
              >
                {submitting ? (
                  'Verifying…'
                ) : (
                  <>
                    <span>{isRegister ? 'Create secure account' : 'Sign in'}</span>
                    <ArrowRight className="h-4 w-4" aria-hidden="true" />
                  </>
                )}
              </button>
            </form>
          </div>

          <div className="pt-6 mt-6 border-t border-white/[0.06] flex items-center gap-2 text-xs text-slate-500">
            <ShieldCheck className="h-4 w-4 text-blue-400 shrink-0" aria-hidden="true" />
            <span>
              Sessions are stored only in browser memory and rate-limited on the server.
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}
