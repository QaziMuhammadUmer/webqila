import { useState } from 'react';
import { ArrowLeft, Lock, LogOut, ShieldAlert } from 'lucide-react';
import type { AuthMeResponse } from '../services/api';
import { WebQilaLogo } from './WebQilaLogo';

interface AdminAccessGateProps {
  apiBaseUrl: string;
  onApiBaseUrlChange: (url: string) => void;
  currentUser: AuthMeResponse | null;
  onLogin: (email: string, password: string) => Promise<void>;
  onSignOut: () => void;
  onBackToUser: () => void;
  error: string | null;
}

export function AdminAccessGate({
  apiBaseUrl,
  onApiBaseUrlChange,
  currentUser,
  onLogin,
  onSignOut,
  onBackToUser,
  error,
}: AdminAccessGateProps) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await onLogin(email.trim(), password);
      setPassword('');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#111111] text-[#F5F5F5] flex flex-col">
      <header className="h-14 bg-[#171717] border-b border-[#2b2b2b] px-4 md:px-6 flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <WebQilaLogo size={32} />
          <div className="leading-tight">
            <div className="text-sm font-bold tracking-tight text-white">WebQila Admin</div>
            <div className="text-[11px] text-[#A1A1AA]">Restricted Route · /admin</div>
          </div>
        </div>
        <button
          onClick={onBackToUser}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-[#F5F5F5] bg-[#242424] hover:bg-[#2e2e2e] border border-[#323232] rounded-md transition-colors cursor-pointer"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          Back to User Dashboard
        </button>
      </header>

      <main className="flex-1 flex items-center justify-center p-4">
        <div className="w-full max-w-md bg-[#242424] border border-[#323232] rounded-lg p-6 md:p-7 space-y-5">
          {currentUser && !currentUser.is_platform_admin ? (
            <>
              <div className="flex items-start gap-3">
                <div className="w-9 h-9 rounded-md bg-red-950/70 border border-red-900 text-red-400 flex items-center justify-center shrink-0">
                  <ShieldAlert className="w-5 h-5" />
                </div>
                <div>
                  <h1 className="text-lg font-semibold text-white">403 · Access Denied</h1>
                  <p className="mt-1 text-xs text-[#B3B3B3] leading-relaxed">
                    Signed in as <strong className="text-white">{currentUser.email}</strong>, which does not have platform administrator privileges. Admin endpoints enforce RBAC server-side.
                  </p>
                </div>
              </div>

              <div className="pt-2 flex flex-col sm:flex-row gap-2.5">
                <button
                  onClick={onBackToUser}
                  className="flex-1 px-4 py-2 text-xs font-semibold text-[#111111] bg-[#FACC15] hover:bg-[#EAB308] rounded-md transition-colors cursor-pointer"
                >
                  Return to Dashboard
                </button>
                <button
                  onClick={onSignOut}
                  className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium text-red-300 border border-red-900/80 rounded-md hover:bg-red-950/50 transition-colors cursor-pointer"
                >
                  <LogOut className="w-3.5 h-3.5" />
                  Switch Account
                </button>
              </div>
            </>
          ) : (
            <>
              <div className="flex items-start gap-3">
                <div className="w-9 h-9 rounded-md bg-[#2f2b16] border border-[#FACC15]/50 text-[#FACC15] flex items-center justify-center shrink-0">
                  <Lock className="w-4 h-4" />
                </div>
                <div>
                  <h1 className="text-lg font-semibold text-white">Administrator Sign In</h1>
                  <p className="mt-1 text-xs text-[#A1A1AA] leading-relaxed">
                    Authenticate against your WebQila FastAPI backend to access <span className="font-mono text-[#FACC15]">/admin</span>. Privileges are verified server-side.
                  </p>
                </div>
              </div>

              {error && (
                <div className="px-3.5 py-2.5 text-xs bg-red-950/50 border border-red-900 text-red-200 rounded-md">
                  {error}
                </div>
              )}

              <form onSubmit={(e) => void handleSubmit(e)} className="space-y-3.5">
                <div>
                  <label className="block text-xs font-medium text-[#B3B3B3] mb-1">
                    FastAPI Base URL
                  </label>
                  <input
                    value={apiBaseUrl}
                    onChange={(e) => onApiBaseUrlChange(e.target.value)}
                    required
                    className="w-full px-3 py-2 text-xs font-mono bg-[#171717] border border-[#323232] rounded-md text-white focus:outline-none focus:border-[#FACC15]"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-[#B3B3B3] mb-1">
                    Admin Email
                  </label>
                  <input
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="admin@example.com"
                    required
                    autoComplete="username"
                    className="w-full px-3 py-2 text-sm bg-[#171717] border border-[#323232] rounded-md text-white placeholder-[#737373] focus:outline-none focus:border-[#FACC15]"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-[#B3B3B3] mb-1">
                    Password
                  </label>
                  <input
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Min 8 characters"
                    minLength={8}
                    required
                    autoComplete="current-password"
                    className="w-full px-3 py-2 text-sm bg-[#171717] border border-[#323232] rounded-md text-white placeholder-[#737373] focus:outline-none focus:border-[#FACC15]"
                  />
                </div>

                <button
                  type="submit"
                  disabled={busy}
                  className="w-full px-4 py-2.5 text-xs font-semibold text-[#111111] bg-[#FACC15] hover:bg-[#EAB308] rounded-md transition-colors disabled:opacity-60 cursor-pointer"
                >
                  {busy ? 'Verifying…' : 'Sign In to Admin Panel'}
                </button>
              </form>

              <p className="text-[11px] text-[#8F8F8F] leading-relaxed border-t border-[#323232] pt-3">
                Session tokens are kept strictly in memory and never stored in localStorage. All metrics are retrieved exclusively from the backend database.
              </p>
            </>
          )}
        </div>
      </main>
    </div>
  );
}
