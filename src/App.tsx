import { useCallback, useEffect, useState } from 'react';
import {
  FileKey2,
  FolderLock,
  History,
  LayoutDashboard,
  Link2,
  LogOut,
  Menu,
  Settings,
  Upload,
  X,
} from 'lucide-react';
import { AuthView } from './components/AuthView';
import { DashboardView } from './components/DashboardView';
import { FilesView } from './components/FilesView';
import { GenerateLinkView } from './components/GenerateLinkView';
import { HistoryView } from './components/HistoryView';
import { ReceiverView } from './components/ReceiverView';
import { SettingsView } from './components/SettingsView';
import { BrandMark } from './components/SharedUI';
import { UploadView } from './components/UploadView';
import { api, ApiError, type SampleTokenHint } from './lib/api';
import type {
  CreatedLinkResult,
  DashboardData,
  PageId,
  ShareLinkView,
  StoredFileView,
  UserProfile,
} from './types';

function extractShareToken(pathname: string): string | null {
  const match = pathname.match(/^\/s\/([^/?#]+)/);
  return match ? decodeURIComponent(match[1]) : null;
}

const NAV_ITEMS: Array<{ id: PageId; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'upload', label: 'Upload file', icon: Upload },
  { id: 'generate-link', label: 'Generate link', icon: Link2 },
  { id: 'files', label: 'My shared files', icon: FolderLock },
  { id: 'history', label: 'Access history', icon: History },
  { id: 'settings', label: 'Security settings', icon: Settings },
];

export default function App() {
  const [receiverToken, setReceiverToken] = useState<string | null>(() =>
    extractShareToken(window.location.pathname),
  );
  const [authMode, setAuthMode] = useState<'login' | 'register'>(() =>
    window.location.pathname === '/register' ? 'register' : 'login',
  );
  // Bearer token held strictly in React memory (never persisted to localStorage/sessionStorage).
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<UserProfile | null>(null);
  const [activePage, setActivePage] = useState<PageId>('dashboard');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [dashboard, setDashboard] = useState<DashboardData | null>(null);
  const [files, setFiles] = useState<StoredFileView[]>([]);
  const [links, setLinks] = useState<ShareLinkView[]>([]);
  const [loadingWorkspace, setLoadingWorkspace] = useState(false);

  const [preselectedFileId, setPreselectedFileId] = useState<string | null>(null);
  const [historyQuery, setHistoryQuery] = useState('');
  const [sessionTokensByLinkId, setSessionTokensByLinkId] = useState<
    Record<string, { rawToken: string; shareUrl: string }>
  >({});
  const [sampleHints, setSampleHints] = useState<SampleTokenHint[]>([]);
  const [toast, setToast] = useState<{ message: string; kind: 'info' | 'error' } | null>(null);

  const showToast = useCallback((message: string, kind: 'info' | 'error' = 'info') => {
    setToast({ message, kind });
  }, []);

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 3500);
    return () => clearTimeout(t);
  }, [toast]);

  // Listen to browser back/forward navigation for /s/:token links
  useEffect(() => {
    function handlePopState() {
      setReceiverToken(extractShareToken(window.location.pathname));
    }
    window.addEventListener('popstate', handlePopState);
    return () => window.removeEventListener('popstate', handlePopState);
  }, []);

  const refreshWorkspace = useCallback(
    async (activeToken: string, silent = false) => {
      if (!silent) setLoadingWorkspace(true);
      try {
        const [dashRes, filesRes, linksRes] = await Promise.all([
          api.dashboard(activeToken),
          api.files(activeToken),
          api.links(activeToken),
        ]);
        setDashboard(dashRes);
        setFiles(filesRes.files);
        setLinks(linksRes.links);
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          setToken(null);
          setUser(null);
          showToast('Your session expired. Please sign in again.', 'error');
        } else if (!silent) {
          showToast(err instanceof ApiError ? err.message : 'Failed to refresh workspace.', 'error');
        }
      } finally {
        if (!silent) setLoadingWorkspace(false);
      }
    },
    [showToast],
  );

  useEffect(() => {
    if (!token || receiverToken) return;
    void refreshWorkspace(token);
    const interval = setInterval(() => {
      void refreshWorkspace(token, true);
    }, 20_000);
    return () => clearInterval(interval);
  }, [token, receiverToken, refreshWorkspace]);

  function openReceiverView(rawToken: string) {
    window.history.pushState({}, '', `/s/${encodeURIComponent(rawToken)}`);
    setReceiverToken(rawToken);
    setMobileMenuOpen(false);
  }

  function exitReceiverView() {
    window.history.pushState({}, '', '/');
    setReceiverToken(null);
    if (token) {
      void refreshWorkspace(token, true);
    }
  }

  function navigate(page: PageId) {
    setActivePage(page);
    setMobileMenuOpen(false);
    if (page !== 'history') {
      setHistoryQuery('');
    }
  }

  async function handleCopyText(text: string, label: string) {
    try {
      await navigator.clipboard.writeText(text);
      showToast(`${label} copied to clipboard.`);
    } catch {
      showToast(`Unable to copy automatically. Please copy the ${label.toLowerCase()} manually.`, 'error');
    }
  }

  async function handleLogout() {
    if (token) {
      try {
        await api.logout(token);
      } catch {
        // Ignore network failure on logout
      }
    }
    setToken(null);
    setUser(null);
    setDashboard(null);
    setFiles([]);
    setLinks([]);
    setSessionTokensByLinkId({});
    setSampleHints([]);
    setActivePage('dashboard');
    setMobileMenuOpen(false);
    showToast('Signed out securely.');
  }

  async function handleSeedSamples() {
    if (!token) return;
    try {
      const res = await api.seedSamples(token);
      if (res.sampleReceiverTokens.length > 0) {
        setSampleHints(res.sampleReceiverTokens);
      }
      await refreshWorkspace(token);
      showToast('Loaded encrypted sample files for demonstration.');
    } catch (err) {
      showToast(err instanceof ApiError ? err.message : 'Unable to load samples.', 'error');
    }
  }

  async function handleDeleteFile(fileId: string, fileName: string) {
    if (!token) return;
    try {
      await api.deleteFile(token, fileId);
      await refreshWorkspace(token, true);
      showToast(`"${fileName}" permanently shredded and linked tokens revoked.`);
    } catch (err) {
      showToast(err instanceof ApiError ? err.message : 'Failed to delete file.', 'error');
    }
  }

  async function handleRevokeLink(linkId: string) {
    if (!token) return;
    try {
      await api.revokeLink(token, linkId);
      await refreshWorkspace(token, true);
      showToast('Sharing link revoked immediately.');
    } catch (err) {
      showToast(err instanceof ApiError ? err.message : 'Failed to revoke link.', 'error');
    }
  }

  async function handleDeleteLink(linkId: string) {
    if (!token) return;
    try {
      await api.deleteLink(token, linkId);
      await refreshWorkspace(token, true);
      showToast('Link record removed.');
    } catch (err) {
      showToast(err instanceof ApiError ? err.message : 'Failed to remove link.', 'error');
    }
  }

  function handleLinkCreated(result: CreatedLinkResult) {
    setSessionTokensByLinkId((prev) => ({
      ...prev,
      [result.link.id]: { rawToken: result.rawToken, shareUrl: result.shareUrl },
    }));
    if (token) {
      void refreshWorkspace(token, true);
    }
    showToast('Temporary sharing link generated.');
  }

  // Receiver public download route (/s/:token)
  if (receiverToken) {
    return (
      <ReceiverView
        shareToken={receiverToken}
        onBackToApp={exitReceiverView}
        hasSession={Boolean(token && user)}
      />
    );
  }

  // Unauthenticated view: Login / Registration
  if (!token || !user) {
    return (
      <AuthView
        initialMode={authMode}
        onModeChange={(mode) => {
          setAuthMode(mode);
          window.history.replaceState({}, '', mode === 'register' ? '/register' : '/');
        }}
        onAuthenticated={({ token: newToken, user: newUser, sampleLinks }) => {
          setToken(newToken);
          setUser(newUser);
          setSampleHints(sampleLinks ?? []);
          setActivePage('dashboard');
          window.history.replaceState({}, '', '/');
          showToast(`Welcome, ${newUser.name}.`);
        }}
      />
    );
  }

  const activeNavMeta = NAV_ITEMS.find((item) => item.id === activePage) ?? NAV_ITEMS[0];

  const sidebarContent = (
    <div className="flex h-full flex-col justify-between p-5">
      <div className="space-y-8">
        <div className="flex items-center justify-between px-1">
          <BrandMark />
          <button
            type="button"
            onClick={() => setMobileMenuOpen(false)}
            aria-label="Close navigation menu"
            className="lg:hidden p-1.5 text-slate-400 hover:text-white"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="space-y-1" aria-label="Primary navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activePage === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => navigate(item.id)}
                className={`w-full flex items-center gap-3 rounded-lg px-3.5 py-2.5 text-sm font-medium transition-colors cursor-pointer whitespace-nowrap ${
                  active
                    ? 'bg-gradient-to-r from-blue-600/25 to-violet-600/15 text-white border border-blue-500/30'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-white/[0.04] border border-transparent'
                }`}
              >
                <Icon className={`h-4 w-4 shrink-0 ${active ? 'text-blue-400' : 'text-slate-400'}`} aria-hidden="true" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>
      </div>

      <div className="pt-5 border-t border-white/[0.08] space-y-4">
        <div className="px-2 space-y-1">
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <FileKey2 className="h-3.5 w-3.5 text-blue-400 shrink-0" aria-hidden="true" />
            <span>AES-256-GCM envelope</span>
          </div>
          <div className="text-xs font-medium text-slate-200 truncate">{user.name}</div>
          <div className="text-xs text-slate-500 truncate">{user.email}</div>
        </div>
        <button
          type="button"
          onClick={() => void handleLogout()}
          className="w-full flex items-center gap-2.5 rounded-lg border border-white/[0.08] hover:border-rose-500/30 hover:bg-rose-500/10 px-3.5 py-2 text-xs font-medium text-slate-300 hover:text-rose-200 transition-colors cursor-pointer"
        >
          <LogOut className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>Sign out</span>
        </button>
      </div>
    </div>
  );

  return (
    <div className="vault-bg min-h-screen flex text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-64 shrink-0 border-r border-white/[0.07] bg-[#070c1a]/85 backdrop-blur-xl sticky top-0 h-screen">
        {sidebarContent}
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-sm"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative w-72 max-w-[85vw] h-full bg-[#070c1a] border-r border-white/[0.1] z-10">
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="sticky top-0 z-30 h-16 border-b border-white/[0.07] bg-[#060a16]/80 backdrop-blur-md px-4 sm:px-6 lg:px-8 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 -ml-2 text-slate-300 hover:text-white"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-500 hidden sm:inline whitespace-nowrap">SecretShare</span>
              <span className="text-slate-600 hidden sm:inline" aria-hidden="true">/</span>
              <span className="font-medium text-white truncate">{activeNavMeta.label}</span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {activePage !== 'upload' && (
              <button
                type="button"
                onClick={() => navigate('upload')}
                className="inline-flex items-center gap-2 rounded-lg bg-blue-600 hover:bg-blue-500 px-3.5 py-2 text-xs font-medium text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Upload className="h-3.5 w-3.5" aria-hidden="true" />
                <span className="hidden sm:inline">Upload file</span>
                <span className="sm:hidden">Upload</span>
              </button>
            )}
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1360px] w-full mx-auto">
          {activePage === 'dashboard' && (
            <DashboardView
              data={dashboard}
              loading={loadingWorkspace}
              onNavigate={navigate}
              onOpenReceiver={openReceiverView}
              onSeedSamples={() => void handleSeedSamples()}
              sampleHints={sampleHints}
              onCopyText={(txt, lbl) => void handleCopyText(txt, lbl)}
            />
          )}

          {activePage === 'upload' && (
            <UploadView
              token={token}
              settings={user.settings}
              onUploaded={(uploadedFile) => {
                setFiles((prev) => [uploadedFile, ...prev]);
                void refreshWorkspace(token, true);
                showToast(`"${uploadedFile.originalName}" encrypted with AES-256-GCM.`);
              }}
              onCreateLinkForFile={(fileId) => {
                setPreselectedFileId(fileId);
                navigate('generate-link');
              }}
            />
          )}

          {activePage === 'generate-link' && (
            <GenerateLinkView
              token={token}
              files={files}
              preselectedFileId={preselectedFileId}
              settings={user.settings}
              onLinkCreated={handleLinkCreated}
              onOpenReceiver={openReceiverView}
              onCopyText={(txt, lbl) => void handleCopyText(txt, lbl)}
              onGoToUpload={() => navigate('upload')}
            />
          )}

          {activePage === 'files' && (
            <FilesView
              files={files}
              links={links}
              sessionTokensByLinkId={sessionTokensByLinkId}
              onCreateLinkForFile={(fileId) => {
                setPreselectedFileId(fileId);
                navigate('generate-link');
              }}
              onDeleteFile={handleDeleteFile}
              onRevokeLink={handleRevokeLink}
              onDeleteLink={handleDeleteLink}
              onOpenReceiver={openReceiverView}
              onCopyText={(txt, lbl) => void handleCopyText(txt, lbl)}
              onViewHistory={(q) => {
                setHistoryQuery(q);
                setActivePage('history');
              }}
              onGoToUpload={() => navigate('upload')}
            />
          )}

          {activePage === 'history' && <HistoryView token={token} initialQuery={historyQuery} />}

          {activePage === 'settings' && (
            <SettingsView
              token={token}
              user={user}
              onUserUpdated={(updated) => setUser(updated)}
              onToast={showToast}
            />
          )}
        </main>
      </div>

      {/* Toast Notification */}
      {toast && (
        <div
          role="status"
          className={`fixed bottom-5 right-5 z-50 max-w-sm rounded-xl border px-4 py-3 text-xs sm:text-sm shadow-2xl backdrop-blur-md transition-opacity ${
            toast.kind === 'error'
              ? 'bg-rose-950/90 border-rose-500/40 text-rose-100'
              : 'bg-[#0e1730]/95 border-blue-500/35 text-slate-100'
          }`}
        >
          {toast.message}
        </div>
      )}
    </div>
  );
}
