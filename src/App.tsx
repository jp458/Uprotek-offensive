import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Menu, Shield } from 'lucide-react';
import { apiRequest, getAuthToken, setAuthToken } from './api/client';
import { AuthScreen } from './components/AuthScreen';
import { ClientWorkspaceView } from './components/ClientWorkspaceView';
import { CommandPalette } from './components/CommandPalette';
import { KnowledgeBaseView } from './components/KnowledgeBaseView';
import { MissionConsole } from './components/MissionConsole';
import { OverviewDashboard } from './components/OverviewDashboard';
import { Sidebar, type ActiveRoute } from './components/Sidebar';
import { TeamManagementView } from './components/TeamManagementView';
import type { ClientWorkspace, Language, UserAccount } from './types';

export default function App() {
  const [authStatus, setAuthStatus] = useState<{
    checked: boolean;
    bootstrapRequired: boolean;
    envPasscodeConfigured: boolean;
    collabBootstrapRequired: boolean;
    collabEnvConfigured: boolean;
    defaultCollabEmail: string;
  }>({
    checked: false,
    bootstrapRequired: false,
    envPasscodeConfigured: false,
    collabBootstrapRequired: false,
    collabEnvConfigured: false,
    defaultCollabEmail: 'collab@uprotek.internal',
  });

  const [user, setUser] = useState<UserAccount | null>(null);
  const [leadSessionBackup, setLeadSessionBackup] = useState<{
    token: string;
    user: UserAccount;
  } | null>(null);

  const [workspaces, setWorkspaces] = useState<ClientWorkspace[]>([]);
  const [route, setRoute] = useState<ActiveRoute>({ view: 'overview' });
  const [language, setLanguage] = useState<Language>('fr');
  const [darkMode, setDarkMode] = useState(true);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  // Create Workspace modal
  const [showNewWorkspace, setShowNewWorkspace] = useState(false);
  const [wsName, setWsName] = useState('');
  const [wsSector, setWsSector] = useState('');
  const [wsContact, setWsContact] = useState('');
  const [wsEmail, setWsEmail] = useState('');
  const [wsRetention, setWsRetention] = useState(90);

  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) root.classList.add('dark');
    else root.classList.remove('dark');
  }, [darkMode]);

  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      } else if (e.key === 'Escape') {
        setPaletteOpen(false);
      }
    };
    window.addEventListener('keydown', handler);
    return () => window.removeEventListener('keydown', handler);
  }, []);

  useEffect(() => {
    apiRequest<{
      bootstrapRequired: boolean;
      envPasscodeConfigured: boolean;
      collabBootstrapRequired?: boolean;
      collabEnvConfigured?: boolean;
      defaultCollabEmail?: string;
    }>('/api/auth/status')
      .then((res) =>
        setAuthStatus({
          checked: true,
          bootstrapRequired: res.bootstrapRequired,
          envPasscodeConfigured: res.envPasscodeConfigured,
          collabBootstrapRequired: Boolean(res.collabBootstrapRequired),
          collabEnvConfigured: Boolean(res.collabEnvConfigured),
          defaultCollabEmail: res.defaultCollabEmail || 'collab@uprotek.internal',
        })
      )
      .catch(() =>
        setAuthStatus({
          checked: true,
          bootstrapRequired: true,
          envPasscodeConfigured: false,
          collabBootstrapRequired: false,
          collabEnvConfigured: false,
          defaultCollabEmail: 'collab@uprotek.internal',
        })
      );
  }, []);

  const loadWorkspaces = useCallback(async () => {
    if (!getAuthToken()) return;
    const res = await apiRequest<{ workspaces: ClientWorkspace[] }>('/api/workspaces');
    setWorkspaces(res.workspaces);
  }, []);

  useEffect(() => {
    if (user) {
      loadWorkspaces();
    }
  }, [user, loadWorkspaces]);

  const handleAuthenticated = (u: UserAccount, _token: string) => {
    setUser(u);
    setAuthStatus((prev) => ({
      ...prev,
      bootstrapRequired: false,
      collabBootstrapRequired: u.ownWorkspacesOnly ? false : prev.collabBootstrapRequired,
    }));
  };

  const handleImpersonate = async (targetUserId: string) => {
    if (!user) return;
    const currentToken = getAuthToken();
    if (user.role === 'lead' && currentToken && !leadSessionBackup) {
      setLeadSessionBackup({ token: currentToken, user });
    }
    const res = await apiRequest<{ token: string; user: UserAccount }>('/api/auth/impersonate', {
      method: 'POST',
      body: JSON.stringify({ targetUserId }),
    });
    setAuthToken(res.token);
    setUser(res.user);
    setRoute({ view: 'overview' });
  };

  const handleReturnToLead = () => {
    if (!leadSessionBackup) return;
    setAuthToken(leadSessionBackup.token);
    setUser(leadSessionBackup.user);
    setLeadSessionBackup(null);
    setRoute({ view: 'team' });
  };

  const handleLogout = () => {
    setAuthToken(null);
    setUser(null);
    setLeadSessionBackup(null);
    setWorkspaces([]);
    setRoute({ view: 'overview' });
  };

  const handleCreateWorkspace = async (e: FormEvent) => {
    e.preventDefault();
    const created = await apiRequest<ClientWorkspace>('/api/workspaces', {
      method: 'POST',
      body: JSON.stringify({
        name: wsName,
        sector: wsSector,
        primaryContact: wsContact,
        contactEmail: wsEmail,
        retentionDays: wsRetention,
      }),
    });
    setShowNewWorkspace(false);
    setWsName('');
    setWsSector('');
    setWsContact('');
    setWsEmail('');
    await loadWorkspaces();
    setRoute({ view: 'workspace', workspaceId: created.id });
  };

  if (!authStatus.checked) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50 dark:bg-[#0B0E14] text-sm text-slate-500">
        Initialisation uProtek Offensive...
      </div>
    );
  }

  if (!user) {
    return (
      <AuthScreen
        bootstrapRequired={authStatus.bootstrapRequired}
        envPasscodeConfigured={authStatus.envPasscodeConfigured}
        collabBootstrapRequired={authStatus.collabBootstrapRequired}
        collabEnvConfigured={authStatus.collabEnvConfigured}
        defaultCollabEmail={authStatus.defaultCollabEmail}
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  return (
    <div className="min-h-screen flex flex-col lg:flex-row bg-slate-50 dark:bg-[#0B0E14] text-slate-900 dark:text-slate-100">
      <header className="lg:hidden sticky top-0 z-30 flex items-center justify-between px-4 py-3 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721]">
        <button
          type="button"
          onClick={() => setMobileMenuOpen(true)}
          aria-label="Ouvrir le menu"
          className="inline-flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100"
        >
          <Menu className="w-5 h-5" />
          <Shield className="w-4 h-4 text-sky-600 dark:text-sky-400" />
          <span>uProtek Offensive</span>
        </button>
        <span className="text-xs font-mono text-slate-500 dark:text-slate-400 truncate max-w-[140px]">
          {user.name}
        </span>
      </header>

      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/60 lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
          aria-hidden="true"
        />
      )}

      <Sidebar
        user={user}
        workspaces={workspaces}
        route={route}
        language={language}
        darkMode={darkMode}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
        onNavigate={setRoute}
        onCreateWorkspace={() => setShowNewWorkspace(true)}
        onToggleLanguage={() => setLanguage((l) => (l === 'fr' ? 'en' : 'fr'))}
        onToggleTheme={() => setDarkMode((d) => !d)}
        onOpenPalette={() => setPaletteOpen(true)}
        onLogout={handleLogout}
        leadReturnUserId={leadSessionBackup?.user.id ?? null}
        onReturnToLead={handleReturnToLead}
      />

      <main className="flex-1 min-w-0 overflow-x-hidden">
        {route.view === 'overview' && (
          <OverviewDashboard
            user={user}
            workspaces={workspaces}
            language={language}
            onNavigate={setRoute}
            onCreateWorkspace={() => setShowNewWorkspace(true)}
          />
        )}
        {route.view === 'workspace' && (
          <ClientWorkspaceView
            workspaceId={route.workspaceId}
            language={language}
            onNavigate={setRoute}
            onWorkspaceUpdated={loadWorkspaces}
          />
        )}
        {route.view === 'mission' && (
          <MissionConsole
            missionId={route.missionId}
            language={language}
            onNavigate={setRoute}
          />
        )}
        {route.view === 'knowledge' && <KnowledgeBaseView language={language} />}
        {route.view === 'team' && user.role === 'lead' && (
          <TeamManagementView
            currentUser={user}
            workspaces={workspaces}
            onImpersonate={handleImpersonate}
          />
        )}
      </main>

      <CommandPalette
        open={paletteOpen}
        user={user}
        workspaces={workspaces}
        onClose={() => setPaletteOpen(false)}
        onNavigate={setRoute}
      />

      {showNewWorkspace && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <form
            onSubmit={handleCreateWorkspace}
            className="w-full max-w-md rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#121721] p-6 space-y-4"
          >
            <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
              Nouvel espace client cloisonné
            </h2>
            <div>
              <label htmlFor="new-ws-name" className="block text-xs font-medium mb-1">
                Raison sociale *
              </label>
              <input
                id="new-ws-name"
                required
                value={wsName}
                onChange={(e) => setWsName(e.target.value)}
                placeholder="Ex: Abidjan Assurance SA"
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label htmlFor="new-ws-sector" className="block text-xs font-medium mb-1">
                Secteur *
              </label>
              <input
                id="new-ws-sector"
                required
                value={wsSector}
                onChange={(e) => setWsSector(e.target.value)}
                placeholder="Fintech / Banque / Santé..."
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label htmlFor="new-ws-contact" className="block text-xs font-medium mb-1">
                Contact référent *
              </label>
              <input
                id="new-ws-contact"
                required
                value={wsContact}
                onChange={(e) => setWsContact(e.target.value)}
                placeholder="Nom & fonction (RSSI / CTO)"
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="new-ws-email" className="block text-xs font-medium mb-1">
                  Email contact
                </label>
                <input
                  id="new-ws-email"
                  type="email"
                  value={wsEmail}
                  onChange={(e) => setWsEmail(e.target.value)}
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label htmlFor="new-ws-ret" className="block text-xs font-medium mb-1">
                  Rétention (jours)
                </label>
                <input
                  id="new-ws-ret"
                  type="number"
                  min={30}
                  max={365}
                  value={wsRetention}
                  onChange={(e) => setWsRetention(Number(e.target.value))}
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm font-mono"
                />
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowNewWorkspace(false)}
                className="px-3 py-1.5 rounded border border-slate-300 dark:border-slate-700 text-xs"
              >
                Annuler
              </button>
              <button
                type="submit"
                className="px-4 py-1.5 rounded bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium"
              >
                Créer l&apos;espace isolé
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
