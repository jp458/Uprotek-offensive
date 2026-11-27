import {
  BookOpen,
  Building2,
  Command,
  LayoutDashboard,
  LogOut,
  Moon,
  Plus,
  Shield,
  Sun,
  Users,
  X,
} from 'lucide-react';
import type { ClientWorkspace, Language, UserAccount } from '../types';
import { UI_COPY } from '../utils/i18n';

export type ActiveRoute =
  | { view: 'overview' }
  | { view: 'workspace'; workspaceId: string }
  | { view: 'mission'; missionId: string; workspaceId: string }
  | { view: 'knowledge' }
  | { view: 'team' };

interface SidebarProps {
  user: UserAccount;
  workspaces: ClientWorkspace[];
  route: ActiveRoute;
  language: Language;
  darkMode: boolean;
  mobileOpen?: boolean;
  onCloseMobile?: () => void;
  onNavigate: (route: ActiveRoute) => void;
  onCreateWorkspace: () => void;
  onToggleLanguage: () => void;
  onToggleTheme: () => void;
  onOpenPalette: () => void;
  onLogout: () => void;
  leadReturnUserId: string | null;
  onReturnToLead: () => void;
}

export function Sidebar({
  user,
  workspaces,
  route,
  language,
  darkMode,
  mobileOpen = false,
  onCloseMobile,
  onNavigate,
  onCreateWorkspace,
  onToggleLanguage,
  onToggleTheme,
  onOpenPalette,
  onLogout,
  leadReturnUserId,
  onReturnToLead,
}: SidebarProps) {
  const copy = UI_COPY[language];

  const handleNav = (nextRoute: ActiveRoute) => {
    onNavigate(nextRoute);
    onCloseMobile?.();
  };

  return (
    <aside
      className={`${
        mobileOpen
          ? 'fixed inset-y-0 left-0 z-50 flex shadow-2xl'
          : 'hidden lg:flex lg:sticky lg:top-0 lg:h-screen'
      } w-64 shrink-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] flex-col justify-between overflow-y-auto`}
    >
      <div>
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <button
            type="button"
            onClick={() => handleNav({ view: 'overview' })}
            className="flex items-center gap-2.5 text-left focus:outline-none"
          >
            <Shield className="w-5 h-5 text-sky-600 dark:text-sky-400 shrink-0" />
            <span className="font-display font-bold text-base tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap">
              uProtek Offensive
            </span>
          </button>
          {mobileOpen && onCloseMobile && (
            <button
              type="button"
              onClick={onCloseMobile}
              aria-label="Fermer le menu"
              className="lg:hidden p-1 rounded border border-slate-200 dark:border-slate-700 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100"
            >
              <X className="w-4 h-4" />
            </button>
          )}
        </div>

        <div className="p-3 space-y-1">
          <button
            type="button"
            onClick={() => {
              onOpenPalette();
              onCloseMobile?.();
            }}
            className="w-full flex items-center justify-between px-3 py-2 text-xs text-slate-500 dark:text-slate-400 border border-slate-200 dark:border-slate-800 rounded-md hover:border-slate-300 dark:hover:border-slate-700 transition-colors"
          >
            <span className="flex items-center gap-2 whitespace-nowrap">
              <Command className="w-3.5 h-3.5" />
              <span>{language === 'fr' ? 'Palette rapide' : 'Quick Command'}</span>
            </span>
            <kbd className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800">
              Ctrl+K
            </kbd>
          </button>
        </div>

        <nav className="px-3 space-y-1" aria-label="Navigation principale">
          <button
            type="button"
            onClick={() => handleNav({ view: 'overview' })}
            className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-md text-sm transition-colors whitespace-nowrap ${
              route.view === 'overview'
                ? 'bg-sky-500/10 text-sky-700 dark:text-sky-300 font-medium'
                : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            <LayoutDashboard className="w-4 h-4 shrink-0" />
            <span>{copy.overview}</span>
          </button>

          <button
            type="button"
            onClick={() => handleNav({ view: 'knowledge' })}
            className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-md text-sm transition-colors whitespace-nowrap ${
              route.view === 'knowledge'
                ? 'bg-sky-500/10 text-sky-700 dark:text-sky-300 font-medium'
                : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            <BookOpen className="w-4 h-4 shrink-0" />
            <span>{copy.knowledgeBase}</span>
          </button>

          {user.role === 'lead' && (
            <button
              type="button"
              onClick={() => handleNav({ view: 'team' })}
              className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-md text-sm transition-colors whitespace-nowrap ${
                route.view === 'team'
                  ? 'bg-sky-500/10 text-sky-700 dark:text-sky-300 font-medium'
                  : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              <Users className="w-4 h-4 shrink-0" />
              <span>{copy.team}</span>
            </button>
          )}
        </nav>

        <div className="mt-6 px-3">
          <div className="flex items-center justify-between px-3 mb-2">
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
              {copy.clients} ({workspaces.length})
            </span>
            <button
              type="button"
              onClick={() => {
                onCreateWorkspace();
                onCloseMobile?.();
              }}
              aria-label={copy.newClient}
              title={copy.newClient}
              className="p-1 rounded hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-500 dark:text-slate-400 hover:text-sky-600 dark:hover:text-sky-400"
            >
              <Plus className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="space-y-1">
            {workspaces.map((ws) => {
              const active =
                (route.view === 'workspace' || route.view === 'mission') &&
                route.workspaceId === ws.id;
              return (
                <button
                  key={ws.id}
                  type="button"
                  onClick={() => handleNav({ view: 'workspace', workspaceId: ws.id })}
                  className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-md text-left text-sm transition-colors ${
                    active
                      ? 'bg-sky-500/10 text-sky-700 dark:text-sky-300 font-medium'
                      : 'text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/60'
                  }`}
                >
                  <span className="flex items-center gap-2 min-w-0">
                    <Building2 className="w-4 h-4 shrink-0 opacity-75" />
                    <span className="truncate">{ws.name}</span>
                  </span>
                  {ws.archived && (
                    <span className="text-[11px] font-mono text-slate-400 shrink-0">Arch.</span>
                  )}
                </button>
              );
            })}
          </div>
        </div>
      </div>

      <div className="p-3 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
        {leadReturnUserId && (
          <button
            type="button"
            onClick={onReturnToLead}
            className="w-full py-1.5 px-2.5 rounded-md border border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300 text-xs font-medium hover:bg-amber-500/20 transition-colors"
          >
            Revenir au profil Lead
          </button>
        )}

        <div className="flex items-center justify-between gap-2 px-1">
          <div className="min-w-0">
            <p className="text-xs font-medium text-slate-900 dark:text-slate-100 truncate">
              {user.name}
            </p>
            <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
              {user.role === 'lead' ? 'Lead Red Team' : user.role === 'pentester' ? 'Pentester' : 'Relecteur GRC'}
            </p>
          </div>
          <div className="flex items-center gap-1 shrink-0">
            <button
              type="button"
              onClick={onToggleLanguage}
              aria-label="Changer de langue"
              className="px-2 py-1 rounded border border-slate-200 dark:border-slate-700 text-[11px] font-mono text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              {language.toUpperCase()}
            </button>
            <button
              type="button"
              onClick={onToggleTheme}
              aria-label="Basculer thème clair ou sombre"
              className="p-1.5 rounded border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              {darkMode ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
            </button>
            <button
              type="button"
              onClick={onLogout}
              aria-label={copy.signOut}
              title={copy.signOut}
              className="p-1.5 rounded border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:text-red-600 dark:hover:text-red-400 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <LogOut className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>
    </aside>
  );
}
