import { useEffect, useState } from 'react';
import { Building2, LayoutDashboard, Search, BookOpen, Users } from 'lucide-react';
import type { ClientWorkspace, UserAccount } from '../types';
import type { ActiveRoute } from './Sidebar';

interface CommandPaletteProps {
  open: boolean;
  user: UserAccount;
  workspaces: ClientWorkspace[];
  onClose: () => void;
  onNavigate: (route: ActiveRoute) => void;
}

export function CommandPalette({
  open,
  user,
  workspaces,
  onClose,
  onNavigate,
}: CommandPaletteProps) {
  const [query, setQuery] = useState('');

  useEffect(() => {
    if (!open) setQuery('');
  }, [open]);

  if (!open) return null;

  const items: Array<{ id: string; label: string; sub: string; route: ActiveRoute; kind: string }> = [
    {
      id: 'nav-overview',
      label: "Vue d'ensemble",
      sub: 'Statistiques et espaces affectés',
      route: { view: 'overview' },
      kind: 'nav',
    },
    {
      id: 'nav-kb',
      label: 'Méthodologie & Référentiels',
      sub: 'CWE, MASVS v2, Workers & RETEX',
      route: { view: 'knowledge' },
      kind: 'nav',
    },
    ...(user.role === 'lead'
      ? [
          {
            id: 'nav-team',
            label: 'Équipe & Cloisonnement RBAC',
            sub: 'Gestion des droits par espace client',
            route: { view: 'team' } as ActiveRoute,
            kind: 'nav',
          },
        ]
      : []),
    ...workspaces.map((w) => ({
      id: `ws-${w.id}`,
      label: w.name,
      sub: `${w.sector} · ${w.contractRef}`,
      route: { view: 'workspace', workspaceId: w.id } as ActiveRoute,
      kind: 'workspace',
    })),
  ];

  const filtered = items.filter(
    (it) =>
      it.label.toLowerCase().includes(query.toLowerCase()) ||
      it.sub.toLowerCase().includes(query.toLowerCase())
  );

  return (
    <div
      className="fixed inset-0 z-50 bg-black/60 flex items-start justify-center pt-24 px-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-lg rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#121721] overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2.5 px-4 py-3 border-b border-slate-200 dark:border-slate-800">
          <Search className="w-4 h-4 text-slate-400" />
          <input
            autoFocus
            aria-label="Rechercher un espace client ou une vue"
            placeholder="Aller à un client, référentiel ou vue..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="w-full bg-transparent text-sm text-slate-900 dark:text-slate-100 focus:outline-none"
          />
          <button
            type="button"
            onClick={onClose}
            className="text-xs font-mono text-slate-400 hover:text-slate-200"
          >
            ESC
          </button>
        </div>
        <div className="max-h-72 overflow-y-auto divide-y divide-slate-100 dark:divide-slate-800/60">
          {filtered.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                onNavigate(item.route);
                onClose();
              }}
              className="w-full text-left px-4 py-2.5 hover:bg-slate-50 dark:hover:bg-slate-800/60 flex items-center justify-between gap-3"
            >
              <div className="flex items-center gap-2.5 min-w-0">
                {item.kind === 'workspace' ? (
                  <Building2 className="w-4 h-4 text-sky-500 shrink-0" />
                ) : item.id === 'nav-kb' ? (
                  <BookOpen className="w-4 h-4 text-slate-400 shrink-0" />
                ) : item.id === 'nav-team' ? (
                  <Users className="w-4 h-4 text-slate-400 shrink-0" />
                ) : (
                  <LayoutDashboard className="w-4 h-4 text-slate-400 shrink-0" />
                )}
                <div className="min-w-0">
                  <p className="text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                    {item.label}
                  </p>
                  <p className="text-xs text-slate-500 truncate">{item.sub}</p>
                </div>
              </div>
            </button>
          ))}
          {filtered.length === 0 && (
            <div className="p-6 text-center text-xs text-slate-500">Aucun résultat.</div>
          )}
        </div>
      </div>
    </div>
  );
}
