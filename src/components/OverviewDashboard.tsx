import { useEffect, useState } from 'react';
import { ArrowRight, Building2, Plus, ShieldCheck } from 'lucide-react';
import { apiRequest } from '../api/client';
import type { ClientWorkspace, FindingSeverity, Language, Mission, UserAccount } from '../types';
import { formatMissionStatus, formatMissionType } from '../utils/cweLabels';
import { SEVERITY_COLORS, SEVERITY_LABELS } from '../utils/i18n';
import type { ActiveRoute } from './Sidebar';

interface OverviewData {
  workspaceCount: number;
  missionCount: number;
  activeMissionsCount: number;
  totalFindingsCount: number;
  severityCounts: Record<FindingSeverity, number>;
  topCwes: Array<{ cweId: string; name: string; count: number }>;
  recentMissions: Mission[];
}

interface OverviewDashboardProps {
  user: UserAccount;
  workspaces: ClientWorkspace[];
  language: Language;
  onNavigate: (route: ActiveRoute) => void;
  onCreateWorkspace: () => void;
}

export function OverviewDashboard({
  user,
  workspaces,
  language,
  onNavigate,
  onCreateWorkspace,
}: OverviewDashboardProps) {
  const [data, setData] = useState<OverviewData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setLoading(true);
    apiRequest<OverviewData>('/api/overview')
      .then((res) => {
        if (active) {
          setData(res);
          setError(null);
        }
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Erreur de chargement');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [user.id, workspaces.length]);

  const isFr = language === 'fr';
  const sevList: FindingSeverity[] = ['critical', 'high', 'medium', 'low', 'info'];
  const totalSev = data
    ? Math.max(
        1,
        sevList.reduce((acc, s) => acc + (data.severityCounts[s] || 0), 0)
      )
    : 1;

  return (
    <div className="p-6 lg:p-8 max-w-6xl mx-auto space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-6">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            {isFr ? 'Pilotage offensif & espaces clients' : 'Offensive Operations & Client Workspaces'}
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            {isFr
              ? 'Chaque client dispose d’un bloc isolé et chiffré regroupant actifs, autorisations, missions et rapports.'
              : 'Each client operates in an isolated, encrypted block containing assets, authorizations, engagements, and reports.'}
          </p>
        </div>
        <button
          type="button"
          onClick={onCreateWorkspace}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-sky-600 hover:bg-sky-500 text-white text-sm font-medium transition-colors whitespace-nowrap shrink-0"
        >
          <Plus className="w-4 h-4" />
          <span>{isFr ? 'Nouvel espace client' : 'New Client Space'}</span>
        </button>
      </div>

      {error && (
        <div className="p-4 rounded-md border border-red-500/40 bg-red-500/10 text-sm text-red-700 dark:text-red-300">
          {error}
        </div>
      )}

      {loading || !data ? (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          {[1, 2, 3, 4].map((n) => (
            <div
              key={n}
              className="h-24 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] animate-pulse"
            />
          ))}
        </div>
      ) : (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721]">
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {isFr ? 'Espaces clients accessibles' : 'Accessible Client Spaces'}
              </p>
              <p className="text-2xl font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100 mt-1">
                {data.workspaceCount}
              </p>
            </div>
            <div className="p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721]">
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {isFr ? 'Missions actives / autorisées' : 'Active / Authorized Engagements'}
              </p>
              <p className="text-2xl font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100 mt-1">
                {data.activeMissionsCount} <span className="text-sm font-normal text-slate-400">/ {data.missionCount}</span>
              </p>
            </div>
            <div className="p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721]">
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {isFr ? 'Constats ouverts / confirmés' : 'Active Findings'}
              </p>
              <p className="text-2xl font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100 mt-1">
                {data.totalFindingsCount}
              </p>
            </div>
            <div className="p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721]">
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {isFr ? 'Critiques & Élevées' : 'Critical & High'}
              </p>
              <p className="text-2xl font-mono font-semibold tabular-nums text-red-600 dark:text-red-400 mt-1">
                {(data.severityCounts.critical || 0) + (data.severityCounts.high || 0)}
              </p>
            </div>
          </div>

          {/* Severity Distribution + Top CWEs */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2 p-5 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {isFr ? 'Répartition des constats par sévérité' : 'Findings Severity Distribution'}
                </h2>
                <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                  {data.totalFindingsCount} total
                </span>
              </div>

              <div className="h-3 w-full rounded-sm bg-slate-100 dark:bg-slate-800 overflow-hidden flex">
                {sevList.map((sev) => {
                  const count = data.severityCounts[sev] || 0;
                  if (count === 0) return null;
                  const pct = (count / totalSev) * 100;
                  const bg =
                    sev === 'critical'
                      ? 'bg-red-600'
                      : sev === 'high'
                        ? 'bg-orange-500'
                        : sev === 'medium'
                          ? 'bg-amber-500'
                          : sev === 'low'
                            ? 'bg-sky-500'
                            : 'bg-slate-400';
                  return <div key={sev} style={{ width: `${pct}%` }} className={bg} title={`${sev}: ${count}`} />;
                })}
              </div>

              <div className="grid grid-cols-5 gap-2 pt-1">
                {sevList.map((sev) => (
                  <div key={sev} className="text-left">
                    <div className="text-xs text-slate-500 dark:text-slate-400">{SEVERITY_LABELS[language][sev]}</div>
                    <div className={`text-lg font-mono font-semibold tabular-nums ${SEVERITY_COLORS[sev].split(' ')[0]}`}>
                      {data.severityCounts[sev] || 0}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="p-5 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721]">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
                {isFr ? 'Faiblesses récurrentes (CWE)' : 'Top Recurring CWEs'}
              </h2>
              {data.topCwes.length === 0 ? (
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {isFr ? 'Aucun constat enregistré.' : 'No findings recorded yet.'}
                </p>
              ) : (
                <ul className="space-y-2.5">
                  {data.topCwes.map((item) => (
                    <li key={item.cweId} className="flex items-start justify-between gap-2 text-xs">
                      <span className="text-slate-700 dark:text-slate-300">
                        <span className="font-mono font-medium text-sky-600 dark:text-sky-400">{item.cweId}</span>
                        {' · '}
                        {item.name}
                      </span>
                      <span className="font-mono tabular-nums text-slate-500 shrink-0">{item.count}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>

          {/* Client Workspaces Grid */}
          <section className="space-y-3">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              {isFr ? 'Blocs clients cloisonnés' : 'Isolated Client Spaces'}
            </h2>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {workspaces.map((ws) => (
                <button
                  key={ws.id}
                  type="button"
                  onClick={() => onNavigate({ view: 'workspace', workspaceId: ws.id })}
                  className="text-left p-5 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] hover:border-sky-500/60 transition-colors group"
                >
                  <div className="flex items-start justify-between gap-4">
                    <div className="flex items-center gap-2.5">
                      <Building2 className="w-4 h-4 text-sky-600 dark:text-sky-400 shrink-0" />
                      <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100 group-hover:text-sky-600 dark:group-hover:text-sky-400 transition-colors">
                        {ws.name}
                      </h3>
                    </div>
                    <ArrowRight className="w-4 h-4 text-slate-400 group-hover:text-sky-500 transition-transform group-hover:translate-x-0.5 shrink-0" />
                  </div>
                  <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                    <span>{ws.sector}</span>
                    <span aria-hidden="true">·</span>
                    <span>{ws.contractRef}</span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono">AES-256:{ws.encryptionKeyFingerprint.slice(0, 8)}</span>
                  </div>
                  <p className="mt-3 text-xs text-slate-600 dark:text-slate-400 line-clamp-1">
                    {ws.primaryContact} · {ws.communicationRules}
                  </p>
                </button>
              ))}
            </div>
          </section>

          {/* Recent Accessible Missions */}
          <section className="space-y-3">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              {isFr ? 'Missions récentes sur vos espaces affectés' : 'Recent Engagements in Assigned Spaces'}
            </h2>
            <div className="border border-slate-200 dark:border-slate-800 rounded-md overflow-hidden bg-white dark:bg-[#121721]">
              <table className="w-full text-left border-collapse text-sm">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 px-4 font-medium">Code</th>
                    <th className="py-2.5 px-4 font-medium">{isFr ? 'Mission' : 'Engagement'}</th>
                    <th className="py-2.5 px-4 font-medium">Type</th>
                    <th className="py-2.5 px-4 font-medium">{isFr ? 'Niveau' : 'Level'}</th>
                    <th className="py-2.5 px-4 font-medium">{isFr ? 'Statut' : 'Status'}</th>
                    <th className="py-2.5 px-4 font-medium text-right">{isFr ? 'Action' : 'Action'}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {data.recentMissions.map((m) => (
                    <tr key={m.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                      <td className="py-2.5 px-4 font-mono text-xs text-slate-600 dark:text-slate-300 whitespace-nowrap">
                        {m.code}
                      </td>
                      <td className="py-2.5 px-4 font-medium text-slate-900 dark:text-slate-100">
                        {m.title}
                      </td>
                      <td className="py-2.5 px-4 text-xs text-slate-600 dark:text-slate-300">
                        {formatMissionType(m.missionType, language)}
                      </td>
                      <td className="py-2.5 px-4 text-xs font-mono tabular-nums text-slate-600 dark:text-slate-300">
                        {m.intrusionLevel}/4
                      </td>
                      <td className="py-2.5 px-4 text-xs">
                        <span className="inline-flex items-center gap-1 font-medium text-slate-700 dark:text-slate-300">
                          <ShieldCheck className="w-3.5 h-3.5 text-sky-500" />
                          {formatMissionStatus(m.status, language)}
                        </span>
                      </td>
                      <td className="py-2.5 px-4 text-right">
                        <button
                          type="button"
                          onClick={() =>
                            onNavigate({ view: 'mission', missionId: m.id, workspaceId: m.workspaceId })
                          }
                          className="text-xs font-medium text-sky-600 dark:text-sky-400 hover:underline whitespace-nowrap"
                        >
                          {isFr ? 'Ouvrir console' : 'Open Console'}
                        </button>
                      </td>
                    </tr>
                  ))}
                  {data.recentMissions.length === 0 && (
                    <tr>
                      <td colSpan={6} className="py-8 text-center text-xs text-slate-500">
                        {isFr
                          ? 'Aucune mission dans les espaces qui vous sont affectés.'
                          : 'No engagements in your assigned client spaces.'}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </div>
  );
}
