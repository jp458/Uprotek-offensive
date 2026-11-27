import { useCallback, useEffect, useState } from 'react';
import { ArrowLeft, ArrowRight, CheckCircle2, Circle, Clock, OctagonAlert, Trash2 } from 'lucide-react';
import { apiRequest } from '../api/client';
import type {
  AuditLogEntry,
  ClientAsset,
  ClientWorkspace,
  Finding,
  Language,
  Mission,
  PublishedReport,
} from '../types';
import { formatMissionStatus } from '../utils/cweLabels';
import type { ActiveRoute } from './Sidebar';
import { AuthorizationTab } from './mission/AuthorizationTab';
import { FindingsTab } from './mission/FindingsTab';
import { OffensiveWorkbenchTab } from './mission/OffensiveWorkbenchTab';
import { PlanningTab } from './mission/PlanningTab';
import { AuditTab, PlaybookTab } from './mission/PlaybookAndAuditTabs';
import { ReportTab } from './mission/ReportTab';

interface MissionBundle {
  mission: Mission;
  workspace: ClientWorkspace;
  asset?: ClientAsset;
  findings: Finding[];
  reports: PublishedReport[];
  auditLogs: AuditLogEntry[];
}

type MissionSubTab =
  | 'authorization'
  | 'planning'
  | 'workbench'
  | 'playbook'
  | 'findings'
  | 'report'
  | 'audit';

interface MissionConsoleProps {
  missionId: string;
  language: Language;
  onNavigate: (route: ActiveRoute) => void;
}

export function MissionConsole({ missionId, language, onNavigate }: MissionConsoleProps) {
  const [bundle, setBundle] = useState<MissionBundle | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<MissionSubTab>('workbench');
  const [stopping, setStopping] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const loadMission = useCallback(async () => {
    try {
      const res = await apiRequest<MissionBundle>(`/api/missions/${missionId}`);
      setBundle(res);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur de chargement mission');
    } finally {
      setLoading(false);
    }
  }, [missionId]);

  useEffect(() => {
    setLoading(true);
    setConfirmDelete(false);
    loadMission();
  }, [loadMission]);

  useEffect(() => {
    if (bundle && !bundle.mission.authorization && tab === 'workbench') {
      setTab('authorization');
    }
  }, [bundle?.mission.id]);

  const handleEmergencyStop = async () => {
    setStopping(true);
    try {
      await apiRequest(`/api/missions/${missionId}/emergency-stop`, { method: 'POST' });
      await loadMission();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Erreur lors de l'arrêt d'urgence");
    } finally {
      setStopping(false);
    }
  };

  const handleDeleteMission = async () => {
    if (!bundle) return;
    setDeleting(true);
    try {
      await apiRequest(`/api/missions/${missionId}`, { method: 'DELETE' });
      onNavigate({ view: 'workspace', workspaceId: bundle.workspace.id });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur lors de la suppression de la mission');
      setDeleting(false);
      setConfirmDelete(false);
    }
  };

  const handleRateLimitChange = async (rps: number) => {
    await apiRequest(`/api/missions/${missionId}`, {
      method: 'PATCH',
      body: JSON.stringify({ rateLimitRps: rps }),
    });
    await loadMission();
  };

  const handleAddTime = async (minutes: number) => {
    if (!bundle) return;
    await apiRequest(`/api/missions/${missionId}`, {
      method: 'PATCH',
      body: JSON.stringify({ timeSpentMinutes: bundle.mission.timeSpentMinutes + minutes }),
    });
    await loadMission();
  };

  if (loading) {
    return (
      <div className="p-8 max-w-7xl mx-auto">
        <div className="h-40 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] animate-pulse" />
      </div>
    );
  }

  if (error && !bundle) {
    return (
      <div className="p-8 max-w-4xl mx-auto">
        <div role="alert" className="p-5 rounded-md border border-red-500/40 bg-red-500/10 text-sm text-red-700 dark:text-red-300">
          {error}
        </div>
      </div>
    );
  }

  if (!bundle) return null;
  const { mission, workspace, asset, findings, reports, auditLogs } = bundle;

  // Guided 4-stage workflow progress for junior pentesters
  const stage1Done = Boolean(mission.authorization);
  const stage2Done = mission.testPlan.length > 0 || Boolean(mission.expertOrientation.trim());
  const stage3Done = mission.playbookChecks.some((c) => c.status !== 'not_tested') || findings.length > 0;
  const stage4Done = reports.length > 0;

  const stages: Array<{ id: number; label: string; done: boolean; targetTab: MissionSubTab }> = [
    { id: 1, label: '1. Autoriser', done: stage1Done, targetTab: 'authorization' },
    { id: 2, label: '2. Planifier', done: stage2Done, targetTab: 'planning' },
    { id: 3, label: '3. Tester & Playbook', done: stage3Done, targetTab: 'workbench' },
    { id: 4, label: '4. Constats & Livrer', done: stage4Done, targetTab: findings.length > 0 ? 'report' : 'findings' },
  ];

  const nextStep: { hint: string; cta: string; targetTab: MissionSubTab } = !stage1Done
    ? {
        hint: "Étape suivante : enregistrez le périmètre et l'attestation signée avant de lancer des tests.",
        cta: 'Aller à 1. Autorisation & Scope',
        targetTab: 'authorization',
      }
    : !stage2Done
      ? {
          hint: 'Étape suivante : cadrez vos axes de test ou choisissez un modèle rapide dans Orientation.',
          cta: 'Aller à 2. Orientation & Plan IA',
          targetTab: 'planning',
        }
      : !stage3Done
        ? {
            hint: 'Étape suivante : inspectez la cible dans la Console Offensive et mettez à jour le Playbook.',
            cta: 'Aller à 3. Console Offensive',
            targetTab: 'workbench',
          }
        : findings.length === 0
          ? {
              hint: 'Étape suivante : rédigez vos constats validés (CWE + score CVSS guidé).',
              cta: 'Aller à 5. Constats',
              targetTab: 'findings',
            }
          : !stage4Done
            ? {
                hint: 'Étape suivante : générez le rapport structuré et lancez la relecture par un pair.',
                cta: 'Aller à 6. Rapport & Export',
                targetTab: 'report',
              }
            : {
                hint: 'Parcours complet : vérifiez la relecture du rapport avant la remise au client.',
                cta: 'Consulter le rapport',
                targetTab: 'report',
              };

  return (
    <div className="flex flex-col min-h-screen">
      {/* Persistent Mission Command Bar with Always-Visible Red Emergency Stop */}
      <div className="sticky top-0 z-30 border-b border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-[#0F141D]/95 backdrop-blur px-6 py-3 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex items-center gap-3 min-w-0">
          <button
            type="button"
            onClick={() => onNavigate({ view: 'workspace', workspaceId: workspace.id })}
            aria-label="Retour à l'espace client"
            className="p-1.5 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0"
          >
            <ArrowLeft className="w-4 h-4" />
          </button>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="truncate">{workspace.name}</span>
              <span aria-hidden="true">/</span>
              <span className="font-mono text-sky-600 dark:text-sky-400">{mission.code}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono">Niveau {mission.intrusionLevel}/4</span>
              <span aria-hidden="true">·</span>
              <span
                className={`font-semibold ${
                  mission.status === 'halted'
                    ? 'text-red-500'
                    : mission.authorization
                      ? 'text-emerald-500'
                      : 'text-amber-500'
                }`}
              >
                {formatMissionStatus(mission.status, language)}
              </span>
            </div>
            <h1 className="text-base font-bold text-slate-900 dark:text-slate-100 truncate">
              {mission.title}
            </h1>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <div className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700 rounded-md px-2.5 py-1.5">
            <span>Débit max:</span>
            <select
              aria-label="Limiteur de débit requêtes par seconde"
              value={mission.rateLimitRps}
              onChange={(e) => handleRateLimitChange(Number(e.target.value))}
              className="bg-white dark:bg-[#121721] text-slate-900 dark:text-slate-100 font-mono font-medium focus:outline-none rounded px-1"
            >
              <option value={1}>1 req/s</option>
              <option value={3}>3 req/s</option>
              <option value={5}>5 req/s</option>
              <option value={10}>10 req/s</option>
            </select>
          </div>

          <button
            type="button"
            onClick={() => handleAddTime(15)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-xs font-mono tabular-nums hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
            title="Ajouter 15 min de suivi mission"
          >
            <Clock className="w-3.5 h-3.5 text-slate-400" />
            <span>{mission.timeSpentMinutes} min (+15)</span>
          </button>

          {!confirmDelete ? (
            <button
              type="button"
              onClick={() => setConfirmDelete(true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-medium text-slate-600 dark:text-slate-300 hover:border-red-500/60 hover:text-red-600 dark:hover:text-red-400 whitespace-nowrap"
              title="Supprimer cette mission"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Supprimer</span>
            </button>
          ) : (
            <div className="inline-flex items-center gap-1.5 px-2 py-1 rounded-md border border-red-500/50 bg-red-500/10">
              <button
                type="button"
                disabled={deleting}
                onClick={handleDeleteMission}
                className="px-2.5 py-1 rounded bg-red-600 hover:bg-red-500 text-white text-xs font-semibold whitespace-nowrap"
              >
                {deleting ? 'Suppression...' : 'Confirmer suppression'}
              </button>
              <button
                type="button"
                disabled={deleting}
                onClick={() => setConfirmDelete(false)}
                className="px-2 py-1 rounded text-xs text-slate-600 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-800"
              >
                Annuler
              </button>
            </div>
          )}

          <button
            type="button"
            disabled={stopping}
            onClick={handleEmergencyStop}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-red-600 hover:bg-red-500 text-white text-xs font-bold tracking-wide transition-colors whitespace-nowrap shrink-0"
          >
            <OctagonAlert className="w-4 h-4" />
            <span>{stopping ? 'Arrêt...' : "Arrêt d'urgence"}</span>
          </button>
        </div>
      </div>

      {/* 4-Stage Guided Workflow Strip for Junior Pentesters */}
      <div className="px-6 py-2.5 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3 text-xs">
          <span className="font-semibold text-slate-500 dark:text-slate-400 uppercase tracking-wider text-[11px]">
            Parcours méthodologique :
          </span>
          {stages.map((st, idx) => (
            <div key={st.id} className="inline-flex items-center gap-2">
              <button
                type="button"
                onClick={() => setTab(st.targetTab)}
                className={`inline-flex items-center gap-1.5 px-2 py-1 rounded transition-colors ${
                  st.done
                    ? 'text-emerald-600 dark:text-emerald-400 font-medium hover:bg-emerald-500/10'
                    : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                }`}
              >
                {st.done ? (
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                ) : (
                  <Circle className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                )}
                <span>{st.label}</span>
              </button>
              {idx < stages.length - 1 && (
                <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                  →
                </span>
              )}
            </div>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2.5 text-xs">
          <span className="text-slate-600 dark:text-slate-400">{nextStep.hint}</span>
          {tab !== nextStep.targetTab && (
            <button
              type="button"
              onClick={() => setTab(nextStep.targetTab)}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-sky-600/10 border border-sky-500/40 text-sky-600 dark:text-sky-400 font-medium hover:bg-sky-600/20 whitespace-nowrap"
            >
              <span>{nextStep.cta}</span>
              <ArrowRight className="w-3 h-3" />
            </button>
          )}
        </div>
      </div>

      {/* Sub-tabs */}
      <div className="px-6 pt-3 border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] flex flex-wrap gap-1">
        {(
          [
            ['authorization', '1. Autorisation & Scope'],
            ['planning', '2. Orientation & Plan IA'],
            ['workbench', '3. Console Offensive & Copilote'],
            ['playbook', '4. Playbook uProtek'],
            ['findings', `5. Constats (${findings.length})`],
            ['report', `6. Rapport & Export (${reports.length})`],
            ['audit', `7. Journal d'Audit (${auditLogs.length})`],
          ] as const
        ).map(([k, label]) => (
          <button
            key={k}
            type="button"
            onClick={() => setTab(k)}
            className={`px-3.5 py-2 text-xs font-medium border-b-2 transition-colors whitespace-nowrap ${
              tab === k
                ? 'border-sky-500 text-sky-600 dark:text-sky-400'
                : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      <div className="p-6 max-w-7xl w-full mx-auto flex-1">
        {error && (
          <div role="alert" className="mb-4 p-3 rounded-md border border-red-500/40 bg-red-500/10 text-xs text-red-700 dark:text-red-300">
            {error}
          </div>
        )}
        {tab === 'authorization' && <AuthorizationTab mission={mission} onUpdated={loadMission} />}
        {tab === 'planning' && <PlanningTab mission={mission} onUpdated={loadMission} />}
        {tab === 'workbench' && (
          <OffensiveWorkbenchTab
            mission={mission}
            asset={asset}
            onUpdated={loadMission}
            onOpenAuthorizationTab={() => setTab('authorization')}
          />
        )}
        {tab === 'playbook' && <PlaybookTab mission={mission} onUpdated={loadMission} />}
        {tab === 'findings' && (
          <FindingsTab
            mission={mission}
            findings={findings}
            language={language}
            onUpdated={loadMission}
          />
        )}
        {tab === 'report' && (
          <ReportTab
            workspace={workspace}
            mission={mission}
            findings={findings}
            reports={reports}
            onUpdated={loadMission}
          />
        )}
        {tab === 'audit' && <AuditTab workspaceId={workspace.id} auditLogs={auditLogs} />}
      </div>
    </div>
  );
}

