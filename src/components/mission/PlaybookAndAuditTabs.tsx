import { useState } from 'react';
import { CheckCircle2, ShieldCheck } from 'lucide-react';
import { apiRequest } from '../../api/client';
import type { AuditLogEntry, Mission, PlaybookItemStatus } from '../../types';

export function PlaybookTab({
  mission,
  onUpdated,
}: {
  mission: Mission;
  onUpdated: () => Promise<void>;
}) {
  const [naJustification, setNaJustification] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);

  const testedCount = mission.playbookChecks.filter((p) => p.status !== 'not_tested').length;
  const totalCount = mission.playbookChecks.length || 1;
  const coveragePct = Math.round((testedCount / totalCount) * 100);

  const handleStatusChange = async (itemId: string, status: PlaybookItemStatus) => {
    setError(null);
    try {
      await apiRequest(`/api/missions/${mission.id}/playbook/${itemId}`, {
        method: 'PATCH',
        body: JSON.stringify({
          status,
          justification: naJustification[itemId] || '',
        }),
      });
      await onUpdated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur mise à jour playbook');
    }
  };

  return (
    <div className="space-y-4">
      <div className="p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Checklist vivante — Méthodologie uProtek ({mission.missionType})
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Chaque contrôle exécuté ou écarté avec justification alimente la couverture réelle affichée dans le rapport client.
          </p>
        </div>
        <div className="text-right shrink-0">
          <div className="text-lg font-mono font-semibold tabular-nums text-sky-600 dark:text-sky-400">
            {coveragePct}% ({testedCount}/{totalCount})
          </div>
          <div className="w-36 h-2 bg-slate-200 dark:bg-slate-800 rounded-sm overflow-hidden mt-1">
            <div className="h-full bg-sky-500" style={{ width: `${coveragePct}%` }} />
          </div>
        </div>
      </div>

      {error && (
        <div role="alert" className="p-3 rounded-md border border-red-500/40 bg-red-500/10 text-xs text-red-700 dark:text-red-300">
          {error}
        </div>
      )}

      <div className="space-y-2.5">
        {mission.playbookChecks.map((item) => (
          <div
            key={item.itemId}
            className="p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] flex flex-col lg:flex-row lg:items-center justify-between gap-4"
          >
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
                <span className="font-mono text-sky-600 dark:text-sky-400">{item.code}</span>
                <span aria-hidden="true">·</span>
                <span>{item.phase}</span>
                <span aria-hidden="true">·</span>
                <span>{item.standardRef}</span>
              </div>
              <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">{item.title}</p>
              <p className="text-xs text-slate-500">
                Outils : {item.recommendedTools.join(', ')} · Preuve attendue : {item.expectedEvidence}
              </p>
              {item.justification && (
                <p className="text-xs text-amber-600 dark:text-amber-400">
                  Justification N/A : {item.justification}
                </p>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <input
                aria-label={`Justification pour ${item.code}`}
                placeholder="Justification si N/A..."
                value={naJustification[item.itemId] ?? item.justification ?? ''}
                onChange={(e) =>
                  setNaJustification((prev) => ({ ...prev, [item.itemId]: e.target.value }))
                }
                className="w-40 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2 py-1 text-xs"
              />
              <select
                aria-label={`Statut pour ${item.code}`}
                value={item.status}
                onChange={(e) => handleStatusChange(item.itemId, e.target.value as PlaybookItemStatus)}
                className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1 text-xs font-medium"
              >
                <option value="not_tested">Non testé</option>
                <option value="tested_clean">Testé (RAS)</option>
                <option value="finding">Constat remonté</option>
                <option value="not_applicable">Non applicable</option>
              </select>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

export function AuditTab({
  workspaceId,
  auditLogs,
}: {
  workspaceId: string;
  auditLogs: AuditLogEntry[];
}) {
  const [verification, setVerification] = useState<{
    chainValid: boolean;
    brokenIndex: number;
    totalEntriesGlobal: number;
  } | null>(null);

  const handleVerify = async () => {
    const res = await apiRequest<{
      chainValid: boolean;
      brokenIndex: number;
      totalEntriesGlobal: number;
    }>(`/api/workspaces/${workspaceId}/audit/verify`);
    setVerification(res);
  };

  return (
    <div className="space-y-4">
      <div className="p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Journal d&apos;audit horodaté et chaîné (SHA-256)
          </h2>
          <p className="text-xs text-slate-500">
            Enregistrement non modifiable de chaque action, blocage de scope et arrêt d&apos;urgence.
          </p>
        </div>
        <button
          type="button"
          onClick={handleVerify}
          className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
        >
          <ShieldCheck className="w-3.5 h-3.5 text-sky-500" />
          <span>Vérifier l&apos;intégrité SHA-256</span>
        </button>
      </div>

      {verification && (
        <div
          className={`p-3 rounded-md border text-xs flex items-center gap-2 ${
            verification.chainValid
              ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
              : 'border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300'
          }`}
        >
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>
            {verification.chainValid
              ? `Chaîne cryptographique intègre (${verification.totalEntriesGlobal} entrées globales vérifiées).`
              : `Altération détectée à l'index ${verification.brokenIndex}.`}
          </span>
        </div>
      )}

      <div className="border border-slate-200 dark:border-slate-800 rounded-md overflow-hidden bg-white dark:bg-[#121721]">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
              <th className="py-2.5 px-3 font-medium">Horodatage</th>
              <th className="py-2.5 px-3 font-medium">Acteur</th>
              <th className="py-2.5 px-3 font-medium">Action</th>
              <th className="py-2.5 px-3 font-medium">Cible</th>
              <th className="py-2.5 px-3 font-medium">Résultat</th>
              <th className="py-2.5 px-3 font-medium">Empreinte</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono text-[11px]">
            {[...auditLogs].reverse().map((log) => (
              <tr key={log.id}>
                <td className="py-2 px-3 whitespace-nowrap text-slate-500">
                  {new Date(log.timestamp).toLocaleString()}
                </td>
                <td className="py-2 px-3 font-sans text-slate-900 dark:text-slate-100">{log.actorName}</td>
                <td className="py-2 px-3 text-sky-600 dark:text-sky-400">{log.action}</td>
                <td className="py-2 px-3 break-all">{log.target}</td>
                <td
                  className={`py-2 px-3 font-semibold ${
                    log.result === 'blocked' || log.result === 'halted'
                      ? 'text-red-500'
                      : 'text-emerald-500'
                  }`}
                >
                  {log.result}
                </td>
                <td className="py-2 px-3 text-slate-400">{log.entryHash.slice(0, 12)}...</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
