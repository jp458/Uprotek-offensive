import { useState } from 'react';
import { CheckCircle2, Download, FileText, Sparkles } from 'lucide-react';
import { apiRequest, downloadAuthenticatedFile } from '../../api/client';
import type {
  ClientWorkspace,
  Finding,
  Language,
  Mission,
  PublishedReport,
} from '../../types';
import { SEVERITY_COLORS, SEVERITY_LABELS } from '../../utils/i18n';

interface ReportTabProps {
  workspace?: ClientWorkspace;
  mission: Mission;
  findings: Finding[];
  reports: PublishedReport[];
  onUpdated: () => Promise<void>;
}

export function ReportTab({
  workspace,
  mission,
  findings,
  reports,
  onUpdated,
}: ReportTabProps) {
  const [reportLang, setReportLang] = useState<Language>('fr');
  const [generating, setGenerating] = useState(false);
  const [reviewComment, setReviewComment] = useState('');
  const [error, setError] = useState<string | null>(null);

  const latestReport = reports[0] ?? null;
  const confirmedFindings = findings.filter(
    (f) => f.status !== 'false_positive' && (f.confidence === 'confirmed' || Boolean(f.humanValidatedBy))
  );
  const testedCount = mission.playbookChecks.filter((p) => p.status !== 'not_tested').length;
  const totalCount = mission.playbookChecks.length || 1;
  const coveragePct = Math.round((testedCount / totalCount) * 100);

  const handleGenerate = async (useAiSummary: boolean) => {
    setGenerating(true);
    setError(null);
    try {
      await apiRequest(`/api/missions/${mission.id}/reports`, {
        method: 'POST',
        body: JSON.stringify({ language: reportLang, useAiSummary }),
      });
      await onUpdated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur génération rapport');
    } finally {
      setGenerating(false);
    }
  };

  const handleApproveReport = async (reportId: string) => {
    setError(null);
    try {
      await apiRequest(`/api/reports/${reportId}/approve`, {
        method: 'POST',
        body: JSON.stringify({ reviewComment }),
      });
      setReviewComment('');
      await onUpdated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur validation relecture');
    }
  };

  return (
    <div className="space-y-6">
      <div className="p-5 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Générateur de livrable client ({confirmedFindings.length} constats validés / {findings.length} total)
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Seuls les constats confirmés ou validés humainement entrent dans le corps principal du rapport.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Langue du rapport"
            value={reportLang}
            onChange={(e) => setReportLang(e.target.value as Language)}
            className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5 text-xs font-medium"
          >
            <option value="fr">Français (FR)</option>
            <option value="en">English (EN)</option>
          </select>
          <button
            type="button"
            disabled={generating}
            onClick={() => handleGenerate(false)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <FileText className="w-3.5 h-3.5" />
            <span>Générer brouillon structuré</span>
          </button>
          <button
            type="button"
            disabled={generating}
            onClick={() => handleGenerate(true)}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium disabled:opacity-50"
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>{generating ? 'Rédaction...' : 'Générer synthèse IA (Gemini)'}</span>
          </button>
        </div>
      </div>

      {error && (
        <div role="alert" className="p-3 rounded-md border border-red-500/40 bg-red-500/10 text-xs text-red-700 dark:text-red-300">
          {error}
        </div>
      )}

      {latestReport ? (
        <div className="space-y-5">
          {/* Review Gate & Binary Exports */}
          <div className="p-5 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] space-y-4">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
              <div>
                <div className="flex items-center gap-2 text-xs">
                  <span className="font-mono text-sky-600 dark:text-sky-400">v{latestReport.version}</span>
                  <span aria-hidden="true">·</span>
                  <span
                    className={
                      latestReport.reviewStatus === 'approved'
                        ? 'text-emerald-600 dark:text-emerald-400 font-semibold'
                        : 'text-red-600 dark:text-red-400 font-semibold'
                    }
                  >
                    {latestReport.reviewStatus === 'approved'
                      ? `Relecture croisée validée par ${latestReport.reviewedBy}`
                      : 'BROUILLON — Filigrane actif jusqu’à relecture humaine'}
                  </span>
                </div>
                <p className="text-xs text-slate-500 mt-1 font-mono">
                  Token de partage client : {latestReport.shareToken.slice(0, 16)}...
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {(['pdf', 'docx', 'html', 'json', 'sarif'] as const).map((fmt) => (
                  <button
                    key={fmt}
                    type="button"
                    onClick={() =>
                      downloadAuthenticatedFile(
                        `/api/reports/${latestReport.id}/export?format=${fmt}&lang=${reportLang}`,
                        `${mission.code}-${reportLang}.${fmt === 'sarif' ? 'sarif.json' : fmt}`
                      )
                    }
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium uppercase ${
                      fmt === 'pdf'
                        ? 'bg-sky-600 hover:bg-sky-500 text-white'
                        : 'border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                    }`}
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>{fmt}</span>
                  </button>
                ))}
              </div>
            </div>

            {latestReport.reviewStatus !== 'approved' && (
              <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row gap-2">
                <input
                  placeholder="Note de relecture croisée..."
                  value={reviewComment}
                  onChange={(e) => setReviewComment(e.target.value)}
                  className="flex-1 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-1.5 text-xs"
                />
                <button
                  type="button"
                  onClick={() => handleApproveReport(latestReport.id)}
                  className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-md bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium whitespace-nowrap"
                >
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  <span>Valider la relecture finale</span>
                </button>
              </div>
            )}
          </div>

          {/* 11-Section Structured Preview */}
          <div className="p-8 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] space-y-6">
            {latestReport.reviewStatus !== 'approved' && (
              <div className="p-3 rounded border border-red-500/40 bg-red-500/10 text-center text-xs font-bold tracking-wide text-red-600 dark:text-red-300">
                {reportLang === 'fr' ? 'BROUILLON — DOCUMENT DE TRAVAIL NON VALIDÉ' : 'DRAFT — PENDING PEER REVIEW'}
              </div>
            )}

            <div className="border-b border-slate-200 dark:border-slate-800 pb-4">
              <p className="text-xs font-mono text-sky-600 dark:text-sky-400">uProtek · Confidentiel</p>
              <h3 className="text-xl font-bold text-slate-900 dark:text-slate-100 mt-1">
                {workspace?.name} — {mission.title} ({mission.code})
              </h3>
              <p className="text-xs text-slate-500 mt-1">
                Version {latestReport.version} · {reportLang.toUpperCase()} · Couverture playbook : {coveragePct}%
              </p>
            </div>

            <div className="space-y-2">
              <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                {reportLang === 'fr' ? '2. Déclaration d’autorisation et de périmètre' : '2. Authorization & Scope'}
              </h4>
              {mission.authorization ? (
                <p className="text-xs text-slate-600 dark:text-slate-400 font-mono">
                  {mission.authorization.clientLegalName} · Testeur: {mission.authorization.testerName} · Niveau {mission.intrusionLevel}/4 · Scope:{' '}
                  {[...mission.authorization.allowedDomains, ...mission.authorization.allowedMobileIds].join(', ') || 'Sandbox'} · Exclusions:{' '}
                  {mission.authorization.exclusions.join(', ') || '-'}
                </p>
              ) : (
                <p className="text-xs text-amber-500">Autorisation incomplète.</p>
              )}
            </div>

            <div className="space-y-2">
              <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                {reportLang === 'fr' ? '3. Synthèse de direction' : '3. Executive Summary'}
              </h4>
              <p className="text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
                {reportLang === 'fr' ? latestReport.executiveSummaryFr : latestReport.executiveSummaryEn}
              </p>
            </div>

            <div className="space-y-3">
              <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                {reportLang === 'fr'
                  ? `6. Constats détaillés (${confirmedFindings.length})`
                  : `6. Detailed Findings (${confirmedFindings.length})`}
              </h4>
              {confirmedFindings.map((f) => (
                <div key={f.id} className="p-4 rounded border border-slate-200 dark:border-slate-800 space-y-1.5 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-slate-500">{f.referenceCode} · {f.cweId} · ISO {f.iso27001Controls.join(', ')}</span>
                    <span className={`px-2 py-0.5 rounded border font-medium ${SEVERITY_COLORS[f.severity]}`}>
                      {SEVERITY_LABELS[reportLang][f.severity]} · CVSS {f.cvssScore}
                    </span>
                  </div>
                  <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    {reportLang === 'fr' ? f.title : f.titleEn || f.title}
                  </p>
                  <p className="text-slate-600 dark:text-slate-400">
                    {reportLang === 'fr' ? f.technicalDescription : f.technicalDescriptionEn || f.technicalDescription}
                  </p>
                  <p className="text-slate-700 dark:text-slate-300">
                    <strong>{reportLang === 'fr' ? 'Recommandation :' : 'Recommendation:'}</strong>{' '}
                    {reportLang === 'fr' ? f.recommendation : f.recommendationEn || f.recommendation}
                  </p>
                </div>
              ))}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
              <div>
                <h4 className="font-semibold text-slate-900 dark:text-slate-100 mb-1.5">
                  {reportLang === 'fr' ? '9. Points positifs observés' : '9. Positive Observations'}
                </h4>
                <ul className="space-y-1 text-slate-600 dark:text-slate-400 list-disc pl-4">
                  {(reportLang === 'fr' ? latestReport.positivePointsFr : latestReport.positivePointsEn).map((p, i) => (
                    <li key={i}>{p}</li>
                  ))}
                </ul>
              </div>
              <div>
                <h4 className="font-semibold text-slate-900 dark:text-slate-100 mb-1.5">
                  {reportLang === 'fr' ? '10. Limites du test' : '10. Assessment Limitations'}
                </h4>
                <ul className="space-y-1 text-slate-600 dark:text-slate-400 list-disc pl-4">
                  {(reportLang === 'fr' ? latestReport.limitationsFr : latestReport.limitationsEn).map((l, i) => (
                    <li key={i}>{l}</li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        </div>
      ) : (
        <div className="p-8 text-center rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] text-xs text-slate-500">
          Aucun rapport généré pour cette mission. Cliquez sur « Générer brouillon structuré » pour prévisualiser et exporter.
        </div>
      )}
    </div>
  );
}
