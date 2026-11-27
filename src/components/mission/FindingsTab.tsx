import { useState, type FormEvent } from 'react';
import { CheckCircle2, Plus, ShieldCheck } from 'lucide-react';
import { apiRequest } from '../../api/client';
import type {
  Finding,
  FindingConfidence,
  FindingSeverity,
  FindingStatus,
  Language,
  Mission,
} from '../../types';
import {
  calculateCvssV40Score,
  DEFAULT_CVSS_V40,
  parseCvssV40Vector,
  type CvssMetricsV40,
} from '../../utils/cvss';
import { SEVERITY_COLORS, SEVERITY_LABELS } from '../../utils/i18n';
import { CWE_HELP_CATALOG, getCweHelp } from '../../utils/cweLabels';

interface FindingsTabProps {
  mission: Mission;
  findings: Finding[];
  language: Language;
  onUpdated: () => Promise<void>;
}

export function FindingsTab({ mission, findings, language, onUpdated }: FindingsTabProps) {
  const [selectedId, setSelectedId] = useState<string | null>(findings[0]?.id ?? null);
  const [severityFilter, setSeverityFilter] = useState<'all' | FindingSeverity>('all');
  const [showCreate, setShowCreate] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Manual finding creation form
  const [newTitle, setNewTitle] = useState('');
  const [newCwe, setNewCwe] = useState('CWE-639');
  const [newAsset, setNewAsset] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [newImpact, setNewImpact] = useState('');
  const [newEvidence, setNewEvidence] = useState('');
  const [newRec, setNewRec] = useState('');
  const [cvssMetrics, setCvssMetrics] = useState<CvssMetricsV40>(DEFAULT_CVSS_V40);

  const selected = findings.find((f) => f.id === selectedId) ?? findings[0] ?? null;

  const filtered = findings.filter((f) =>
    severityFilter === 'all' ? true : f.severity === severityFilter
  );

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    const calc = calculateCvssV40Score(cvssMetrics);
    try {
      const created = await apiRequest<Finding>(`/api/missions/${mission.id}/findings`, {
        method: 'POST',
        body: JSON.stringify({
          title: newTitle,
          cweId: newCwe,
          affectedAsset: newAsset || mission.targetAssetId,
          cvssVersion: '4.0',
          cvssVector: calc.vector,
          cvssScore: calc.score,
          severity: calc.severity,
          technicalDescription: newDesc,
          businessImpact: newImpact,
          evidenceSummary: newEvidence,
          recommendation: newRec,
          confidence: 'confirmed',
          status: 'confirmed',
        }),
      });
      setShowCreate(false);
      setNewTitle('');
      setNewDesc('');
      setNewEvidence('');
      setNewRec('');
      setSelectedId(created.id);
      await onUpdated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur création constat');
    }
  };

  const handlePatchFinding = async (findingId: string, patch: Record<string, unknown>) => {
    setError(null);
    try {
      await apiRequest(`/api/findings/${findingId}`, {
        method: 'PATCH',
        body: JSON.stringify(patch),
      });
      await onUpdated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur mise à jour constat');
    }
  };

  const handleRecalcCvss = async (f: Finding, key: keyof CvssMetricsV40, val: string) => {
    const parsed = parseCvssV40Vector(f.cvssVector);
    const updated = { ...parsed, [key]: val } as CvssMetricsV40;
    const calc = calculateCvssV40Score(updated);
    await handlePatchFinding(f.id, {
      cvssVector: calc.vector,
      cvssScore: calc.score,
      severity: calc.severity,
    });
  };

  return (
    <div className="space-y-5">
      {error && (
        <div role="alert" className="p-3 rounded-md border border-red-500/40 bg-red-500/10 text-xs text-red-700 dark:text-red-300">
          {error}
        </div>
      )}

      {/* Filter & Add Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 dark:bg-[#121721] border border-slate-200 dark:border-slate-800 rounded-md">
          {(['all', 'critical', 'high', 'medium', 'low', 'info'] as const).map((sev) => (
            <button
              key={sev}
              type="button"
              onClick={() => setSeverityFilter(sev)}
              className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap ${
                severityFilter === sev
                  ? 'bg-white dark:bg-[#1C2433] text-slate-900 dark:text-slate-100 border border-slate-200 dark:border-slate-700'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              {sev === 'all' ? `Tous (${findings.length})` : SEVERITY_LABELS[language][sev]}
            </button>
          ))}
        </div>

        <button
          type="button"
          onClick={() => setShowCreate(!showCreate)}
          className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium whitespace-nowrap"
        >
          <Plus className="w-3.5 h-3.5" />
          <span>Ajouter un constat manuel</span>
        </button>
      </div>

      {showCreate && (
        <form
          onSubmit={handleCreate}
          className="p-6 rounded-md border border-sky-500/40 bg-white dark:bg-[#121721] space-y-6"
        >
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Nouveau constat manuel (CWE vérifié &amp; CVSS v4.0 guidé)
              </h3>
              <p className="text-xs text-slate-500">
                Renseignez les 3 blocs ci-dessous. Chaque champ guide la rédaction pour un rapport client homogène.
              </p>
            </div>
            <button
              type="button"
              onClick={() => {
                const help = getCweHelp(newCwe);
                if (help) {
                  if (!newImpact) setNewImpact(help.defaultImpactFr);
                  if (!newRec) setNewRec(help.defaultRecommendationFr);
                }
              }}
              className="px-3 py-1.5 rounded border border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300 text-xs font-medium hover:bg-sky-500/20 whitespace-nowrap shrink-0"
            >
              Pré-remplir impact &amp; remédiation ({newCwe})
            </button>
          </div>

          {/* Bloc 1 : Identification & CWE */}
          <fieldset className="space-y-3">
            <legend className="text-xs font-semibold uppercase tracking-wider text-sky-600 dark:text-sky-400">
              1. Identification &amp; Classification CWE
            </legend>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="md:col-span-2">
                <label htmlFor="finding-title" className="block text-xs font-medium mb-1">
                  Titre clair du constat *
                </label>
                <input
                  id="finding-title"
                  required
                  placeholder="Ex: Accès aux données d'un autre client via /api/users/{id} (BOLA)"
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label htmlFor="finding-cwe" className="block text-xs font-medium mb-1">
                  Faiblesse CWE vérifiée *
                </label>
                <select
                  id="finding-cwe"
                  value={newCwe}
                  onChange={(e) => setNewCwe(e.target.value)}
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs"
                >
                  {CWE_HELP_CATALOG.map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.labelFr}
                    </option>
                  ))}
                </select>
                {getCweHelp(newCwe) && (
                  <p className="text-[11px] text-sky-600 dark:text-sky-400 mt-1">
                    Conseil terrain : {getCweHelp(newCwe)?.juniorTipFr}
                  </p>
                )}
              </div>
              <div>
                <label htmlFor="finding-asset" className="block text-xs font-medium mb-1">
                  Actif / Endpoint / Écran affecté
                </label>
                <input
                  id="finding-asset"
                  placeholder="Ex: GET /api/users/1002 ou AndroidManifest.xml"
                  value={newAsset}
                  onChange={(e) => setNewAsset(e.target.value)}
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs font-mono"
                />
              </div>
            </div>
          </fieldset>

          {/* Bloc 2 : Description, Impact, Preuve & Remédiation */}
          <fieldset className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
            <legend className="text-xs font-semibold uppercase tracking-wider text-sky-600 dark:text-sky-400">
              2. Analyse Technique, Preuve &amp; Remédiation
            </legend>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label htmlFor="finding-desc" className="block text-xs font-medium mb-1">
                  Description technique (ce qui a été observé) *
                </label>
                <textarea
                  id="finding-desc"
                  required
                  rows={3}
                  placeholder="Décrivez le mécanisme fautif (ex: l'API accepte un ID arbitraire sans vérifier req.user.id)..."
                  value={newDesc}
                  onChange={(e) => setNewDesc(e.target.value)}
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs"
                />
              </div>
              <div>
                <label htmlFor="finding-impact" className="block text-xs font-medium mb-1">
                  Impact métier (risque concret pour le client) *
                </label>
                <textarea
                  id="finding-impact"
                  required
                  rows={3}
                  placeholder="Conséquence business (ex: consultation des soldes et téléphones de tous les clients)..."
                  value={newImpact}
                  onChange={(e) => setNewImpact(e.target.value)}
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs"
                />
              </div>
              <div>
                <label htmlFor="finding-evidence" className="block text-xs font-medium mb-1">
                  Preuve minimale reproductible (HTTP / Extrait) *
                </label>
                <textarea
                  id="finding-evidence"
                  required
                  rows={3}
                  placeholder="GET /api/users/1002 HTTP/1.1 -> 200 OK { id: 1002, balance: ... }"
                  value={newEvidence}
                  onChange={(e) => setNewEvidence(e.target.value)}
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs font-mono"
                />
              </div>
              <div>
                <label htmlFor="finding-rec" className="block text-xs font-medium mb-1">
                  Recommandation corrective actionnable *
                </label>
                <textarea
                  id="finding-rec"
                  required
                  rows={3}
                  placeholder="Correctif précis attendu côté code/config..."
                  value={newRec}
                  onChange={(e) => setNewRec(e.target.value)}
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs"
                />
              </div>
            </div>
          </fieldset>

          {/* Bloc 3 : Calculateur CVSS v4.0 guidé */}
          <fieldset className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
            <legend className="text-xs font-semibold uppercase tracking-wider text-sky-600 dark:text-sky-400">
              3. Évaluation CVSS v4.0 guidée
            </legend>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
              <div>
                <label htmlFor="cvss-av" className="block text-slate-600 dark:text-slate-400 mb-1">
                  Vecteur d&apos;attaque (AV)
                </label>
                <select
                  id="cvss-av"
                  value={cvssMetrics.AV}
                  onChange={(e) => setCvssMetrics({ ...cvssMetrics, AV: e.target.value as any })}
                  className="w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5"
                >
                  <option value="N">Réseau / Internet (N)</option>
                  <option value="A">Réseau adjacent (A)</option>
                  <option value="L">Accès local (L)</option>
                  <option value="P">Accès physique (P)</option>
                </select>
              </div>
              <div>
                <label htmlFor="cvss-pr" className="block text-slate-600 dark:text-slate-400 mb-1">
                  Privilèges requis (PR)
                </label>
                <select
                  id="cvss-pr"
                  value={cvssMetrics.PR}
                  onChange={(e) => setCvssMetrics({ ...cvssMetrics, PR: e.target.value as any })}
                  className="w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5"
                >
                  <option value="N">Aucun — Anonyme (N)</option>
                  <option value="L">Compte standard (L)</option>
                  <option value="H">Compte admin (H)</option>
                </select>
              </div>
              <div>
                <label htmlFor="cvss-vc" className="block text-slate-600 dark:text-slate-400 mb-1">
                  Fuite Confidentialité (VC)
                </label>
                <select
                  id="cvss-vc"
                  value={cvssMetrics.VC}
                  onChange={(e) => setCvssMetrics({ ...cvssMetrics, VC: e.target.value as any })}
                  className="w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5"
                >
                  <option value="H">Élevée — Données critiques (H)</option>
                  <option value="L">Limitée (L)</option>
                  <option value="N">Aucune (N)</option>
                </select>
              </div>
              <div>
                <label htmlFor="cvss-vi" className="block text-slate-600 dark:text-slate-400 mb-1">
                  Impact Intégrité (VI)
                </label>
                <select
                  id="cvss-vi"
                  value={cvssMetrics.VI}
                  onChange={(e) => setCvssMetrics({ ...cvssMetrics, VI: e.target.value as any })}
                  className="w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5"
                >
                  <option value="H">Élevé — Modification totale (H)</option>
                  <option value="L">Limité (L)</option>
                  <option value="N">Aucun (N)</option>
                </select>
              </div>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
              <span className="text-xs font-mono text-sky-600 dark:text-sky-400">
                Score calculé : CVSS {calculateCvssV40Score(cvssMetrics).score} ({SEVERITY_LABELS[language][calculateCvssV40Score(cvssMetrics).severity]})
              </span>
              <button
                type="submit"
                className="px-4 py-2 rounded-md bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium"
              >
                Enregistrer le constat
              </button>
            </div>
          </fieldset>
        </form>
      )}

      {/* Split List + Detail Editor */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        <div className="lg:col-span-5 space-y-2">
          {filtered.map((f) => {
            const active = selected?.id === f.id;
            return (
              <button
                key={f.id}
                type="button"
                onClick={() => setSelectedId(f.id)}
                className={`w-full text-left p-4 rounded-md border transition-colors space-y-1.5 ${
                  active
                    ? 'border-sky-500 bg-sky-500/5 dark:bg-[#172030]'
                    : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] hover:border-slate-300 dark:hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-mono text-slate-500">{f.referenceCode}</span>
                  <span className={`px-2 py-0.5 rounded border text-[11px] font-medium ${SEVERITY_COLORS[f.severity]}`}>
                    {SEVERITY_LABELS[language][f.severity]} · {f.cvssScore}
                  </span>
                </div>
                <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">{f.title}</p>
                <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
                  <span className="font-mono">{f.cweId}</span>
                  <span aria-hidden="true">·</span>
                  <span>
                    Confiance :{' '}
                    <strong
                      className={
                        f.confidence === 'confirmed'
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : 'text-amber-600 dark:text-amber-400'
                      }
                    >
                      {f.confidence === 'confirmed'
                        ? 'Confirmé'
                        : f.confidence === 'probable'
                          ? 'Probable'
                          : 'À vérifier'}
                    </strong>
                  </span>
                  {f.manuallyModified && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span>Édité</span>
                    </>
                  )}
                </div>
              </button>
            );
          })}
          {filtered.length === 0 && (
            <div className="p-6 text-center rounded-md border border-slate-200 dark:border-slate-800 text-xs text-slate-500">
              Aucun constat dans cette catégorie.
            </div>
          )}
        </div>

        {/* Finding Detail & Human Validation Editor */}
        <div className="lg:col-span-7 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] p-5">
          {selected ? (
            <div className="space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-4">
                <div>
                  <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
                    <span className="font-mono text-sky-600 dark:text-sky-400">{selected.referenceCode}</span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono">{selected.cweId}</span>
                    <span aria-hidden="true">·</span>
                    <span>{selected.owaspCategory}</span>
                    {selected.masvsControl && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono">{selected.masvsControl}</span>
                      </>
                    )}
                  </div>
                  <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100 mt-1">
                    {selected.title}
                  </h3>
                </div>
                <button
                  type="button"
                  onClick={() => handlePatchFinding(selected.id, { validateHuman: true })}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border whitespace-nowrap ${
                    selected.humanValidatedBy
                      ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                      : 'bg-sky-600 hover:bg-sky-500 text-white border-transparent'
                  }`}
                >
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  <span>
                    {selected.humanValidatedBy
                      ? `Validé (${selected.humanValidatedBy})`
                      : 'Valider pour le rapport'}
                  </span>
                </button>
              </div>

              {/* Status & Confidence Controls */}
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                <div>
                  <label className="block text-slate-500 mb-1">Statut du constat</label>
                  <select
                    value={selected.status}
                    onChange={(e) =>
                      handlePatchFinding(selected.id, { status: e.target.value as FindingStatus })
                    }
                    className="w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5"
                  >
                    <option value="new">Nouveau</option>
                    <option value="confirmed">Confirmé</option>
                    <option value="remediated">Corrigé</option>
                    <option value="retest_ok">Retest OK</option>
                    <option value="risk_accepted">Risque accepté</option>
                    <option value="false_positive">Faux positif</option>
                  </select>
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">Niveau de confiance</label>
                  <select
                    value={selected.confidence}
                    onChange={(e) =>
                      handlePatchFinding(selected.id, { confidence: e.target.value as FindingConfidence })
                    }
                    className="w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5"
                  >
                    <option value="confirmed">Confirmé (avec preuve)</option>
                    <option value="probable">Probable (validation requise)</option>
                    <option value="to_verify">À vérifier</option>
                  </select>
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">Priorité de remédiation</label>
                  <select
                    value={selected.remediationEffort}
                    onChange={(e) =>
                      handlePatchFinding(selected.id, { remediationEffort: e.target.value })
                    }
                    className="w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5"
                  >
                    <option value="quick_win">Action rapide (Quick Win)</option>
                    <option value="short_term">Court terme</option>
                    <option value="long_term">Long terme</option>
                  </select>
                </div>
              </div>

              <p className="text-[11px] text-slate-500">
                Seuls les constats avec confiance <strong>Confirmé</strong> ou bouton <strong>Valider pour le rapport</strong> actif entrent dans le rapport client.
              </p>

              {/* CVSS Vector & Compliance Mapping */}
              <div className="p-3 rounded bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-slate-800 space-y-2 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-slate-700 dark:text-slate-300">
                    {selected.cvssVector}
                  </span>
                  <span className="font-mono font-semibold text-sky-600 dark:text-sky-400">
                    Score {selected.cvssScore}
                  </span>
                </div>
                {selected.cvssVersion === '4.0' && (
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1">
                    {(
                      [
                        ['AV', 'Vecteur (AV)', { N: 'Réseau (N)', A: 'Adjacent (A)', L: 'Local (L)', P: 'Physique (P)' }],
                        ['PR', 'Privilèges (PR)', { N: 'Aucun (N)', L: 'Faible (L)', H: 'Admin (H)' }],
                        ['VC', 'Confidentialité (VC)', { H: 'Élevée (H)', L: 'Limitée (L)', N: 'Aucune (N)' }],
                        ['VI', 'Intégrité (VI)', { H: 'Élevée (H)', L: 'Limitée (L)', N: 'Aucune (N)' }],
                      ] as const
                    ).map(([metric, label, optsMap]) => {
                      const parsed = parseCvssV40Vector(selected.cvssVector);
                      return (
                        <label key={metric} className="block text-[11px]">
                          <span className="block text-slate-500 mb-0.5">{label}</span>
                          <select
                            value={parsed[metric]}
                            onChange={(e) => handleRecalcCvss(selected, metric, e.target.value)}
                            className="w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#121721] px-1.5 py-1"
                          >
                            {Object.entries(optsMap).map(([code, text]) => (
                              <option key={code} value={code}>
                                {text}
                              </option>
                            ))}
                          </select>
                        </label>
                      );
                    })}
                  </div>
                )}
                <div className="text-[11px] text-slate-500 pt-1">
                  ISO 27001: {selected.iso27001Controls.join(', ')} · PCI DSS: {selected.pciDssControls.join(', ')}
                  {selected.mitreAttackId ? ` · MITRE: ${selected.mitreAttackId}` : ''}
                </div>
              </div>

              <div className="space-y-3 text-xs">
                <div>
                  <p className="font-semibold text-slate-700 dark:text-slate-300 mb-1">Description technique</p>
                  <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
                    {selected.technicalDescription}
                  </p>
                </div>
                <div>
                  <p className="font-semibold text-slate-700 dark:text-slate-300 mb-1">Impact métier</p>
                  <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
                    {selected.businessImpact}
                  </p>
                </div>
                <div>
                  <p className="font-semibold text-slate-700 dark:text-slate-300 mb-1">Preuve vérifiée</p>
                  <pre className="p-3 rounded bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-slate-800 font-mono text-[11px] whitespace-pre-wrap break-all">
                    {selected.evidenceSummary}
                  </pre>
                </div>
                <div>
                  <p className="font-semibold text-slate-700 dark:text-slate-300 mb-1">Recommandation</p>
                  <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
                    {selected.recommendation}
                  </p>
                </div>
              </div>
            </div>
          ) : (
            <div className="py-12 text-center text-xs text-slate-500 flex flex-col items-center gap-2">
              <ShieldCheck className="w-6 h-6 text-slate-400" />
              <p>Sélectionnez un constat pour l&apos;éditer ou le valider.</p>
            </div>
          )}
        </div>
      </div>

      {/* Attack Chains Section */}
      {mission.attackChains.length > 0 && (
        <div className="p-5 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] space-y-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Chaînes d&apos;attaque corrélées ({mission.attackChains.length})
          </h3>
          {mission.attackChains.map((c) => (
            <div key={c.id} className="p-3.5 rounded border border-slate-200 dark:border-slate-800 space-y-1 text-xs">
              <p className="font-semibold text-slate-900 dark:text-slate-100">{c.title}</p>
              <p className="text-slate-600 dark:text-slate-400">{c.description}</p>
              <p className="text-red-600 dark:text-red-400 font-medium">Impact : {c.resultingImpact}</p>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
