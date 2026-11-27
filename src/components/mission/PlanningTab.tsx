import { useState } from 'react';
import { Check, Cpu, Sparkles } from 'lucide-react';
import { apiRequest } from '../../api/client';
import type { Mission, TestPlanStep } from '../../types';
import { formatPlanEngine, formatPlanRisk } from '../../utils/cweLabels';

const FOCUS_OPTIONS = [
  'Authentification & MFA',
  'Autorisations / BOLA / IDOR',
  'JWT & Session',
  'Injections (SQL/XSS/SSRF)',
  'Logique métier',
  'Configuration & En-têtes',
  'Cryptographie',
  'Stockage & Manifeste Mobile',
];

const PROFILES = [
  'API-first',
  'Fintech / Mobile Money',
  'E-commerce / paiement',
  'SaaS multi-tenant',
  'Portail administratif',
  'Application mobile bancaire',
];

const ORIENTATION_STARTERS = [
  {
    label: 'API Mobile Money / BOLA',
    profile: 'Fintech / Mobile Money',
    orientation:
      "Prioriser les tests BOLA/IDOR sur les identifiants de comptes et transactions, vérifier la signature JWT et l'absence de fuite PII.",
    hypotheses: 'Un endpoint /api/users/{id} ou /transactions/{id} pourrait manquer de vérification de propriétaire.',
    focus: ['Autorisations / BOLA / IDOR', 'JWT & Session', 'Logique métier'],
  },
  {
    label: 'Portail Web Auth & Sessions',
    profile: 'Portail administratif',
    orientation:
      'Contrôler la gestion des cookies de session (HttpOnly/Secure/SameSite), les en-têtes CSP/HSTS, la politique CORS et l’accès sans session.',
    hypotheses: 'Des routes d’administration ou fichiers JS pourraient exposer des chemins internes ou manquer de protection CSRF.',
    focus: ['Authentification & MFA', 'Configuration & En-têtes', 'Injections (SQL/XSS/SSRF)'],
  },
  {
    label: 'Mobile Android (APK / MASVS)',
    profile: 'Application mobile bancaire',
    orientation:
      'Auditer le manifeste Android (debuggable, allowBackup, composants exportés), la config réseau en clair et la présence de secrets statiques.',
    hypotheses: 'Des clés API ou URLs HTTP de préproduction peuvent subsister dans le APK.',
    focus: ['Stockage & Manifeste Mobile', 'Cryptographie', 'JWT & Session'],
  },
];

interface PlanningTabProps {
  mission: Mission;
  onUpdated: () => Promise<void>;
}

export function PlanningTab({ mission, onUpdated }: PlanningTabProps) {
  const [profilePreset, setProfilePreset] = useState(mission.profilePreset);
  const [expertOrientation, setExpertOrientation] = useState(mission.expertOrientation);
  const [focusAreas, setFocusAreas] = useState<string[]>(mission.focusAreas);
  const [expertHypotheses, setExpertHypotheses] = useState(mission.expertHypotheses);
  const [reasoning, setReasoning] = useState<string | null>(null);
  const [generating, setGenerating] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const toggleFocus = (area: string) => {
    setFocusAreas((prev) => (prev.includes(area) ? prev.filter((a) => a !== area) : [...prev, area]));
  };

  const applyStarter = (starter: (typeof ORIENTATION_STARTERS)[number]) => {
    setProfilePreset(starter.profile);
    setExpertOrientation(starter.orientation);
    setExpertHypotheses(starter.hypotheses);
    setFocusAreas(starter.focus);
  };

  const handleSaveOrientation = async () => {
    setSaving(true);
    setError(null);
    try {
      await apiRequest(`/api/missions/${mission.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          profilePreset,
          expertOrientation,
          focusAreas,
          expertHypotheses,
        }),
      });
      await onUpdated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur sauvegarde');
    } finally {
      setSaving(false);
    }
  };

  const handleGenerateAiPlan = async () => {
    setGenerating(true);
    setError(null);
    try {
      await apiRequest(`/api/missions/${mission.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          profilePreset,
          expertOrientation,
          focusAreas,
          expertHypotheses,
        }),
      });
      const res = await apiRequest<{ reasoning: string; testPlan: TestPlanStep[] }>(
        `/api/missions/${mission.id}/ai-plan`,
        { method: 'POST' }
      );
      setReasoning(res.reasoning);
      await onUpdated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur orchestrateur Gemini');
    } finally {
      setGenerating(false);
    }
  };

  const toggleStepApproval = async (stepId: string) => {
    const updatedPlan = mission.testPlan.map((s) =>
      s.id === stepId ? { ...s, approved: !s.approved } : s
    );
    await apiRequest(`/api/missions/${mission.id}`, {
      method: 'PATCH',
      body: JSON.stringify({ testPlan: updatedPlan }),
    });
    await onUpdated();
  };

  return (
    <div className="space-y-6">
      <div className="p-6 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Orientation méthodologique de la mission
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Choisissez un modèle rapide ou rédigez vos consignes pour générer le plan de test structuré.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleSaveOrientation}
              disabled={saving}
              className="px-3 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              {saving ? 'Sauvegarde...' : 'Enregistrer consignes'}
            </button>
            <button
              type="button"
              onClick={handleGenerateAiPlan}
              disabled={generating || !mission.authorization}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium disabled:opacity-50"
            >
              <Sparkles className="w-3.5 h-3.5" />
              <span>{generating ? 'Orchestration Gemini...' : 'Générer le plan de test IA'}</span>
            </button>
          </div>
        </div>

        {/* Modèles rapides pour juniors */}
        <div className="p-3.5 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] space-y-2">
          <p className="text-xs font-medium text-slate-700 dark:text-slate-300">
            Modèles d&apos;orientation rapides (1 clic) :
          </p>
          <div className="flex flex-wrap gap-2">
            {ORIENTATION_STARTERS.map((st) => (
              <button
                key={st.label}
                type="button"
                onClick={() => applyStarter(st)}
                className="px-2.5 py-1 rounded border border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300 text-xs font-medium hover:bg-sky-500/20"
              >
                {st.label}
              </button>
            ))}
          </div>
        </div>

        {error && (
          <div role="alert" className="p-3 rounded-md border border-red-500/40 bg-red-500/10 text-xs text-red-700 dark:text-red-300">
            {error}
          </div>
        )}

        <fieldset className="space-y-4">
          <legend className="text-xs font-semibold uppercase tracking-wider text-sky-600 dark:text-sky-400">
            1. Contexte applicatif & Hypothèses
          </legend>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label htmlFor="plan-profile" className="block text-xs font-medium mb-1">
                Profil cible prédéfini
              </label>
              <select
                id="plan-profile"
                value={profilePreset}
                onChange={(e) => setProfilePreset(e.target.value)}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
              >
                {PROFILES.map((p) => (
                  <option key={p} value={p}>
                    {p}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="plan-hypo" className="block text-xs font-medium mb-1">
                Hypothèses de terrain (pistes à vérifier)
              </label>
              <input
                id="plan-hypo"
                value={expertHypotheses}
                onChange={(e) => setExpertHypotheses(e.target.value)}
                placeholder="Ex: endpoint /debug oublié ou absence de vérification d'ownership..."
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
              />
            </div>
          </div>
        </fieldset>

        <fieldset className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2">
          <legend className="text-xs font-semibold uppercase tracking-wider text-sky-600 dark:text-sky-400">
            2. Consigne libre pour l&apos;orchestrateur
          </legend>
          <label htmlFor="plan-orient" className="sr-only">
            Consigne libre (langage naturel)
          </label>
          <textarea
            id="plan-orient"
            rows={3}
            value={expertOrientation}
            onChange={(e) => setExpertOrientation(e.target.value)}
            placeholder="Ex: Concentre-toi sur les droits d'accès entre le rôle client et le rôle gestionnaire, et vérifie la validation des JWT."
            className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
          />
        </fieldset>

        <fieldset className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2">
          <legend className="text-xs font-semibold uppercase tracking-wider text-sky-600 dark:text-sky-400">
            3. Axes techniques prioritaires
          </legend>
          <div className="flex flex-wrap gap-2">
            {FOCUS_OPTIONS.map((area) => {
              const active = focusAreas.includes(area);
              return (
                <button
                  key={area}
                  type="button"
                  onClick={() => toggleFocus(area)}
                  className={`px-3 py-1.5 rounded-md text-xs border transition-colors ${
                    active
                      ? 'border-sky-500 bg-sky-500/15 text-sky-700 dark:text-sky-300 font-medium'
                      : 'border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-400 hover:border-slate-400'
                  }`}
                >
                  {area}
                </button>
              );
            })}
          </div>
        </fieldset>
      </div>

      {reasoning && (
        <div className="p-4 rounded-md border border-sky-500/30 bg-sky-500/5 text-xs text-slate-700 dark:text-slate-300">
          <strong className="font-semibold text-sky-700 dark:text-sky-300">Raisonnement de l&apos;orchestrateur :</strong>{' '}
          {reasoning}
        </div>
      )}

      {/* Test Plan Steps */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            4. Plan de test structuré ({mission.testPlan.length} étapes)
          </h3>
          <span className="text-xs text-slate-500">
            Validation humaine obligatoire sur les actions à risque élevé
          </span>
        </div>

        {mission.testPlan.map((step, i) => (
          <div
            key={step.id}
            className="p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] flex flex-col md:flex-row md:items-center justify-between gap-4"
          >
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
                <span className="font-mono text-slate-400">0{i + 1}.</span>
                <span className="font-mono text-sky-600 dark:text-sky-400">{step.playbookRef}</span>
                <span aria-hidden="true">·</span>
                <span className="inline-flex items-center gap-1 font-mono">
                  <Cpu className="w-3 h-3" />
                  {formatPlanEngine(step.engine, step.externalToolName)}
                </span>
                <span aria-hidden="true">·</span>
                <span
                  className={
                    step.riskLevel === 'high_risk'
                      ? 'text-red-500 font-medium'
                      : step.riskLevel === 'moderate'
                        ? 'text-amber-500 font-medium'
                        : 'text-emerald-500 font-medium'
                  }
                >
                  Risque : {formatPlanRisk(step.riskLevel)}
                </span>
              </div>
              <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">{step.title}</p>
              <p className="text-xs text-slate-600 dark:text-slate-400">{step.objective}</p>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              {step.engine === 'external_worker' && (
                <span className="text-[11px] font-mono text-amber-600 dark:text-amber-400">
                  Conteneur externe requis
                </span>
              )}
              <button
                type="button"
                onClick={() => toggleStepApproval(step.id)}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border transition-colors whitespace-nowrap ${
                  step.approved
                    ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                    : 'border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                }`}
              >
                <Check className="w-3.5 h-3.5" />
                <span>{step.approved ? 'Approuvée' : 'Valider étape'}</span>
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
