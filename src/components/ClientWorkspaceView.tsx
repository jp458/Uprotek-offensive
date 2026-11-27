import { useCallback, useEffect, useState, type FormEvent } from 'react';
import {
  Archive,
  ExternalLink,
  Eye,
  FileText,
  Globe,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  ShieldCheck,
  Smartphone,
  Trash2,
} from 'lucide-react';
import { apiRequest, downloadAuthenticatedFile } from '../api/client';
import type {
  AssetEnvironment,
  AssetKind,
  ClientAsset,
  ClientWorkspace,
  Finding,
  IntrusionLevel,
  Language,
  Mission,
  PublishedReport,
} from '../types';
import { formatMissionStatus, formatMissionType } from '../utils/cweLabels';
import { SEVERITY_COLORS, SEVERITY_LABELS } from '../utils/i18n';
import type { ActiveRoute } from './Sidebar';

interface WorkspaceBundle {
  workspace: ClientWorkspace;
  assets: ClientAsset[];
  missions: Mission[];
  findings: Finding[];
  reports: PublishedReport[];
  vaultSecrets: Array<{
    id: string;
    label: string;
    roleContext: string;
    createdAt: string;
    wipeOnClose: boolean;
    maskedPreview: string;
  }>;
}

interface ClientWorkspaceViewProps {
  workspaceId: string;
  language: Language;
  onNavigate: (route: ActiveRoute) => void;
  onWorkspaceUpdated: () => void;
}

export function ClientWorkspaceView({
  workspaceId,
  language,
  onNavigate,
  onWorkspaceUpdated,
}: ClientWorkspaceViewProps) {
  const [bundle, setBundle] = useState<WorkspaceBundle | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<'missions' | 'assets' | 'reports' | 'vault'>('missions');

  // New Asset state
  const [showAssetForm, setShowAssetForm] = useState(false);
  const [assetName, setAssetName] = useState('');
  const [assetKind, setAssetKind] = useState<AssetKind>('web');
  const [assetTarget, setAssetTarget] = useState('');
  const [assetEnv, setAssetEnv] = useState<AssetEnvironment>('staging');

  // New Mission state
  const [showMissionForm, setShowMissionForm] = useState(false);
  const [missionTitle, setMissionTitle] = useState('');
  const [missionType, setMissionType] = useState<'web' | 'api' | 'mobile_android' | 'mobile_ios'>('web');
  const [missionAssetId, setMissionAssetId] = useState('');
  const [missionLevel, setMissionLevel] = useState<IntrusionLevel>(2);
  const [missionPreset, setMissionPreset] = useState('SaaS multi-tenant');
  const [missionOrientation, setMissionOrientation] = useState('');

  // Vault state
  const [secretLabel, setSecretLabel] = useState('');
  const [secretRole, setSecretRole] = useState('role:standard');
  const [secretValue, setSecretValue] = useState('');
  const [revealedSecrets, setRevealedSecrets] = useState<Record<string, string>>({});

  // Shared report viewer
  const [sharedPreview, setSharedPreview] = useState<{
    clientName: string;
    missionTitle: string;
    report: PublishedReport;
    findings: Finding[];
  } | null>(null);

  // Mission delete confirmation state
  const [confirmDeleteMissionId, setConfirmDeleteMissionId] = useState<string | null>(null);
  const [deletingMissionId, setDeletingMissionId] = useState<string | null>(null);

  const loadWorkspace = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiRequest<WorkspaceBundle>(`/api/workspaces/${workspaceId}`);
      setBundle(res);
      if (res.assets.length > 0 && !missionAssetId) {
        setMissionAssetId(res.assets[0].id);
      }
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur de chargement');
    } finally {
      setLoading(false);
    }
  }, [workspaceId, missionAssetId]);

  useEffect(() => {
    loadWorkspace();
  }, [loadWorkspace]);

  const isFr = language === 'fr';

  const handleAddAsset = async (e: FormEvent) => {
    e.preventDefault();
    try {
      await apiRequest(`/api/workspaces/${workspaceId}/assets`, {
        method: 'POST',
        body: JSON.stringify({
          name: assetName,
          kind: assetKind,
          target: assetTarget,
          environment: assetEnv,
        }),
      });
      setAssetName('');
      setAssetTarget('');
      setShowAssetForm(false);
      await loadWorkspace();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur ajout actif');
    }
  };

  const handleCreateMission = async (e: FormEvent) => {
    e.preventDefault();
    try {
      const created = await apiRequest<Mission>(`/api/workspaces/${workspaceId}/missions`, {
        method: 'POST',
        body: JSON.stringify({
          title: missionTitle,
          missionType,
          targetAssetId: missionAssetId,
          intrusionLevel: missionLevel,
          profilePreset: missionPreset,
          expertOrientation: missionOrientation,
        }),
      });
      setShowMissionForm(false);
      setMissionTitle('');
      onNavigate({ view: 'mission', missionId: created.id, workspaceId });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur création mission');
    }
  };

  const handleStoreSecret = async (e: FormEvent) => {
    e.preventDefault();
    try {
      await apiRequest(`/api/workspaces/${workspaceId}/vault`, {
        method: 'POST',
        body: JSON.stringify({
          label: secretLabel,
          roleContext: secretRole,
          plaintextSecret: secretValue,
          wipeOnClose: true,
        }),
      });
      setSecretLabel('');
      setSecretValue('');
      await loadWorkspace();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur coffre');
    }
  };

  const handleRevealSecret = async (secretId: string) => {
    try {
      const res = await apiRequest<{ plaintext: string }>(
        `/api/workspaces/${workspaceId}/vault/${secretId}/reveal`,
        { method: 'POST' }
      );
      setRevealedSecrets((prev) => ({ ...prev, [secretId]: res.plaintext }));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur déchiffrement');
    }
  };

  const handleCloneRetest = async (missionId: string) => {
    try {
      const res = await apiRequest<{ mission: Mission }>(`/api/missions/${missionId}/retest`, {
        method: 'POST',
      });
      onNavigate({ view: 'mission', missionId: res.mission.id, workspaceId });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur retest');
    }
  };

  const handleArchiveWorkspace = async () => {
    try {
      await apiRequest(`/api/workspaces/${workspaceId}/archive`, { method: 'POST' });
      onWorkspaceUpdated();
      await loadWorkspace();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur archivage');
    }
  };

  const handleDeleteMission = async (missionId: string) => {
    setDeletingMissionId(missionId);
    try {
      await apiRequest(`/api/missions/${missionId}`, { method: 'DELETE' });
      setConfirmDeleteMissionId(null);
      onWorkspaceUpdated();
      await loadWorkspace();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur suppression mission');
    } finally {
      setDeletingMissionId(null);
    }
  };

  const handleOpenSharePreview = async (token: string) => {
    try {
      const data = await apiRequest<{
        clientName: string;
        missionTitle: string;
        report: PublishedReport;
        findings: Finding[];
      }>(`/api/shared-report/${token}`);
      setSharedPreview(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Lien invalide');
    }
  };

  if (loading) {
    return (
      <div className="p-8 max-w-6xl mx-auto">
        <div className="h-32 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] animate-pulse" />
      </div>
    );
  }

  if (error && !bundle) {
    return (
      <div className="p-8 max-w-4xl mx-auto">
        <div role="alert" className="p-5 rounded-md border border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300 text-sm">
          {error}
        </div>
      </div>
    );
  }

  if (!bundle) return null;
  const { workspace, assets, missions, findings, reports, vaultSecrets } = bundle;

  return (
    <div className="p-6 lg:p-8 max-w-6xl mx-auto space-y-6">
      {error && (
        <div role="alert" className="p-3 rounded-md border border-red-500/40 bg-red-500/10 text-xs text-red-700 dark:text-red-300">
          {error}
        </div>
      )}

      {/* Client Header */}
      <div className="border-b border-slate-200 dark:border-slate-800 pb-6 flex flex-col lg:flex-row lg:items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <span>{workspace.sector}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono">{workspace.contractRef}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono">AES-256:{workspace.encryptionKeyFingerprint}</span>
            <span aria-hidden="true">·</span>
            <span>Rétention {workspace.retentionDays}j</span>
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100 mt-1">
            {workspace.name}
          </h1>
          <p className="text-xs text-slate-600 dark:text-slate-400 mt-1.5">
            Contact : {workspace.primaryContact} ({workspace.contactEmail || 'non renseigné'}) ·{' '}
            {workspace.communicationRules}
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {!workspace.archived && (
            <button
              type="button"
              onClick={() => setShowMissionForm(true)}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-sky-600 hover:bg-sky-500 text-white text-sm font-medium transition-colors whitespace-nowrap"
            >
              <Plus className="w-4 h-4" />
              <span>{isFr ? 'Nouvelle mission' : 'New Engagement'}</span>
            </button>
          )}
          {!workspace.archived && (
            <button
              type="button"
              onClick={handleArchiveWorkspace}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              <Archive className="w-3.5 h-3.5" />
              <span>{isFr ? 'Clôturer & Purger coffre' : 'Archive & Wipe Vault'}</span>
            </button>
          )}
        </div>
      </div>

      {/* Sub-navigation Tabs */}
      <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 dark:bg-[#121721] border border-slate-200 dark:border-slate-800 rounded-md w-fit">
        {(
          [
            ['missions', `${isFr ? 'Missions' : 'Engagements'} (${missions.length})`],
            ['assets', `${isFr ? 'Actifs Web & Mobile' : 'Web & Mobile Assets'} (${assets.length})`],
            ['reports', `${isFr ? 'Rapports remis' : 'Delivered Reports'} (${reports.length})`],
            ['vault', `${isFr ? 'Coffre chiffré' : 'Encrypted Vault'} (${vaultSecrets.length})`],
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => setActiveTab(key)}
            className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
              activeTab === key
                ? 'bg-white dark:bg-[#1C2433] text-slate-900 dark:text-slate-100 border border-slate-200 dark:border-slate-700'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* New Mission Form Drawer */}
      {showMissionForm && (
        <form
          onSubmit={handleCreateMission}
          className="p-5 rounded-md border border-sky-500/40 bg-white dark:bg-[#121721] space-y-5"
        >
          <div className="flex items-start justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                {isFr ? 'Créer une mission (autorisation requise avant exécution)' : 'Create Engagement'}
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Définissez d&apos;abord la cible à auditer, puis le playbook méthodologique et le niveau d&apos;intrusion autorisé.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setShowMissionForm(false)}
              className="text-xs text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 shrink-0"
            >
              Annuler
            </button>
          </div>

          <fieldset className="space-y-3 border border-slate-200 dark:border-slate-800 rounded-md p-4">
            <legend className="px-1.5 text-xs font-semibold text-sky-600 dark:text-sky-400">
              1. Identification &amp; Actif cible
            </legend>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label htmlFor="mis-title" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Titre de la mission *
                </label>
                <input
                  id="mis-title"
                  required
                  value={missionTitle}
                  onChange={(e) => setMissionTitle(e.target.value)}
                  placeholder="Ex: Audit application mobile Android v3"
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
                />
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                  Nom court qui apparaîtra sur le rapport livré au client.
                </p>
              </div>
              <div>
                <label htmlFor="mis-asset" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Actif cible du client *
                </label>
                <select
                  id="mis-asset"
                  required
                  value={missionAssetId}
                  onChange={(e) => setMissionAssetId(e.target.value)}
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
                >
                  {assets.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name} ({a.target})
                    </option>
                  ))}
                </select>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                  Sélectionnez l&apos;actif Web, API ou Mobile à tester.
                </p>
              </div>
            </div>
          </fieldset>

          <fieldset className="space-y-3 border border-slate-200 dark:border-slate-800 rounded-md p-4">
            <legend className="px-1.5 text-xs font-semibold text-sky-600 dark:text-sky-400">
              2. Méthodologie &amp; Niveau d&apos;intrusion
            </legend>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label htmlFor="mis-type" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Playbook uProtek
                </label>
                <select
                  id="mis-type"
                  value={missionType}
                  onChange={(e) => setMissionType(e.target.value as any)}
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
                >
                  <option value="web">Web Applicatif (OWASP WSTG)</option>
                  <option value="api">API REST / GraphQL (OWASP API Top 10)</option>
                  <option value="mobile_android">Mobile Android (OWASP MASVS v2)</option>
                  <option value="mobile_ios">Mobile iOS (OWASP MASVS v2)</option>
                </select>
              </div>
              <div>
                <label htmlFor="mis-level" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Niveau d&apos;intrusion autorisé
                </label>
                <select
                  id="mis-level"
                  value={missionLevel}
                  onChange={(e) => setMissionLevel(Number(e.target.value) as IntrusionLevel)}
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
                >
                  <option value={1}>1 — Passif (OSINT &amp; configuration)</option>
                  <option value={2}>2 — Actif non intrusif (recommandé par défaut)</option>
                  <option value={3}>3 — Exploitation contrôlée (PoC minimale)</option>
                  <option value={4}>4 — Red Team avancé (validation humaine stricte)</option>
                </select>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                  En cas de doute ou sur un environnement sensible, commencez au niveau 1 ou 2.
                </p>
              </div>
              <div>
                <label htmlFor="mis-preset" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Profil applicatif
                </label>
                <select
                  id="mis-preset"
                  value={missionPreset}
                  onChange={(e) => setMissionPreset(e.target.value)}
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
                >
                  <option value="Fintech / Mobile Money">Fintech / Mobile Money</option>
                  <option value="SaaS multi-tenant">SaaS multi-tenant</option>
                  <option value="E-commerce / paiement">E-commerce / paiement</option>
                  <option value="Portail administratif">Portail administratif</option>
                  <option value="Application mobile bancaire">Application mobile bancaire</option>
                </select>
              </div>
              <div>
                <label htmlFor="mis-orient" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Consigne d&apos;orientation initiale (optionnel)
                </label>
                <input
                  id="mis-orient"
                  value={missionOrientation}
                  onChange={(e) => setMissionOrientation(e.target.value)}
                  placeholder="Ex: Focus JWT, séparation client/gestionnaire..."
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
                />
              </div>
            </div>
          </fieldset>

          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowMissionForm(false)}
              className="px-4 py-2 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              Annuler
            </button>
            <button
              type="submit"
              className="px-4 py-2 rounded-md bg-sky-600 hover:bg-sky-500 text-white text-sm font-medium"
            >
              Créer la mission
            </button>
          </div>
        </form>
      )}

      {/* TAB: MISSIONS */}
      {activeTab === 'missions' && (
        <div className="space-y-3">
          {missions.map((m) => {
            const mFindings = findings.filter((f) => f.missionId === m.id && f.status !== 'false_positive');
            const tested = m.playbookChecks.filter((p) => p.status !== 'not_tested').length;
            const total = m.playbookChecks.length || 1;
            const isConfirmingDelete = confirmDeleteMissionId === m.id;
            const isDeletingThis = deletingMissionId === m.id;
            return (
              <div
                key={m.id}
                className="p-5 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] flex flex-col md:flex-row md:items-center justify-between gap-4"
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                    <span className="font-mono text-sky-600 dark:text-sky-400">{m.code}</span>
                    <span aria-hidden="true">·</span>
                    <span>{formatMissionType(m.missionType, language)}</span>
                    <span aria-hidden="true">·</span>
                    <span>{formatMissionStatus(m.status, language)}</span>
                    <span aria-hidden="true">·</span>
                    <span>Niveau {m.intrusionLevel}/4</span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums">
                      Playbook {tested}/{total}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums">{mFindings.length} constats</span>
                  </div>
                  <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">{m.title}</h3>
                  <p className="text-xs text-slate-600 dark:text-slate-400">
                    {m.authorization
                      ? `Autorisé jusqu'au ${new Date(m.authorization.windowEnd).toLocaleDateString()} (${m.authorization.documentFileName})`
                      : 'En attente du formulaire d’autorisation signé'}
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  {!isConfirmingDelete ? (
                    <button
                      type="button"
                      onClick={() => setConfirmDeleteMissionId(m.id)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-medium text-slate-600 dark:text-slate-300 hover:border-red-500/60 hover:text-red-600 dark:hover:text-red-400 whitespace-nowrap"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      <span>Supprimer</span>
                    </button>
                  ) : (
                    <div className="inline-flex items-center gap-1.5 px-2 py-1 rounded-md border border-red-500/50 bg-red-500/10">
                      <button
                        type="button"
                        disabled={isDeletingThis}
                        onClick={() => handleDeleteMission(m.id)}
                        className="px-2.5 py-1 rounded bg-red-600 hover:bg-red-500 text-white text-xs font-semibold whitespace-nowrap"
                      >
                        {isDeletingThis ? 'Suppression...' : 'Confirmer'}
                      </button>
                      <button
                        type="button"
                        disabled={isDeletingThis}
                        onClick={() => setConfirmDeleteMissionId(null)}
                        className="px-2 py-1 rounded text-xs text-slate-600 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-800"
                      >
                        Annuler
                      </button>
                    </div>
                  )}
                  <button
                    type="button"
                    onClick={() => handleCloneRetest(m.id)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    <span>Retest</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => onNavigate({ view: 'mission', missionId: m.id, workspaceId })}
                    className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium whitespace-nowrap"
                  >
                    <ShieldCheck className="w-3.5 h-3.5" />
                    <span>{isFr ? 'Ouvrir console' : 'Open Console'}</span>
                  </button>
                </div>
              </div>
            );
          })}
          {missions.length === 0 && (
            <div className="p-8 text-center border border-slate-200 dark:border-slate-800 rounded-md text-xs text-slate-500">
              Aucune mission créée pour ce client. Ajoutez un actif puis démarrez une mission.
            </div>
          )}
        </div>
      )}

      {/* TAB: ASSETS */}
      {activeTab === 'assets' && (
        <div className="space-y-4">
          <div className="flex justify-end">
            <button
              type="button"
              onClick={() => setShowAssetForm(!showAssetForm)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Ajouter un actif</span>
            </button>
          </div>

          {showAssetForm && (
            <form
              onSubmit={handleAddAsset}
              className="p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] space-y-3"
            >
              <p className="text-xs font-semibold text-slate-700 dark:text-slate-200">
                Déclarer une cible client (Web, API ou Mobile)
              </p>
              <div className="grid grid-cols-1 md:grid-cols-4 gap-3 items-end">
                <div>
                  <label htmlFor="asset-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Nom de l&apos;actif *
                  </label>
                  <input
                    id="asset-name"
                    required
                    placeholder="Ex: API Paiements v2"
                    value={assetName}
                    onChange={(e) => setAssetName(e.target.value)}
                    className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
                  />
                </div>
                <div>
                  <label htmlFor="asset-kind" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Type d&apos;actif
                  </label>
                  <select
                    id="asset-kind"
                    value={assetKind}
                    onChange={(e) => setAssetKind(e.target.value as AssetKind)}
                    className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
                  >
                    <option value="web">Application Web</option>
                    <option value="api">API REST / GraphQL</option>
                    <option value="mobile_android">Mobile Android (APK)</option>
                    <option value="mobile_ios">Mobile iOS (IPA)</option>
                    <option value="domain">Domaine</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="asset-target" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    URL, domaine ou package ID *
                  </label>
                  <input
                    id="asset-target"
                    required
                    placeholder="Ex: https://staging.client.tld"
                    value={assetTarget}
                    onChange={(e) => setAssetTarget(e.target.value)}
                    className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm font-mono"
                  />
                </div>
                <div className="flex gap-2 items-end">
                  <div className="flex-1">
                    <label htmlFor="asset-env" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                      Environnement
                    </label>
                    <select
                      id="asset-env"
                      value={assetEnv}
                      onChange={(e) => setAssetEnv(e.target.value as AssetEnvironment)}
                      className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2 py-2 text-sm"
                    >
                      <option value="staging">Recette</option>
                      <option value="uat">Préprod</option>
                      <option value="production">Prod</option>
                      <option value="sandbox">Sandbox</option>
                    </select>
                  </div>
                  <button
                    type="submit"
                    className="px-3 py-2 rounded-md bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium shrink-0"
                  >
                    Enregistrer
                  </button>
                </div>
              </div>
            </form>
          )}

          <div className="border border-slate-200 dark:border-slate-800 rounded-md overflow-hidden bg-white dark:bg-[#121721]">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500">
                  <th className="py-2.5 px-4 font-medium">Actif</th>
                  <th className="py-2.5 px-4 font-medium">Type</th>
                  <th className="py-2.5 px-4 font-medium">Cible / Identifiant</th>
                  <th className="py-2.5 px-4 font-medium">Env.</th>
                  <th className="py-2.5 px-4 font-medium">Statut autorisation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {assets.map((a) => (
                  <tr key={a.id}>
                    <td className="py-2.5 px-4 font-medium text-slate-900 dark:text-slate-100">
                      <span className="inline-flex items-center gap-2">
                        {a.kind.startsWith('mobile') ? (
                          <Smartphone className="w-4 h-4 text-sky-500" />
                        ) : (
                          <Globe className="w-4 h-4 text-sky-500" />
                        )}
                        {a.name}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 text-xs font-mono text-slate-500">{a.kind}</td>
                    <td className="py-2.5 px-4 text-xs font-mono text-slate-700 dark:text-slate-300">{a.target}</td>
                    <td className="py-2.5 px-4 text-xs">{a.environment}</td>
                    <td className="py-2.5 px-4 text-xs">{a.authorizationStatus}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB: REPORTS */}
      {activeTab === 'reports' && (
        <div className="space-y-3">
          {reports.map((r) => (
            <div
              key={r.id}
              className="p-5 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] flex flex-col md:flex-row md:items-center justify-between gap-4"
            >
              <div>
                <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                  <span className="font-mono">v{r.version}</span>
                  <span aria-hidden="true">·</span>
                  <span>{r.language.toUpperCase()}</span>
                  <span aria-hidden="true">·</span>
                  <span className={r.reviewStatus === 'approved' ? 'text-emerald-500 font-medium' : 'text-amber-500 font-medium'}>
                    {r.reviewStatus === 'approved' ? 'Relecture validée' : 'BROUILLON (relecture requise)'}
                  </span>
                </div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mt-1 flex items-center gap-2">
                  <FileText className="w-4 h-4 text-sky-500" />
                  {r.title}
                </h3>
                <p className="text-xs text-slate-500 mt-1 font-mono">
                  Lien client sécurisé (expire le {new Date(r.shareExpiresAt).toLocaleDateString()})
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => handleOpenSharePreview(r.shareToken)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <ExternalLink className="w-3.5 h-3.5" />
                  <span>Vue client partagée</span>
                </button>
                <button
                  type="button"
                  onClick={() =>
                    downloadAuthenticatedFile(`/api/reports/${r.id}/export?format=pdf&lang=${r.language}`, `${r.id}.pdf`)
                  }
                  className="px-3 py-1.5 rounded-md bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium"
                >
                  PDF
                </button>
                <button
                  type="button"
                  onClick={() =>
                    downloadAuthenticatedFile(`/api/reports/${r.id}/export?format=docx&lang=${r.language}`, `${r.id}.docx`)
                  }
                  className="px-3 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-medium"
                >
                  DOCX
                </button>
              </div>
            </div>
          ))}
          {reports.length === 0 && (
            <div className="p-8 text-center border border-slate-200 dark:border-slate-800 rounded-md text-xs text-slate-500">
              Aucun rapport généré pour ce client. Générez le rapport depuis la console d&apos;une mission.
            </div>
          )}
        </div>
      )}

      {/* TAB: ENCRYPTED VAULT */}
      {activeTab === 'vault' && (
        <div className="space-y-4">
          <form
            onSubmit={handleStoreSecret}
            className="p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] space-y-3"
          >
            <p className="text-xs font-semibold text-slate-700 dark:text-slate-200">
              Stocker un compte de test ou jeton dans le coffre AES-256-GCM du client
            </p>
            <div className="grid grid-cols-1 md:grid-cols-4 gap-3 items-end">
              <div>
                <label htmlFor="vault-label" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Libellé du secret *
                </label>
                <input
                  id="vault-label"
                  required
                  placeholder="Ex: Jeton compte gestionnaire"
                  value={secretLabel}
                  onChange={(e) => setSecretLabel(e.target.value)}
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label htmlFor="vault-role" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Contexte / rôle associé *
                </label>
                <input
                  id="vault-role"
                  required
                  placeholder="Ex: role:admin"
                  value={secretRole}
                  onChange={(e) => setSecretRole(e.target.value)}
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm font-mono"
                />
              </div>
              <div>
                <label htmlFor="vault-secret" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Secret / Jeton / Mot de passe *
                </label>
                <input
                  id="vault-secret"
                  required
                  type="password"
                  placeholder="Valeur confidentielle"
                  value={secretValue}
                  onChange={(e) => setSecretValue(e.target.value)}
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm font-mono"
                />
              </div>
              <button
                type="submit"
                className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-md bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium h-[38px]"
              >
                <Lock className="w-3.5 h-3.5" />
                <span>Chiffrer AES-256-GCM</span>
              </button>
            </div>
          </form>

          <div className="space-y-2">
            {vaultSecrets.map((sec) => (
              <div
                key={sec.id}
                className="p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] flex items-center justify-between gap-4"
              >
                <div>
                  <p className="text-sm font-medium text-slate-900 dark:text-slate-100 flex items-center gap-2">
                    <KeyRound className="w-4 h-4 text-sky-500" />
                    {sec.label}
                  </p>
                  <p className="text-xs font-mono text-slate-500 mt-1">
                    {sec.roleContext} · {revealedSecrets[sec.id] ?? sec.maskedPreview}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => handleRevealSecret(sec.id)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <Eye className="w-3.5 h-3.5" />
                  <span>Déchiffrer</span>
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Shared Client Report Modal */}
      {sharedPreview && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <div className="w-full max-w-3xl max-h-[85vh] overflow-y-auto rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#121721] p-6 space-y-5">
            <div className="flex items-start justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
              <div>
                <p className="text-xs font-mono text-sky-600 dark:text-sky-400">
                  Portail de livraison sécurisé uProtek (lecture seule, sans compte)
                </p>
                <h2 className="text-lg font-bold text-slate-900 dark:text-slate-100 mt-1">
                  {sharedPreview.clientName} — {sharedPreview.missionTitle}
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setSharedPreview(null)}
                className="px-3 py-1.5 rounded border border-slate-300 dark:border-slate-700 text-xs"
              >
                Fermer
              </button>
            </div>
            {sharedPreview.report.reviewStatus !== 'approved' && (
              <div className="p-3 rounded border border-red-500/40 bg-red-500/10 text-xs font-semibold text-red-600 dark:text-red-300">
                BROUILLON — En attente de validation finale par un second consultant
              </div>
            )}
            <p className="text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
              {sharedPreview.report.executiveSummaryFr}
            </p>
            <div className="space-y-3">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Constats validés ({sharedPreview.findings.length})
              </h3>
              {sharedPreview.findings.map((f) => (
                <div key={f.id} className="p-4 rounded border border-slate-200 dark:border-slate-800 space-y-1.5">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-mono">{f.referenceCode}</span>
                    <span className={`px-2 py-0.5 rounded border text-xs font-medium ${SEVERITY_COLORS[f.severity]}`}>
                      {SEVERITY_LABELS[language][f.severity]} · CVSS {f.cvssScore}
                    </span>
                  </div>
                  <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">{f.title}</p>
                  <p className="text-xs text-slate-600 dark:text-slate-400">{f.recommendation}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
