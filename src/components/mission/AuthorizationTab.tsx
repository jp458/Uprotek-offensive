import { useState, type ChangeEvent, type FormEvent } from 'react';
import { CheckCircle2, Lock, ShieldAlert, Upload } from 'lucide-react';
import { apiRequest } from '../../api/client';
import type { AuthorizationForm, Mission } from '../../types';

interface AuthorizationTabProps {
  mission: Mission;
  onUpdated: () => Promise<void>;
}

export function AuthorizationTab({ mission, onUpdated }: AuthorizationTabProps) {
  const existing = mission.authorization;
  const nowIso = new Date().toISOString().slice(0, 16);
  const in30DaysIso = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString().slice(0, 16);

  const [clientLegalName, setClientLegalName] = useState(existing?.clientLegalName ?? '');
  const [clientLegalContact, setClientLegalContact] = useState(existing?.clientLegalContact ?? '');
  const [providerName, setProviderName] = useState(existing?.providerName ?? 'uProtek Offensive');
  const [testerName, setTesterName] = useState(existing?.testerName ?? '');
  const [attestationSigned, setAttestationSigned] = useState(existing?.attestationSigned ?? false);
  const [allowedDomainsText, setAllowedDomainsText] = useState(
    existing?.allowedDomains.join(', ') ?? ''
  );
  const [allowedIpsText, setAllowedIpsText] = useState(existing?.allowedIps.join(', ') ?? '');
  const [allowedMobileIdsText, setAllowedMobileIdsText] = useState(
    existing?.allowedMobileIds.join(', ') ?? ''
  );
  const [exclusionsText, setExclusionsText] = useState(existing?.exclusions.join(', ') ?? '');
  const [allowInternalSandbox, setAllowInternalSandbox] = useState(
    existing?.allowInternalSandbox ?? false
  );
  const [windowStart, setWindowStart] = useState(
    existing?.windowStart ? existing.windowStart.slice(0, 16) : nowIso
  );
  const [windowEnd, setWindowEnd] = useState(
    existing?.windowEnd ? existing.windowEnd.slice(0, 16) : in30DaysIso
  );
  const [emergencyContact, setEmergencyContact] = useState(existing?.emergencyContact ?? '');
  const [noDos, setNoDos] = useState(existing?.constraints.noDos ?? true);
  const [noSocialEngineering, setNoSocialEngineering] = useState(
    existing?.constraints.noSocialEngineering ?? true
  );
  const [noProdDataMutation, setNoProdDataMutation] = useState(
    existing?.constraints.noProdDataMutation ?? true
  );
  const [testAccountsProvided, setTestAccountsProvided] = useState(
    existing?.constraints.testAccountsProvided ?? false
  );
  const [documentFileName, setDocumentFileName] = useState(existing?.documentFileName ?? '');
  const [documentBase64, setDocumentBase64] = useState<string | undefined>(undefined);

  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  // Scope engine tester
  const [probeUrl, setProbeUrl] = useState('https://evil-outofscope.org/login');
  const [probeResult, setProbeResult] = useState<{ allowed: boolean; reasonCode: string; message: string } | null>(
    null
  );

  const handleFileChange = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setDocumentFileName(file.name);
    const buf = await file.arrayBuffer();
    const bytes = new Uint8Array(buf);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
    setDocumentBase64(btoa(binary));
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setMessage(null);
    try {
      const payload: Partial<AuthorizationForm> & { documentBase64?: string } = {
        clientLegalName,
        clientLegalContact,
        providerName,
        testerName,
        attestationSigned,
        allowedDomains: allowedDomainsText
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        allowedIps: allowedIpsText
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        allowedMobileIds: allowedMobileIdsText
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        exclusions: exclusionsText
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        allowInternalSandbox,
        windowStart: new Date(windowStart).toISOString(),
        windowEnd: new Date(windowEnd).toISOString(),
        constraints: {
          noDos,
          noSocialEngineering,
          noProdDataMutation,
          testAccountsProvided,
        },
        emergencyContact,
        documentFileName,
        documentHashSha256: existing?.documentHashSha256 ?? '',
        documentBase64,
      };
      await apiRequest(`/api/missions/${mission.id}/authorization`, {
        method: 'PUT',
        body: JSON.stringify(payload),
      });
      await onUpdated();
      setMessage({
        type: 'ok',
        text: 'Autorisation enregistrée et vérifiée. Les modules offensifs autorisés sont débloqués.',
      });
    } catch (err) {
      setMessage({
        type: 'err',
        text: err instanceof Error ? err.message : 'Erreur de validation',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleTestScope = async () => {
    const res = await apiRequest<{
      check: { allowed: boolean; reasonCode: string; message: string };
    }>(`/api/missions/${mission.id}/scope-check`, {
      method: 'POST',
      body: JSON.stringify({ targetUrl: probeUrl }),
    });
    setProbeResult(res.check);
    await onUpdated();
  };

  const handleFillSandboxTemplate = () => {
    setClientLegalName((prev) => prev || 'IvoirePay SA (Entraînement)');
    setClientLegalContact((prev) => prev || 'Mamadou Touré (RSSI)');
    setProviderName('uProtek Offensive');
    setTesterName((prev) => prev || 'Pentester Junior uProtek');
    setAllowedDomainsText((prev) => prev || 'ivoirepay-exemple.ci, *.ivoirepay-exemple.ci');
    setAllowedMobileIdsText((prev) => prev || 'ci.ivoirepay.mobile.sandbox');
    setExclusionsText((prev) => prev || '/admin/wipe, billing.stripe.com');
    setEmergencyContact((prev) => prev || '+225 07 00 00 00 01 (Astreinte RSSI)');
    setDocumentFileName((prev) => prev || 'ODM_Sandbox_Entrainement_Signe.pdf');
    setAllowInternalSandbox(true);
    setNoDos(true);
    setNoSocialEngineering(true);
    setNoProdDataMutation(true);
  };

  return (
    <div className="space-y-6">
      <div className="p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex items-start gap-3">
          {mission.authorization ? (
            <CheckCircle2 className="w-5 h-5 text-emerald-500 shrink-0 mt-0.5" />
          ) : (
            <Lock className="w-5 h-5 text-amber-500 shrink-0 mt-0.5" />
          )}
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              {mission.authorization
                ? 'Cadre légal validé — Modules offensifs déverrouillés'
                : 'Garde-fou légal actif — Complétez les 4 blocs pour déverrouiller les tests'}
            </h2>
            <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
              Toute requête sortante est bloquée par le moteur de scope tant que l&apos;attestation signée, la pièce jointe et la fenêtre de test ne sont pas valides.
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {!mission.authorization && (
            <button
              type="button"
              onClick={handleFillSandboxTemplate}
              className="px-3 py-1.5 rounded-md border border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300 text-xs font-medium hover:bg-sky-500/20 whitespace-nowrap"
            >
              Pré-remplir modèle Sandbox
            </button>
          )}
          {mission.authorization && (
            <span className="text-xs font-mono text-slate-500">
              Doc SHA-256: {mission.authorization.documentHashSha256.slice(0, 12)}...
            </span>
          )}
        </div>
      </div>

      {message && (
        <div
          role="alert"
          className={`p-3 rounded-md border text-xs ${
            message.type === 'ok'
              ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
              : 'border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300'
          }`}
        >
          {message.text}
        </div>
      )}

      <form
        onSubmit={handleSubmit}
        className="p-6 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] space-y-6"
      >
        {/* Bloc 1 : Parties & Responsables */}
        <fieldset className="space-y-3">
          <legend className="text-xs font-semibold uppercase tracking-wider text-sky-600 dark:text-sky-400">
            1. Parties & Responsables légaux
          </legend>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Identifiez l&apos;entreprise cliente ayant signé l&apos;ordre de mission ainsi que l&apos;opérateur habilité.
          </p>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label htmlFor="auth-client-name" className="block text-xs font-medium mb-1">
                Raison sociale du client *
              </label>
              <input
                id="auth-client-name"
                required
                value={clientLegalName}
                onChange={(e) => setClientLegalName(e.target.value)}
                placeholder="Ex: IvoirePay SA"
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label htmlFor="auth-client-contact" className="block text-xs font-medium mb-1">
                Contact légal côté client *
              </label>
              <input
                id="auth-client-contact"
                required
                value={clientLegalContact}
                onChange={(e) => setClientLegalContact(e.target.value)}
                placeholder="Nom et fonction (ex: Mamadou Touré, RSSI)"
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label htmlFor="auth-provider" className="block text-xs font-medium mb-1">
                Prestataire *
              </label>
              <input
                id="auth-provider"
                required
                value={providerName}
                onChange={(e) => setProviderName(e.target.value)}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label htmlFor="auth-tester" className="block text-xs font-medium mb-1">
                Testeur habilité *
              </label>
              <input
                id="auth-tester"
                required
                value={testerName}
                onChange={(e) => setTesterName(e.target.value)}
                placeholder="Prénom Nom de l'opérateur"
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
              />
            </div>
          </div>
        </fieldset>

        {/* Bloc 2 : Périmètre technique (Scope) */}
        <fieldset className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
          <legend className="text-xs font-semibold uppercase tracking-wider text-sky-600 dark:text-sky-400">
            2. Périmètre technique autorisé (Scope)
          </legend>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Renseignez au moins un domaine, une IP, un identifiant mobile ou activez le sandbox interne. Les exclusions priment toujours sur le scope.
          </p>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label htmlFor="auth-domains" className="block text-xs font-medium mb-1">
                Domaines & sous-domaines autorisés
              </label>
              <input
                id="auth-domains"
                value={allowedDomainsText}
                onChange={(e) => setAllowedDomainsText(e.target.value)}
                placeholder="app.client.ci, *.staging.client.ci"
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm font-mono"
              />
              <p className="text-[11px] text-slate-500 mt-1">
                Séparés par une virgule. Utilisez <code className="font-mono">*.</code> pour inclure les sous-domaines.
              </p>
            </div>
            <div>
              <label htmlFor="auth-ips" className="block text-xs font-medium mb-1">
                Adresses IP autorisées (optionnel)
              </label>
              <input
                id="auth-ips"
                value={allowedIpsText}
                onChange={(e) => setAllowedIpsText(e.target.value)}
                placeholder="203.0.113.10, 198.51.100.24"
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm font-mono"
              />
              <p className="text-[11px] text-slate-500 mt-1">
                Les IP privées/cloud metadata restent bloquées contre le SSRF.
              </p>
            </div>
            <div>
              <label htmlFor="auth-mobile-ids" className="block text-xs font-medium mb-1">
                Identifiants Mobile (Package Name / Bundle ID)
              </label>
              <input
                id="auth-mobile-ids"
                value={allowedMobileIdsText}
                onChange={(e) => setAllowedMobileIdsText(e.target.value)}
                placeholder="ci.ivoirepay.mobile.sandbox"
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm font-mono"
              />
            </div>
            <div>
              <label htmlFor="auth-exclusions" className="block text-xs font-medium mb-1">
                Exclusions explicites (hors scope)
              </label>
              <input
                id="auth-exclusions"
                value={exclusionsText}
                onChange={(e) => setExclusionsText(e.target.value)}
                placeholder="/admin/wipe, billing.stripe.com"
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm font-mono"
              />
              <p className="text-[11px] text-slate-500 mt-1">
                Chemins ou domaines critiques bloqués même si le domaine parent est autorisé.
              </p>
            </div>
          </div>
        </fieldset>

        {/* Bloc 3 : Fenêtre temporelle & Astreinte */}
        <fieldset className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
          <legend className="text-xs font-semibold uppercase tracking-wider text-sky-600 dark:text-sky-400">
            3. Fenêtre d&apos;intervention & Contact d&apos;urgence
          </legend>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <label htmlFor="auth-start" className="block text-xs font-medium mb-1">
                Début de la fenêtre de test *
              </label>
              <input
                id="auth-start"
                type="datetime-local"
                required
                value={windowStart}
                onChange={(e) => setWindowStart(e.target.value)}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm font-mono"
              />
            </div>
            <div>
              <label htmlFor="auth-end" className="block text-xs font-medium mb-1">
                Fin de la fenêtre de test *
              </label>
              <input
                id="auth-end"
                type="datetime-local"
                required
                value={windowEnd}
                onChange={(e) => setWindowEnd(e.target.value)}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm font-mono"
              />
            </div>
            <div>
              <label htmlFor="auth-emergency" className="block text-xs font-medium mb-1">
                Contact d&apos;urgence côté client *
              </label>
              <input
                id="auth-emergency"
                required
                value={emergencyContact}
                onChange={(e) => setEmergencyContact(e.target.value)}
                placeholder="+225 ... / astreinte RSSI"
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm"
              />
            </div>
          </div>
        </fieldset>

        {/* Bloc 4 : Garde-fous, Pièce signée & Attestation */}
        <fieldset className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-4">
          <legend className="text-xs font-semibold uppercase tracking-wider text-sky-600 dark:text-sky-400">
            4. Règles d&apos;engagement, Pièce signée & Attestation
          </legend>

          <div>
            <label htmlFor="auth-doc" className="block text-xs font-medium mb-1">
              Document d&apos;autorisation signé (ordre de mission / contrat) *
            </label>
            <div className="flex items-center gap-2">
              <label
                htmlFor="auth-doc-upload"
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-medium cursor-pointer hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0"
              >
                <Upload className="w-3.5 h-3.5" />
                <span>Téléverser</span>
              </label>
              <input
                id="auth-doc-upload"
                type="file"
                accept=".pdf,.png,.jpg,.txt,.md"
                onChange={handleFileChange}
                className="sr-only"
              />
              <input
                id="auth-doc"
                required
                value={documentFileName}
                onChange={(e) => setDocumentFileName(e.target.value)}
                placeholder="Nom du fichier signé (ex: ODM_Client_2026.pdf)"
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs font-mono"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
            <label className="flex items-center gap-2 cursor-pointer">
              <input type="checkbox" checked={noDos} onChange={(e) => setNoDos(e.target.checked)} />
              <span>Contrainte : aucun test de déni de service (DoS)</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={noSocialEngineering}
                onChange={(e) => setNoSocialEngineering(e.target.checked)}
              />
              <span>Contrainte : aucune ingénierie sociale</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={noProdDataMutation}
                onChange={(e) => setNoProdDataMutation(e.target.checked)}
              />
              <span>Contrainte : aucune modification de données de production</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={testAccountsProvided}
                onChange={(e) => setTestAccountsProvided(e.target.checked)}
              />
              <span>Comptes de test multi-rôles fournis par le client</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer md:col-span-2 p-2.5 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14]">
              <input
                type="checkbox"
                checked={allowInternalSandbox}
                onChange={(e) => setAllowInternalSandbox(e.target.checked)}
              />
              <span>
                Autoriser explicitement la cible d&apos;entraînement locale <code className="font-mono text-sky-600 dark:text-sky-400">/sandbox/vuln-app</code> pour cette mission
              </span>
            </label>
          </div>

          <label className="flex items-start gap-2.5 p-3.5 rounded-md border border-amber-500/40 bg-amber-500/10 text-xs cursor-pointer">
            <input
              type="checkbox"
              required
              checked={attestationSigned}
              onChange={(e) => setAttestationSigned(e.target.checked)}
              className="mt-0.5"
            />
            <span className="font-medium text-slate-900 dark:text-slate-100">
              J&apos;atteste être autorisé par le propriétaire des systèmes ci-dessus à mener ce test d&apos;intrusion dans la fenêtre et le périmètre déclarés.
            </span>
          </label>
        </fieldset>

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={saving}
            className="px-4 py-2 rounded-md bg-sky-600 hover:bg-sky-500 text-white text-sm font-medium disabled:opacity-50"
          >
            {saving ? 'Validation...' : 'Enregistrer et déverrouiller la mission'}
          </button>
        </div>
      </form>

      {/* Interactive Scope Engine Guard Verification */}
      <div className="p-5 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] space-y-3">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
          Vérificateur du moteur de scope (requêtes sortantes)
        </h3>
        <div className="flex flex-col sm:flex-row gap-2">
          <input
            aria-label="URL à tester dans le moteur de scope"
            value={probeUrl}
            onChange={(e) => setProbeUrl(e.target.value)}
            className="flex-1 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs font-mono"
          />
          <button
            type="button"
            onClick={handleTestScope}
            className="px-4 py-2 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            Tester le filtrage Scope
          </button>
        </div>
        {probeResult && (
          <div
            className={`p-3 rounded border text-xs flex items-center gap-2 ${
              probeResult.allowed
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                : 'border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300'
            }`}
          >
            <ShieldAlert className="w-4 h-4 shrink-0" />
            <span>
              <strong className="font-mono">[{probeResult.reasonCode}]</strong> {probeResult.message}
            </span>
          </div>
        )}
      </div>
    </div>
  );
}
