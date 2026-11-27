import { useState, type ChangeEvent } from 'react';
import {
  FileCode,
  Globe,
  Play,
  Send,
  ShieldAlert,
  Smartphone,
  Terminal,
  Upload,
} from 'lucide-react';
import { apiRequest } from '../../api/client';
import type { ClientAsset, HttpExchangeEvidence, Mission } from '../../types';

interface OffensiveWorkbenchTabProps {
  mission: Mission;
  asset?: ClientAsset;
  onUpdated: () => Promise<void>;
  onOpenAuthorizationTab?: () => void;
}

export function OffensiveWorkbenchTab({
  mission,
  asset,
  onUpdated,
  onOpenAuthorizationTab,
}: OffensiveWorkbenchTabProps) {
  const [targetUrl, setTargetUrl] = useState(
    asset && !asset.kind.startsWith('mobile')
      ? asset.target
      : 'http://127.0.0.1:3000/sandbox/vuln-app'
  );
  const [runningWeb, setRunningWeb] = useState(false);
  const [runningApk, setRunningApk] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lastWebSummary, setLastWebSummary] = useState<{
    resolvedIps: string[];
    discoveredEndpoints: string[];
    extractedJsSecrets: string[];
    httpEvidence: HttpExchangeEvidence[];
    tlsInfo?: { protocol: string | null; cipher: string; subjectCN?: string; validTo?: string };
  } | null>(null);
  const [lastApkSummary, setLastApkSummary] = useState<{
    fileName: string;
    extractedPackageName?: string;
    manifestMode: string;
    permissions: string[];
    exportedComponents: string[];
    deepLinks: string[];
    cleartextUrls: string[];
    limitations: string[];
  } | null>(null);

  // Copilote HTTP Request/Response Mutator & Diff
  const [copMethod, setCopMethod] = useState('GET');
  const [copUrl, setCopUrl] = useState(
    asset && !asset.kind.startsWith('mobile')
      ? `${asset.target.replace(/\/$/, '')}/api/users/1001`
      : 'http://127.0.0.1:3000/sandbox/vuln-app/api/users/1001'
  );
  const [copHeaders, setCopHeaders] = useState('{\n  "Accept": "application/json"\n}');
  const [copBody, setCopBody] = useState('');
  const [copBaseline, setCopBaseline] = useState<HttpExchangeEvidence | null>(null);
  const [copCompare, setCopCompare] = useState<HttpExchangeEvidence | null>(null);
  const [selectedEvidence, setSelectedEvidence] = useState<HttpExchangeEvidence | null>(null);

  const authLocked = !mission.authorization || mission.status === 'halted';

  const handleRunWebRecon = async () => {
    setRunningWeb(true);
    setError(null);
    try {
      const res = await apiRequest<{
        result: NonNullable<typeof lastWebSummary>;
      }>(`/api/missions/${mission.id}/execute/web-recon`, {
        method: 'POST',
        body: JSON.stringify({ targetUrl }),
      });
      setLastWebSummary(res.result);
      if (res.result.httpEvidence.length > 0) {
        setSelectedEvidence(res.result.httpEvidence[0]);
      }
      await onUpdated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Exécution bloquée');
      await onUpdated();
    } finally {
      setRunningWeb(false);
    }
  };

  const handleRunSampleApk = async () => {
    setRunningApk(true);
    setError(null);
    try {
      const res = await apiRequest<{ analysis: NonNullable<typeof lastApkSummary> }>(
        `/api/missions/${mission.id}/execute/apk-static`,
        {
          method: 'POST',
          body: JSON.stringify({ useSampleApk: true }),
        }
      );
      setLastApkSummary(res.analysis);
      await onUpdated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur analyse APK');
    } finally {
      setRunningApk(false);
    }
  };

  const handleApkFileUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setRunningApk(true);
    setError(null);
    try {
      const buf = await file.arrayBuffer();
      const bytes = new Uint8Array(buf);
      let binary = '';
      for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
      const res = await apiRequest<{ analysis: NonNullable<typeof lastApkSummary> }>(
        `/api/missions/${mission.id}/execute/apk-static`,
        {
          method: 'POST',
          body: JSON.stringify({ fileName: file.name, fileBase64: btoa(binary) }),
        }
      );
      setLastApkSummary(res.analysis);
      await onUpdated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur analyse APK');
    } finally {
      setRunningApk(false);
    }
  };

  const handleCopilotSend = async (slot: 'baseline' | 'compare') => {
    setError(null);
    try {
      const parsedHeaders = JSON.parse(copHeaders || '{}') as Record<string, string>;
      const res = await apiRequest<{ evidence: HttpExchangeEvidence }>(
        `/api/missions/${mission.id}/copilot`,
        {
          method: 'POST',
          body: JSON.stringify({
            method: copMethod,
            url: copUrl,
            headers: parsedHeaders,
            body: copBody || undefined,
          }),
        }
      );
      if (slot === 'baseline') setCopBaseline(res.evidence);
      else setCopCompare(res.evidence);
      setSelectedEvidence(res.evidence);
      await onUpdated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Requête Copilote bloquée');
      await onUpdated();
    }
  };

  return (
    <div className="space-y-4">
      {!mission.authorization && (
        <div className="p-4 rounded-md border border-amber-500/40 bg-amber-500/10 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
          <div>
            <p className="font-semibold text-amber-800 dark:text-amber-300">
              Actions offensives verrouillées : autorisation légale requise
            </p>
            <p className="text-amber-700/90 dark:text-amber-200/80 mt-0.5">
              Complétez l&apos;onglet 1 (Autorisation &amp; Scope) pour activer les moteurs Web, APK et Copilote HTTP.
            </p>
          </div>
          {onOpenAuthorizationTab && (
            <button
              type="button"
              onClick={onOpenAuthorizationTab}
              className="px-3 py-1.5 rounded-md bg-amber-600 hover:bg-amber-500 text-white font-medium whitespace-nowrap shrink-0"
            >
              Aller à 1. Autorisation &amp; Scope
            </button>
          )}
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="p-3 rounded-md border border-red-500/40 bg-red-500/10 text-xs text-red-700 dark:text-red-300 flex items-center gap-2"
        >
          <ShieldAlert className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* 3-Pane Console */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        {/* LEFT PANE: Target & Scope Tree */}
        <div className="lg:col-span-3 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] p-4 space-y-4">
          <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
            Arbre de la cible & Scope
          </h3>

          <div className="space-y-2 text-xs">
            <p className="text-slate-500 font-medium">Cible principale</p>
            <div className="p-2.5 rounded bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-slate-800 font-mono break-all">
              {asset?.target ?? 'Non définie'}
            </div>
          </div>

          {mission.authorization && (
            <>
              <div className="space-y-1.5 text-xs">
                <p className="text-slate-500 font-medium">Périmètre autorisé</p>
                <ul className="space-y-1 font-mono text-[11px] text-emerald-600 dark:text-emerald-400">
                  {mission.authorization.allowedDomains.map((d) => (
                    <li key={d} className="truncate">+ {d}</li>
                  ))}
                  {mission.authorization.allowedMobileIds.map((m) => (
                    <li key={m} className="truncate">+ {m}</li>
                  ))}
                  {mission.authorization.allowInternalSandbox && (
                    <li>+ /sandbox/vuln-app</li>
                  )}
                </ul>
              </div>

              <div className="space-y-1.5 text-xs">
                <p className="text-slate-500 font-medium">Exclusions (bloquées)</p>
                <ul className="space-y-1 font-mono text-[11px] text-red-600 dark:text-red-400">
                  {mission.authorization.exclusions.map((ex) => (
                    <li key={ex} className="truncate">- {ex}</li>
                  ))}
                  {mission.authorization.exclusions.length === 0 && (
                    <li className="text-slate-400">Aucune</li>
                  )}
                </ul>
              </div>
            </>
          )}

          {lastWebSummary && lastWebSummary.discoveredEndpoints.length > 0 && (
            <div className="space-y-1.5 text-xs pt-2 border-t border-slate-200 dark:border-slate-800">
              <p className="text-slate-500 font-medium">Routes découvertes (JS/HTML)</p>
              <ul className="space-y-1 font-mono text-[11px]">
                {lastWebSummary.discoveredEndpoints.map((ep) => (
                  <li key={ep}>
                    <button
                      type="button"
                      onClick={() => setCopUrl(`${new URL(targetUrl).origin}${ep}`)}
                      className="text-sky-600 dark:text-sky-400 hover:underline text-left break-all"
                    >
                      {ep}
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {lastApkSummary && (
            <div className="space-y-1.5 text-xs pt-2 border-t border-slate-200 dark:border-slate-800">
              <p className="text-slate-500 font-medium">Manifeste APK ({lastApkSummary.manifestMode})</p>
              <p className="font-mono text-[11px] text-slate-700 dark:text-slate-300">
                {lastApkSummary.extractedPackageName ?? lastApkSummary.fileName}
              </p>
              <p className="text-[11px] text-slate-500">
                Permissions: {lastApkSummary.permissions.length} · Exportés: {lastApkSummary.exportedComponents.length}
              </p>
            </div>
          )}
        </div>

        {/* CENTER PANE: Engines + Copilote + Action Stream */}
        <div className="lg:col-span-5 space-y-4">
          {/* Web / API Inspection Panel */}
          <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                <Globe className="w-4 h-4 text-sky-500" />
                A. Reconnaissance Web / HTTP / TLS
              </h3>
              <span className="text-[11px] font-mono text-slate-500">
                {mission.rateLimitRps} req/s max
              </span>
            </div>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              Analyse les en-têtes de sécurité, cookies, CORS, certificat TLS et extrait les routes/secrets JS visibles.
            </p>
            <div className="flex flex-col sm:flex-row gap-2">
              <input
                aria-label="URL cible pour inspection Web"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                className="flex-1 min-w-0 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-1.5 text-xs font-mono"
              />
              <button
                type="button"
                disabled={authLocked || runningWeb}
                onClick={handleRunWebRecon}
                className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-md bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium disabled:opacity-50 whitespace-nowrap"
              >
                <Play className="w-3.5 h-3.5" />
                <span>{runningWeb ? 'Analyse...' : 'Lancer Recon Web'}</span>
              </button>
            </div>
          </div>

          {/* Mobile APK Static Analysis Panel */}
          <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] p-4 space-y-3">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
              <Smartphone className="w-4 h-4 text-sky-500" />
              B. Analyseur Statique Mobile Android (.apk / .zip)
            </h3>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              Vérifie le manifeste Android (debuggable, allowBackup, composants exportés), le trafic HTTP en clair et les secrets embarqués.
            </p>
            <div className="flex flex-wrap items-center gap-2">
              <label
                htmlFor="apk-file-input"
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-medium cursor-pointer hover:bg-slate-100 dark:hover:bg-slate-800 ${
                  authLocked ? 'opacity-50 pointer-events-none' : ''
                }`}
              >
                <Upload className="w-3.5 h-3.5" />
                <span>Importer .apk / .zip</span>
              </label>
              <input
                id="apk-file-input"
                type="file"
                accept=".apk,.aab,.zip"
                disabled={authLocked || runningApk}
                onChange={handleApkFileUpload}
                className="sr-only"
              />
              <button
                type="button"
                disabled={authLocked || runningApk}
                onClick={handleRunSampleApk}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300 text-xs font-medium hover:bg-sky-500/20 disabled:opacity-50"
              >
                <FileCode className="w-3.5 h-3.5" />
                <span>{runningApk ? 'Analyse...' : 'Analyser APK Sandbox (DIVA-like)'}</span>
              </button>
            </div>
          </div>

          {/* Copilote HTTP Request Mutator */}
          <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] p-4 space-y-3">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
              <Terminal className="w-4 h-4 text-sky-500" />
              C. Copilote HTTP (Comparaison A vs B)
            </h3>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              Méthode guidée : envoyez une requête légitime en <strong>Référence A</strong>, puis modifiez l&apos;ID ou supprimez le jeton en <strong>Mutée B</strong> pour prouver un BOLA/IDOR côte à côte.
            </p>
            <div className="flex flex-wrap gap-1.5">
              <button
                type="button"
                onClick={() => {
                  setCopMethod('GET');
                  setCopHeaders('{\n  "Accept": "application/json"\n}');
                }}
                className="px-2 py-1 rounded border border-slate-200 dark:border-slate-700 text-[11px] text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                Préset : Sans jeton Auth
              </button>
              <button
                type="button"
                onClick={() => {
                  setCopMethod('GET');
                  setCopUrl((u) => u.replace(/\/1001$/, '/1002'));
                }}
                className="px-2 py-1 rounded border border-slate-200 dark:border-slate-700 text-[11px] text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                Préset : Tester ID voisin (1002)
              </button>
            </div>
            <div className="flex gap-2">
              <select
                aria-label="Méthode HTTP"
                value={copMethod}
                onChange={(e) => setCopMethod(e.target.value)}
                className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2 py-1.5 text-xs font-mono"
              >
                <option>GET</option>
                <option>POST</option>
                <option>PUT</option>
                <option>DELETE</option>
              </select>
              <input
                aria-label="URL Copilote"
                value={copUrl}
                onChange={(e) => setCopUrl(e.target.value)}
                className="flex-1 min-w-0 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-1.5 text-xs font-mono"
              />
            </div>
            <div>
              <label htmlFor="cop-headers" className="block text-[11px] font-medium text-slate-500 mb-1">
                En-têtes HTTP (JSON)
              </label>
              <textarea
                id="cop-headers"
                aria-label="En-têtes HTTP JSON"
                rows={3}
                value={copHeaders}
                onChange={(e) => setCopHeaders(e.target.value)}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-1.5 text-[11px] font-mono leading-relaxed"
              />
            </div>
            {['POST', 'PUT', 'PATCH'].includes(copMethod) && (
              <div>
                <label htmlFor="cop-body" className="block text-[11px] font-medium text-slate-500 mb-1">
                  Corps de requête
                </label>
                <textarea
                  id="cop-body"
                  aria-label="Corps de requête"
                  rows={3}
                  placeholder='{"amount": 100}'
                  value={copBody}
                  onChange={(e) => setCopBody(e.target.value)}
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-1.5 text-[11px] font-mono leading-relaxed"
                />
              </div>
            )}
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={authLocked}
                onClick={() => handleCopilotSend('baseline')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium disabled:opacity-50"
              >
                <Send className="w-3 h-3" />
                <span>Envoyer (Référence A)</span>
              </button>
              <button
                type="button"
                disabled={authLocked}
                onClick={() => handleCopilotSend('compare')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
              >
                <span>Envoyer (Mutée B)</span>
              </button>
            </div>
          </div>

          {/* Live Action Stream */}
          <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] p-4 space-y-2.5">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              Flux d&apos;actions en direct ({mission.actionLog.length})
            </h3>
            <div className="max-h-64 overflow-y-auto space-y-1.5 pr-1">
              {mission.actionLog.map((entry) => (
                <div
                  key={entry.id}
                  className="p-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] text-[11px] font-mono space-y-0.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-400">
                      {new Date(entry.timestamp).toLocaleTimeString()} · {entry.phase}
                    </span>
                    <span
                      className={
                        entry.outcome === 'blocked'
                          ? 'text-red-500 font-semibold'
                          : entry.outcome === 'ok'
                            ? 'text-emerald-500'
                            : 'text-amber-500'
                      }
                    >
                      {entry.outcome.toUpperCase()}
                    </span>
                  </div>
                  <p className="text-slate-800 dark:text-slate-200 break-all">{entry.details}</p>
                </div>
              ))}
              {mission.actionLog.length === 0 && (
                <p className="text-xs text-slate-500">Aucune action exécutée pour le moment.</p>
              )}
            </div>
          </div>
        </div>

        {/* RIGHT PANE: HTTP Evidence & Diff Inspector */}
        <div className="lg:col-span-4 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] p-4 space-y-4">
          <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
            Inspecteur de preuves HTTP & Diff
          </h3>

          {copBaseline && copCompare ? (
            <div className="space-y-3 text-xs">
              <p className="font-medium text-sky-600 dark:text-sky-400">Comparaison côte à côte (A vs B)</p>
              <div className="grid grid-cols-2 gap-2 font-mono text-[11px]">
                <div className="p-2.5 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14]">
                  <p className="font-semibold mb-1">A · HTTP {copBaseline.statusCode} ({copBaseline.durationMs}ms)</p>
                  <pre className="whitespace-pre-wrap break-all max-h-60 overflow-y-auto text-[10px]">
                    {copBaseline.responseBodySnippet}
                  </pre>
                </div>
                <div className="p-2.5 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14]">
                  <p className="font-semibold mb-1">B · HTTP {copCompare.statusCode} ({copCompare.durationMs}ms)</p>
                  <pre className="whitespace-pre-wrap break-all max-h-60 overflow-y-auto text-[10px]">
                    {copCompare.responseBodySnippet}
                  </pre>
                </div>
              </div>
            </div>
          ) : selectedEvidence ? (
            <div className="space-y-3 text-xs">
              <div className="flex items-center justify-between font-mono text-[11px]">
                <span className="text-sky-600 dark:text-sky-400">
                  {selectedEvidence.method} · HTTP {selectedEvidence.statusCode}
                </span>
                <span className="text-slate-500">{selectedEvidence.durationMs}ms</span>
              </div>
              <div>
                <p className="text-[11px] font-medium text-slate-500 mb-1">En-têtes de réponse</p>
                <pre className="p-2.5 rounded bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-slate-800 font-mono text-[10px] max-h-40 overflow-y-auto whitespace-pre-wrap break-all">
                  {Object.entries(selectedEvidence.responseHeaders)
                    .map(([k, v]) => `${k}: ${v}`)
                    .join('\n')}
                </pre>
              </div>
              <div>
                <p className="text-[11px] font-medium text-slate-500 mb-1">Corps de réponse</p>
                <pre className="p-2.5 rounded bg-slate-50 dark:bg-[#0B0E14] border border-slate-200 dark:border-slate-800 font-mono text-[10px] max-h-64 overflow-y-auto whitespace-pre-wrap break-all">
                  {selectedEvidence.responseBodySnippet}
                </pre>
              </div>
            </div>
          ) : (
            <p className="text-xs text-slate-500">
              Lancez une reconnaissance Web ou une requête Copilote pour inspecter les requêtes/réponses brutes ici.
            </p>
          )}

          {lastWebSummary && lastWebSummary.httpEvidence.length > 1 && (
            <div className="pt-2 border-t border-slate-200 dark:border-slate-800 space-y-1">
              <p className="text-[11px] font-medium text-slate-500">Captures de la session</p>
              {lastWebSummary.httpEvidence.map((ev) => (
                <button
                  key={ev.id}
                  type="button"
                  onClick={() => setSelectedEvidence(ev)}
                  className="w-full text-left px-2 py-1 rounded text-[11px] font-mono hover:bg-slate-100 dark:hover:bg-slate-800 flex justify-between"
                >
                  <span className="truncate">{ev.label}</span>
                  <span>{ev.statusCode}</span>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
