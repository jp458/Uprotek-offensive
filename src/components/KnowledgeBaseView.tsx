import { useEffect, useState, type FormEvent } from 'react';
import { BookOpen, Cpu, Plus, ShieldCheck } from 'lucide-react';
import { apiRequest } from '../api/client';
import type {
  Language,
  RecommendationTemplate,
  RetexEntry,
  ScenarioTemplate,
  WorkerConnector,
} from '../types';

interface KnowledgeResponse {
  cwes: Array<{
    id: string;
    nameFr: string;
    nameEn: string;
    owaspWeb: string;
    masvs?: string;
    iso27001: string[];
    pciDss: string[];
    artciRgpd: string;
  }>;
  connectors: WorkerConnector[];
  scenarios: ScenarioTemplate[];
  retexEntries: RetexEntry[];
  recommendationTemplates: RecommendationTemplate[];
}

export function KnowledgeBaseView({ language }: { language: Language }) {
  const [data, setData] = useState<KnowledgeResponse | null>(null);
  const [tab, setTab] = useState<'connectors' | 'cwes' | 'templates' | 'scenarios' | 'retex'>('connectors');

  // Retex form
  const [missionType, setMissionType] = useState('API Fintech');
  const [whatWorked, setWhatWorked] = useState('');
  const [pitfalls, setPitfalls] = useState('');
  const [tips, setTips] = useState('');

  // Template form
  const [tplCwe, setTplCwe] = useState('CWE-639');
  const [tplTitle, setTplTitle] = useState('');
  const [tplRec, setTplRec] = useState('');

  const load = async () => {
    const res = await apiRequest<KnowledgeResponse>('/api/knowledge-base');
    setData(res);
  };

  useEffect(() => {
    load();
  }, []);

  const handleAddRetex = async (e: FormEvent) => {
    e.preventDefault();
    await apiRequest('/api/knowledge-base/retex', {
      method: 'POST',
      body: JSON.stringify({ missionType, whatWorked, pitfalls, tips }),
    });
    setWhatWorked('');
    setPitfalls('');
    setTips('');
    await load();
  };

  const handleAddTemplate = async (e: FormEvent) => {
    e.preventDefault();
    await apiRequest('/api/knowledge-base/recommendations', {
      method: 'POST',
      body: JSON.stringify({
        cweId: tplCwe,
        titleFr: tplTitle,
        titleEn: tplTitle,
        recommendationFr: tplRec,
        recommendationEn: tplRec,
        codeExample: '',
      }),
    });
    setTplTitle('');
    setTplRec('');
    await load();
  };

  if (!data) return <div className="p-8 text-sm text-slate-500">Chargement des référentiels...</div>;
  const isFr = language === 'fr';

  return (
    <div className="p-6 lg:p-8 max-w-6xl mx-auto space-y-6">
      <div className="border-b border-slate-200 dark:border-slate-800 pb-5">
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
          {isFr ? 'Méthodologie uProtek, Référentiels & Connecteurs' : 'uProtek Methodology, Standards & Connectors'}
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
          {isFr
            ? 'Base vérifiée CWE / OWASP / MASVS v2 / ISO 27001 / PCI DSS / ARTCI, gabarits de remédiation et état des moteurs d’exécution.'
            : 'Verified local CWE / OWASP / MASVS v2 / ISO 27001 / PCI DSS / ARTCI registry and execution connectors.'}
        </p>
      </div>

      <div className="flex flex-wrap gap-1 p-1 bg-slate-100 dark:bg-[#121721] border border-slate-200 dark:border-slate-800 rounded-md w-fit">
        {(
          [
            ['connectors', 'Moteurs & Workers'],
            ['cwes', `Référentiel vérifié (${data.cwes.length})`],
            ['templates', `Gabarits remédiation (${data.recommendationTemplates.length})`],
            ['scenarios', `Scénarios (${data.scenarios.length})`],
            ['retex', `RETEX équipe (${data.retexEntries.length})`],
          ] as const
        ).map(([k, label]) => (
          <button
            key={k}
            type="button"
            onClick={() => setTab(k)}
            className={`px-3 py-1.5 text-xs font-medium rounded whitespace-nowrap ${
              tab === k
                ? 'bg-white dark:bg-[#1C2433] text-slate-900 dark:text-slate-100 border border-slate-200 dark:border-slate-700'
                : 'text-slate-600 dark:text-slate-400'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === 'connectors' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {data.connectors.map((c) => (
            <div
              key={c.id}
              className="p-5 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] space-y-2.5"
            >
              <div className="flex items-start justify-between gap-2">
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                  <Cpu className="w-4 h-4 text-sky-500 shrink-0" />
                  {c.name}
                </h2>
                <span
                  className={`text-[11px] font-mono px-2 py-0.5 rounded border shrink-0 ${
                    c.status === 'active'
                      ? 'text-emerald-600 dark:text-emerald-400 border-emerald-500/40 bg-emerald-500/10'
                      : 'text-amber-600 dark:text-amber-400 border-amber-500/40 bg-amber-500/10'
                  }`}
                >
                  {c.status === 'active' ? 'Intégré (Actif)' : 'Worker externe requis'}
                </span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400">{c.description}</p>
              <p className="text-xs font-mono text-slate-500">Outils : {c.tools.join(', ')}</p>
              <p className="text-[11px] font-mono text-sky-600 dark:text-sky-400">{c.endpointSpec}</p>
            </div>
          ))}
        </div>
      )}

      {tab === 'cwes' && (
        <div className="border border-slate-200 dark:border-slate-800 rounded-md overflow-hidden bg-white dark:bg-[#121721]">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                <th className="py-2.5 px-4 font-medium">CWE</th>
                <th className="py-2.5 px-4 font-medium">Intitulé vérifié</th>
                <th className="py-2.5 px-4 font-medium">OWASP / MASVS</th>
                <th className="py-2.5 px-4 font-medium">ISO 27001:2022</th>
                <th className="py-2.5 px-4 font-medium">PCI DSS v4.0</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {data.cwes.map((c) => (
                <tr key={c.id}>
                  <td className="py-2.5 px-4 font-mono text-sky-600 dark:text-sky-400 whitespace-nowrap">{c.id}</td>
                  <td className="py-2.5 px-4 text-slate-900 dark:text-slate-100 font-medium">{c.nameFr}</td>
                  <td className="py-2.5 px-4 text-slate-600 dark:text-slate-400">
                    {c.owaspWeb} {c.masvs ? `· ${c.masvs}` : ''}
                  </td>
                  <td className="py-2.5 px-4 font-mono">{c.iso27001.join(', ')}</td>
                  <td className="py-2.5 px-4 font-mono">{c.pciDss.join(', ')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'templates' && (
        <div className="space-y-4">
          <form
            onSubmit={handleAddTemplate}
            className="p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] grid grid-cols-1 md:grid-cols-4 gap-3"
          >
            <select
              value={tplCwe}
              onChange={(e) => setTplCwe(e.target.value)}
              className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs font-mono"
            >
              {data.cwes.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.id} — {c.nameFr.slice(0, 32)}
                </option>
              ))}
            </select>
            <input
              required
              placeholder="Titre du gabarit"
              value={tplTitle}
              onChange={(e) => setTplTitle(e.target.value)}
              className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs"
            />
            <input
              required
              placeholder="Recommandation standard uProtek"
              value={tplRec}
              onChange={(e) => setTplRec(e.target.value)}
              className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs"
            />
            <button
              type="submit"
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-md bg-sky-600 text-white text-xs font-medium"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Ajouter gabarit</span>
            </button>
          </form>

          <div className="space-y-3">
            {data.recommendationTemplates.map((t) => (
              <div
                key={t.id}
                className="p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] space-y-2"
              >
                <div className="flex items-center justify-between text-xs">
                  <span className="font-mono text-sky-600 dark:text-sky-400">{t.cweId}</span>
                  <span className="text-slate-500">Mis à jour par {t.updatedBy}</span>
                </div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">{t.titleFr}</h3>
                <p className="text-xs text-slate-600 dark:text-slate-400">{t.recommendationFr}</p>
                {t.codeExample && (
                  <pre className="p-3 rounded bg-slate-100 dark:bg-[#0B0E14] text-[11px] font-mono overflow-x-auto">
                    {t.codeExample}
                  </pre>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'scenarios' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {data.scenarios.map((s) => (
            <div
              key={s.id}
              className="p-5 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] space-y-2"
            >
              <div className="text-xs text-slate-500 flex items-center gap-2">
                <BookOpen className="w-3.5 h-3.5 text-sky-500" />
                <span>{s.category}</span>
                <span aria-hidden="true">·</span>
                <span>{s.profile}</span>
              </div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">{s.title}</h3>
              <p className="text-xs text-slate-600 dark:text-slate-400">{s.orientationPrompt}</p>
              <p className="text-[11px] font-mono text-slate-500">Contrôles : {s.expectedChecks.join(', ')}</p>
            </div>
          ))}
        </div>
      )}

      {tab === 'retex' && (
        <div className="space-y-4">
          <form
            onSubmit={handleAddRetex}
            className="p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] space-y-3"
          >
            <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              Nouveau retour d&apos;expérience (anonymisé, sans aucune donnée client)
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <input
                required
                placeholder="Type de mission (ex: API Fintech)"
                value={missionType}
                onChange={(e) => setMissionType(e.target.value)}
                className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs"
              />
              <input
                required
                placeholder="Ce qui a bien fonctionné"
                value={whatWorked}
                onChange={(e) => setWhatWorked(e.target.value)}
                className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs"
              />
              <input
                required
                placeholder="Pièges rencontrés"
                value={pitfalls}
                onChange={(e) => setPitfalls(e.target.value)}
                className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs"
              />
              <input
                required
                placeholder="Astuces réutilisables"
                value={tips}
                onChange={(e) => setTips(e.target.value)}
                className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs"
              />
            </div>
            <button
              type="submit"
              className="px-3 py-1.5 rounded-md bg-sky-600 text-white text-xs font-medium"
            >
              Enregistrer dans la base interne
            </button>
          </form>

          <div className="space-y-3">
            {data.retexEntries.map((r) => (
              <div
                key={r.id}
                className="p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#121721] space-y-1.5"
              >
                <div className="flex items-center justify-between text-xs text-slate-500">
                  <span className="font-medium text-sky-600 dark:text-sky-400 flex items-center gap-1.5">
                    <ShieldCheck className="w-3.5 h-3.5" />
                    {r.missionType}
                  </span>
                  <span>{r.author}</span>
                </div>
                <p className="text-xs text-slate-700 dark:text-slate-300">
                  <strong>Efficace :</strong> {r.whatWorked}
                </p>
                <p className="text-xs text-slate-600 dark:text-slate-400">
                  <strong>Pièges :</strong> {r.pitfalls} · <strong>Astuce :</strong> {r.tips}
                </p>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
