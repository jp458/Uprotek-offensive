import { GoogleGenAI, Type } from '@google/genai';
import type { Finding, Language, Mission, TestPlanStep } from '../src/types.js';
import { VERIFIED_CWE_REGISTRY } from './knowledgeBase.js';

function getGeminiClient(): GoogleGenAI {
  if (!process.env.GEMINI_API_KEY) {
    throw new Error(
      'Clé GEMINI_API_KEY absente sur le serveur. Configurez-la dans Settings > Secrets (AI Studio) ou Environment Variables (Vercel).'
    );
  }
  return new GoogleGenAI({
    apiKey: process.env.GEMINI_API_KEY,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

export function resolveCandidateModels(env: NodeJS.ProcessEnv = process.env): string[] {
  const preferred = env.GEMINI_MODEL?.trim();
  const defaults = env.VERCEL
    ? ['gemini-3.8-flash', 'gemini-4-hydrogen']
    : ['gemini-4-hydrogen', 'gemini-3.8-flash'];
  return Array.from(new Set(preferred ? [preferred, ...defaults] : defaults));
}

function isModelUnavailableError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return (
    msg.includes('NOT_FOUND') ||
    msg.includes('404') ||
    msg.includes('no longer available') ||
    msg.includes('not found for API version')
  );
}

async function generateWithModelFallback(
  ai: GoogleGenAI,
  request: Omit<Parameters<GoogleGenAI['models']['generateContent']>[0], 'model'>
) {
  const candidates = resolveCandidateModels();
  let lastError: unknown;
  for (const model of candidates) {
    try {
      return await ai.models.generateContent({ ...request, model });
    } catch (err) {
      lastError = err;
      if (!isModelUnavailableError(err)) {
        throw err;
      }
    }
  }
  throw lastError;
}

export async function generateGuidedTestPlan(params: {
  mission: Mission;
  targetDescription: string;
}): Promise<{ reasoning: string; steps: TestPlanStep[] }> {
  const ai = getGeminiClient();

  const prompt = `Tu es un pentester senior de l'équipe uProtek Offensive.
Mission : ${params.mission.title}
Type de mission : ${params.mission.missionType}
Niveau d'intrusion autorisé (1=Passif, 2=Actif non intrusif, 3=Exploitation contrôlée, 4=Red Team avancé) : ${params.mission.intrusionLevel}
Profil applicatif : ${params.mission.profilePreset}
Domaines de focalisation sélectionnés : ${params.mission.focusAreas.join(', ') || 'Aucun spécifique'}
Consigne libre de l'expert : "${params.mission.expertOrientation || 'Méthodologie standard uProtek'}"
Hypothèses de terrain de l'expert : "${params.mission.expertHypotheses || 'Aucune'}"
Cible : ${params.targetDescription}

Contraintes strictes :
- Ne jamais inventer de CVE ni de vulnérabilité déjà constatée.
- Distinguer honnêtement ce qui s'exécute via 'node_web' (reconnaissance HTTP/TLS/en-têtes/JS), 'node_apk' (analyse statique APK), ou 'external_worker' (ZAP, Nuclei, sqlmap, ffuf, Frida).
- Respecter strictement le niveau d'intrusion (${params.mission.intrusionLevel}). Si niveau <= 2, ne pas proposer d'exploitation.
- Produire 5 à 7 étapes concrètes, directement influencées par la consigne libre de l'expert, en français professionnel direct sans jargon marketing.`;

  const response = await generateWithModelFallback(ai, {
    contents: prompt,
    config: {
      responseMimeType: 'application/json',
      responseSchema: {
        type: Type.OBJECT,
        properties: {
          reasoning: {
            type: Type.STRING,
            description: "Synthèse concise de la stratégie d'orientation adaptée aux consignes de l'expert.",
          },
          steps: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                phase: {
                  type: Type.STRING,
                  description: "Une parmi : recon, config, app_testing, mobile_static, mobile_dynamic, correlation",
                },
                title: { type: Type.STRING },
                objective: { type: Type.STRING },
                playbookRef: { type: Type.STRING },
                engine: {
                  type: Type.STRING,
                  description: "Une parmi : node_web, node_apk, external_worker",
                },
                externalToolName: { type: Type.STRING },
                riskLevel: {
                  type: Type.STRING,
                  description: "Une parmi : safe, moderate, high_risk",
                },
                requiresHumanConfirmation: { type: Type.BOOLEAN },
              },
            },
          },
        },
      },
    },
  });

  const rawText = (response.text ?? '{}').trim();
  const parsed = JSON.parse(rawText) as {
    reasoning?: string;
    steps?: Array<{
      phase?: string;
      title?: string;
      objective?: string;
      playbookRef?: string;
      engine?: string;
      externalToolName?: string;
      riskLevel?: string;
      requiresHumanConfirmation?: boolean;
    }>;
  };

  const validPhases = new Set(['recon', 'config', 'app_testing', 'mobile_static', 'mobile_dynamic', 'correlation']);
  const validEngines = new Set(['node_web', 'node_apk', 'external_worker']);
  const validRisk = new Set(['safe', 'moderate', 'high_risk']);

  const steps: TestPlanStep[] = (parsed.steps ?? []).map((s, idx) => {
    const riskLevel = (validRisk.has(s.riskLevel ?? '') ? s.riskLevel : 'safe') as TestPlanStep['riskLevel'];
    const engine = (validEngines.has(s.engine ?? '') ? s.engine : 'node_web') as TestPlanStep['engine'];
    return {
      id: `plan-${Date.now()}-${idx + 1}`,
      phase: (validPhases.has(s.phase ?? '') ? s.phase : 'recon') as TestPlanStep['phase'],
      title: s.title || `Étape ${idx + 1}`,
      objective: s.objective || '',
      playbookRef: s.playbookRef || 'WSTG-INFO',
      engine,
      externalToolName: engine === 'external_worker' ? s.externalToolName || 'Worker externe' : undefined,
      riskLevel,
      requiresHumanConfirmation: Boolean(s.requiresHumanConfirmation || riskLevel === 'high_risk'),
      approved: false,
      status: engine === 'external_worker' ? 'worker_required' : 'pending',
    };
  });

  return {
    reasoning: parsed.reasoning || "Plan de test adapté aux consignes de l'expert.",
    steps,
  };
}

export async function generateExecutiveReportProse(params: {
  mission: Mission;
  findings: Finding[];
  language: Language;
}): Promise<{
  executiveSummary: string;
  positivePoints: string[];
  limitations: string[];
}> {
  const ai = getGeminiClient();

  const confirmedOnly = params.findings.filter(
    (f) => f.confidence === 'confirmed' || Boolean(f.humanValidatedBy)
  );
  const allowedCwes = Object.keys(VERIFIED_CWE_REGISTRY).join(', ');

  const structuredFacts = confirmedOnly.map((f) => ({
    ref: f.referenceCode,
    title: f.title,
    severity: f.severity,
    cvssScore: f.cvssScore,
    cweId: f.cweId,
    owasp: f.owaspCategory,
    asset: f.affectedAsset,
  }));

  const targetLang = params.language === 'fr' ? 'français' : 'English';
  const prompt = `Tu es consultant senior cybersécurité chez uProtek. Rédige la synthèse exécutive en ${targetLang} d'un rapport d'intrusion destiné à une direction générale.
Mission : ${params.mission.title} (${params.mission.code})
Niveau d'intrusion : ${params.mission.intrusionLevel}/4
Constats validés uniquement : ${JSON.stringify(structuredFacts)}

Règles strictes :
- Zéro remplissage, zéro phrase creuse, zéro emoji, style direct de cabinet d'audit.
- Ne mentionne aucun CVE et n'utilise que des CWE issus de la table vérifiée (${allowedCwes}) si tu en cites.
- Si aucun constat n'est encore validé, dis-le honnêtement sans inventer de vulnérabilité.
- Fournis : executiveSummary (2 paragraphes max sans jargon inutile), positivePoints (2 à 4 points concrets), limitations (2 à 3 limites honnêtes liées au périmètre et au moteur).`;

  const response = await generateWithModelFallback(ai, {
    contents: prompt,
    config: {
      responseMimeType: 'application/json',
      responseSchema: {
        type: Type.OBJECT,
        properties: {
          executiveSummary: { type: Type.STRING },
          positivePoints: { type: Type.ARRAY, items: { type: Type.STRING } },
          limitations: { type: Type.ARRAY, items: { type: Type.STRING } },
        },
      },
    },
  });

  const parsed = JSON.parse((response.text ?? '{}').trim()) as {
    executiveSummary?: string;
    positivePoints?: string[];
    limitations?: string[];
  };

  return {
    executiveSummary: parsed.executiveSummary || '',
    positivePoints: parsed.positivePoints ?? [],
    limitations: parsed.limitations ?? [],
  };
}
