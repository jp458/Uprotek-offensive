import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type {
  AuditLogEntry,
  ClientAsset,
  ClientWorkspace,
  Finding,
  Mission,
  PublishedReport,
  RecommendationTemplate,
  RetexEntry,
  ScenarioTemplate,
  UserAccount,
  VaultSecret,
} from '../src/types.js';
import { computeAuditHash, encryptForWorkspace } from './crypto.js';
import {
  DEFAULT_RECOMMENDATION_TEMPLATES,
  INITIAL_PLAYBOOK_BY_TYPE,
  getVerifiedCwe,
} from './knowledgeBase.js';
import { calculateCvssV40Score } from '../src/utils/cvss.js';

export interface StoredUser extends UserAccount {
  passwordHash?: string;
}

export interface DatabaseState {
  bootstrapCompleted: boolean;
  users: StoredUser[];
  workspaces: ClientWorkspace[];
  workspaceSalts: Record<string, string>;
  assets: ClientAsset[];
  vaultSecrets: VaultSecret[];
  missions: Mission[];
  findings: Finding[];
  reports: PublishedReport[];
  auditLogs: AuditLogEntry[];
  scenarios: ScenarioTemplate[];
  retexEntries: RetexEntry[];
  recommendationTemplates: RecommendationTemplate[];
}

export function resolveDataDir(env: NodeJS.ProcessEnv = process.env): string {
  if (env.UPROTEK_DATA_DIR?.trim()) {
    return path.resolve(env.UPROTEK_DATA_DIR.trim());
  }
  if (env.VERCEL || env.AWS_LAMBDA_FUNCTION_NAME) {
    return path.join(os.tmpdir(), 'uprotek-data');
  }
  return path.resolve(process.cwd(), 'data');
}

const DATA_DIR = resolveDataDir();
const DB_PATH = path.join(DATA_DIR, 'uprotek-db.json');

function makePlaybook(type: 'web' | 'api' | 'mobile_android' | 'mobile_ios', preTestedCount = 0) {
  return INITIAL_PLAYBOOK_BY_TYPE[type].map((item, idx) => ({
    ...item,
    status: (idx < preTestedCount ? 'tested_clean' : 'not_tested') as
      | 'not_tested'
      | 'tested_clean'
      | 'finding'
      | 'not_applicable',
  }));
}

function createInitialState(): DatabaseState {
  const now = new Date();
  const in30Days = new Date(now.getTime() + 30 * 24 * 60 * 60 * 1000).toISOString();
  const yesterday = new Date(now.getTime() - 24 * 60 * 60 * 1000).toISOString();

  const ws1Salt = crypto.randomBytes(16).toString('hex');
  const ws2Salt = crypto.randomBytes(16).toString('hex');

  const workspaces: ClientWorkspace[] = [
    {
      id: 'ws-ivoirepay',
      name: 'IvoirePay Fintech',
      sector: 'Fintech / Mobile Money',
      primaryContact: 'Mamadou Touré (RSSI)',
      contactEmail: 'rssi@ivoirepay-exemple.ci',
      contractRef: 'CTR-UPK-2026-041',
      dataSensitivity: 'critical',
      retentionDays: 90,
      communicationRules: 'Canal chiffré Signal / PGP uniquement. Alerter sous 2h si faille critique sur flux de paiement.',
      encryptionKeyFingerprint: crypto.createHash('sha256').update(ws1Salt).digest('hex').slice(0, 16).toUpperCase(),
      archived: false,
      createdAt: yesterday,
    },
    {
      id: 'ws-santeplus',
      name: 'SantePlus Portail',
      sector: 'Santé / Données patients',
      primaryContact: 'Dr. Nadia Mensah (DPO)',
      contactEmail: 'dpo@santeplus-exemple.org',
      contractRef: 'CTR-UPK-2026-052',
      dataSensitivity: 'critical',
      retentionDays: 60,
      communicationRules: 'Aucune extraction de données patients réelles. Tester uniquement sur comptes fictifs.',
      encryptionKeyFingerprint: crypto.createHash('sha256').update(ws2Salt).digest('hex').slice(0, 16).toUpperCase(),
      archived: false,
      createdAt: yesterday,
    },
  ];

  const users: StoredUser[] = [
    {
      id: 'usr-amara',
      name: 'Amara Koné',
      email: 'amara.kone@uprotek.internal',
      role: 'pentester',
      assignedWorkspaceIds: ['ws-ivoirepay'],
      mfaEnabled: true,
      createdAt: yesterday,
    },
    {
      id: 'usr-claire',
      name: 'Claire Moreau',
      email: 'claire.moreau@uprotek.internal',
      role: 'reviewer',
      assignedWorkspaceIds: ['ws-santeplus'],
      mfaEnabled: true,
      createdAt: yesterday,
    },
  ];

  const assets: ClientAsset[] = [
    {
      id: 'ast-ip-api',
      workspaceId: 'ws-ivoirepay',
      name: 'API Paiement & Portefeuille v2 (Sandbox)',
      kind: 'api',
      target: 'http://127.0.0.1:3000/sandbox/vuln-app',
      environment: 'sandbox',
      ownerContact: 'equipe-api@ivoirepay-exemple.ci',
      authorizationStatus: 'authorized',
      notes: "Cible d'entraînement locale isolée uProtek Sandbox pour validation API/Web sans risque externe.",
    },
    {
      id: 'ast-ip-apk',
      workspaceId: 'ws-ivoirepay',
      name: 'IvoirePay Android App',
      kind: 'mobile_android',
      target: 'ci.ivoirepay.mobile.sandbox',
      environment: 'uat',
      ownerContact: 'mobile-lead@ivoirepay-exemple.ci',
      authorizationStatus: 'authorized',
      notes: 'Importer un fichier .apk ou utiliser le paquet de démonstration DIVA-like intégré.',
    },
    {
      id: 'ast-sp-web',
      workspaceId: 'ws-santeplus',
      name: 'Portail Dossier Patient',
      kind: 'web',
      target: 'https://portail.santeplus-exemple.org',
      environment: 'staging',
      ownerContact: 'devops@santeplus-exemple.org',
      authorizationStatus: 'authorized',
    },
  ];

  const encSecret = encryptForWorkspace('Bearer demo_role_client_token_2026', 'ws-ivoirepay', ws1Salt);
  const vaultSecrets: VaultSecret[] = [
    {
      id: 'sec-ip-1',
      workspaceId: 'ws-ivoirepay',
      label: 'Compte test Client Standard (API)',
      roleContext: 'role:customer',
      ...encSecret,
      createdAt: yesterday,
      wipeOnClose: true,
    },
  ];

  const pbIp = makePlaybook('api', 1);
  pbIp[0].status = 'finding';

  const pbSp = makePlaybook('web', 4);
  pbSp[2].status = 'finding';

  const missions: Mission[] = [
    {
      id: 'mis-ip-api-01',
      workspaceId: 'ws-ivoirepay',
      code: 'UPK-IVP-2026-01',
      title: 'Audit API Mobile Money & Contrôle d’accès BOLA',
      missionType: 'api',
      targetAssetId: 'ast-ip-api',
      intrusionLevel: 3,
      rateLimitRps: 5,
      profilePreset: 'Fintech / Mobile Money',
      expertOrientation: 'Priorité sur les contrôles BOLA entre comptes clients et validation des jetons JWT.',
      focusAreas: ['Autorisations / BOLA', 'JWT & Session', 'Logique métier'],
      expertHypotheses: 'Un endpoint /api/users/{id} pourrait manquer de vérification de propriétaire.',
      complianceFrameworks: ['OWASP API Top 10', 'ISO 27001:2022', 'PCI DSS v4.0', 'ARTCI / RGPD'],
      status: 'authorized',
      authorization: {
        clientLegalName: 'IvoirePay SA',
        clientLegalContact: 'Mamadou Touré (RSSI)',
        providerName: 'uProtek Offensive',
        testerName: 'Amara Koné',
        attestationSigned: true,
        allowedDomains: ['ivoirepay-exemple.ci', '*.ivoirepay-exemple.ci'],
        allowedIps: [],
        allowedMobileIds: ['ci.ivoirepay.mobile.sandbox'],
        exclusions: ['/admin/wipe', 'billing.stripe.com'],
        allowInternalSandbox: true,
        windowStart: yesterday,
        windowEnd: in30Days,
        constraints: {
          noDos: true,
          noSocialEngineering: true,
          noProdDataMutation: true,
          testAccountsProvided: true,
        },
        emergencyContact: '+225 07 00 00 00 01 (ASTREINTE RSSI)',
        documentFileName: 'Ordre_de_Mission_IvoirePay_2026_Signe.pdf',
        documentHashSha256: crypto.createHash('sha256').update('ODM-IVOIREPAY-2026').digest('hex'),
        signedAt: yesterday,
      },
      testPlan: [
        {
          id: 'tp-1',
          phase: 'recon',
          title: 'Reconnaissance HTTP/TLS et extraction de routes JS',
          objective: 'Identifier les en-têtes de sécurité, cookies et endpoints API exposés.',
          playbookRef: 'API4:2023',
          engine: 'node_web',
          riskLevel: 'safe',
          requiresHumanConfirmation: false,
          approved: true,
          status: 'pending',
        },
        {
          id: 'tp-2',
          phase: 'app_testing',
          title: 'Vérification BOLA sur identifiants utilisateur via Copilote',
          objective: 'Comparer la réponse avec et sans jeton d’authentification sur /api/users/1001.',
          playbookRef: 'API1:2023',
          engine: 'node_web',
          riskLevel: 'moderate',
          requiresHumanConfirmation: false,
          approved: true,
          status: 'pending',
        },
        {
          id: 'tp-3',
          phase: 'app_testing',
          title: 'Fuzzing API exhaustif (ffuf + Nuclei)',
          objective: 'Énumération de routes cachées sur worker isolé.',
          playbookRef: 'API9:2023',
          engine: 'external_worker',
          externalToolName: 'ffuf / Nuclei (Cloud Run Job)',
          riskLevel: 'high_risk',
          requiresHumanConfirmation: true,
          approved: false,
          status: 'worker_required',
        },
      ],
      actionLog: [],
      playbookChecks: pbIp,
      attackChains: [
        {
          id: 'ch-ip-1',
          missionId: 'mis-ip-api-01',
          title: 'Énumération de comptes -> Usurpation de profil client',
          description:
            "L'absence de contrôle BOLA sur l'endpoint de profil combinée à l'exposition d'identifiants dans le JS client permet de lister les titulaires.",
          findingIds: ['fnd-ip-001'],
          resultingImpact: 'Atteinte à la confidentialité des données financières clients (ARTCI / PCI DSS).',
          likelihood: 'high',
        },
      ],
      timeSpentMinutes: 145,
      targetHealth: {
        avgLatencyMs: 42,
        consecutive5xx: 0,
        degraded: false,
      },
      createdBy: 'usr-amara',
      createdAt: yesterday,
      updatedAt: yesterday,
    },
    {
      id: 'mis-sp-web-01',
      workspaceId: 'ws-santeplus',
      code: 'UPK-STP-2026-01',
      title: 'Audit Portail Dossier Patient (Préproduction)',
      missionType: 'web',
      targetAssetId: 'ast-sp-web',
      intrusionLevel: 2,
      rateLimitRps: 3,
      profilePreset: 'Portail administratif',
      expertOrientation: 'Contrôle strict de la configuration TLS, cookies de session et isolement des dossiers.',
      focusAreas: ['Configuration & En-têtes', 'Autorisations / IDOR'],
      expertHypotheses: 'Vérifier l’absence de drapeau HttpOnly sur les cookies de portail.',
      complianceFrameworks: ['OWASP WSTG', 'ISO 27001:2022', 'RGPD'],
      status: 'review',
      authorization: {
        clientLegalName: 'Clinique SantePlus SAS',
        clientLegalContact: 'Dr. Nadia Mensah',
        providerName: 'uProtek Offensive',
        testerName: 'Claire Moreau',
        attestationSigned: true,
        allowedDomains: ['portail.santeplus-exemple.org'],
        allowedIps: [],
        allowedMobileIds: [],
        exclusions: ['/api/emergency-dispatch'],
        allowInternalSandbox: false,
        windowStart: yesterday,
        windowEnd: in30Days,
        constraints: {
          noDos: true,
          noSocialEngineering: true,
          noProdDataMutation: true,
          testAccountsProvided: true,
        },
        emergencyContact: '+33 1 40 00 00 02',
        documentFileName: 'Lettre_Engagement_SantePlus_2026.pdf',
        documentHashSha256: crypto.createHash('sha256').update('LE-SANTEPLUS-2026').digest('hex'),
        signedAt: yesterday,
      },
      testPlan: [],
      actionLog: [],
      playbookChecks: pbSp,
      attackChains: [],
      timeSpentMinutes: 210,
      targetHealth: {
        avgLatencyMs: 0,
        consecutive5xx: 0,
        degraded: false,
      },
      createdBy: 'usr-claire',
      createdAt: yesterday,
      updatedAt: yesterday,
    },
  ];

  const cwe639 = getVerifiedCwe('CWE-639');
  const cvss639 = calculateCvssV40Score({
    AV: 'N', AC: 'L', AT: 'N', PR: 'N', UI: 'N',
    VC: 'H', VI: 'N', VA: 'N', SC: 'N', SI: 'N', SA: 'N',
  });

  const cwe614 = getVerifiedCwe('CWE-614');
  const cvss614 = calculateCvssV40Score({
    AV: 'N', AC: 'L', AT: 'P', PR: 'N', UI: 'P',
    VC: 'L', VI: 'L', VA: 'N', SC: 'N', SI: 'N', SA: 'N',
  });

  const findings: Finding[] = [
    {
      id: 'fnd-ip-001',
      workspaceId: 'ws-ivoirepay',
      missionId: 'mis-ip-api-01',
      referenceCode: 'UPK-IVP-001',
      title: 'Accès non authentifié aux fiches clients via identifiant prédictible (BOLA)',
      titleEn: 'Unauthenticated access to customer records via predictable ID (BOLA)',
      affectedAsset: '/sandbox/vuln-app/api/users/1001',
      severity: cvss639.severity,
      cvssVersion: '4.0',
      cvssVector: cvss639.vector,
      cvssScore: cvss639.score,
      confidence: 'confirmed',
      status: 'confirmed',
      cweId: cwe639.id,
      owaspCategory: cwe639.owaspWeb,
      mitreAttackId: cwe639.mitreAttack,
      capecId: cwe639.capec,
      iso27001Controls: cwe639.iso27001,
      pciDssControls: cwe639.pciDss,
      artciRgpdNote: cwe639.artciRgpd,
      technicalDescription:
        "L'endpoint REST /api/users/{id} retourne le profil complet (nom, téléphone, solde) sans exiger de jeton valide ni vérifier l'appartenance du compte.",
      technicalDescriptionEn:
        'The REST endpoint /api/users/{id} returns full customer PII without validating session ownership.',
      businessImpact:
        'Exposition massive des données personnelles et soldes portefeuille de la clientèle IvoirePay.',
      businessImpactEn:
        'Unauthorized disclosure of customer PII and mobile wallet balances.',
      reproductionSteps: [
        'Envoyer GET /sandbox/vuln-app/api/users/1001 sans en-tête Authorization.',
        'Observer le statut HTTP 200 et le JSON complet retourné.',
      ],
      evidenceSummary: 'GET /sandbox/vuln-app/api/users/1001 -> HTTP 200 {"id":1001,"fullName":"Kouadio Yao","balanceXof":245000}',
      recommendation:
        "Imposer la validation d'un JWT signé et contrôler que req.auth.sub correspond à l'identifiant demandé.",
      recommendationEn:
        'Enforce signed JWT authentication and verify req.auth.sub matches the requested customer record.',
      remediationEffort: 'short_term',
      manuallyModified: false,
      humanValidatedBy: 'Amara Koné',
      humanValidatedAt: yesterday,
      createdAt: yesterday,
      updatedAt: yesterday,
    },
    {
      id: 'fnd-sp-001',
      workspaceId: 'ws-santeplus',
      missionId: 'mis-sp-web-01',
      referenceCode: 'UPK-STP-001',
      title: 'Cookie de session patient émis sans attribut HttpOnly',
      titleEn: 'Patient session cookie issued without HttpOnly attribute',
      affectedAsset: 'https://portail.santeplus-exemple.org/login',
      severity: cvss614.severity,
      cvssVersion: '4.0',
      cvssVector: cvss614.vector,
      cvssScore: cvss614.score,
      confidence: 'confirmed',
      status: 'confirmed',
      cweId: cwe614.id,
      owaspCategory: cwe614.owaspWeb,
      mitreAttackId: cwe614.mitreAttack,
      capecId: cwe614.capec,
      iso27001Controls: cwe614.iso27001,
      pciDssControls: cwe614.pciDss,
      artciRgpdNote: cwe614.artciRgpd,
      technicalDescription:
        'Le cookie sp_sid retourné lors de l’authentification ne contient pas le drapeau HttpOnly, le rendant lisible via document.cookie.',
      technicalDescriptionEn:
        'The sp_sid session cookie lacks the HttpOnly flag, allowing script-level access.',
      businessImpact: 'Augmente l’impact de toute faille XSS vers un vol direct de session patient.',
      businessImpactEn: 'Amplifies any XSS vulnerability into full patient session hijacking.',
      reproductionSteps: [
        'Inspecter l’en-tête Set-Cookie sur POST /login.',
        'Constater l’absence de directive HttpOnly.',
      ],
      evidenceSummary: 'Set-Cookie: sp_sid=98a7f1...; Path=/; Secure; SameSite=Lax',
      recommendation: 'Ajouter la directive HttpOnly lors de l’émission du cookie sp_sid côté serveur.',
      recommendationEn: 'Add the HttpOnly directive when issuing the sp_sid cookie server-side.',
      remediationEffort: 'quick_win',
      manuallyModified: false,
      humanValidatedBy: 'Claire Moreau',
      humanValidatedAt: yesterday,
      createdAt: yesterday,
      updatedAt: yesterday,
    },
  ];

  const reports: PublishedReport[] = [
    {
      id: 'rep-sp-01',
      workspaceId: 'ws-santeplus',
      missionId: 'mis-sp-web-01',
      version: '1.0-draft',
      language: 'fr',
      title: 'Rapport Préliminaire — Portail Dossier Patient',
      reviewStatus: 'draft',
      createdBy: 'Claire Moreau',
      shareToken: crypto.randomBytes(16).toString('hex'),
      shareExpiresAt: in30Days,
      publishedAt: yesterday,
      executiveSummaryFr:
        "L'évaluation du portail Dossier Patient en préproduction montre une surface d'attaque globalement maîtrisée, avec un point d'attention immédiat concernant l'absence d'attribut HttpOnly sur le cookie de session.",
      executiveSummaryEn:
        'The staging assessment of the Patient Portal shows a well-contained attack surface, with one immediate hardening item regarding the missing HttpOnly flag on the session cookie.',
      positivePointsFr: [
        'Certificat TLS 1.3 valide et HSTS activé sur le domaine principal.',
        'Cloisonnement strict entre comptes médecins et secrétariat vérifié sur les endpoints testés.',
      ],
      positivePointsEn: [
        'Valid TLS 1.3 configuration with HSTS enabled on the primary domain.',
        'Strict role separation verified between practitioner and administrative endpoints.',
      ],
      limitationsFr: [
        "Tests conduits exclusivement en environnement de préproduction à niveau d'intrusion 2.",
        "L'endpoint /api/emergency-dispatch était explicitement exclu du périmètre autorisé.",
      ],
      limitationsEn: [
        'Assessment conducted exclusively on staging at intrusion level 2.',
        'Endpoint /api/emergency-dispatch was explicitly excluded from authorized scope.',
      ],
      findingCountSnapshot: { critical: 0, high: 0, medium: 1, low: 0, info: 0 },
    },
  ];

  const seedAuditBase: Omit<AuditLogEntry, 'entryHash'> = {
    id: 'aud-0001',
    workspaceId: 'ws-ivoirepay',
    missionId: 'mis-ip-api-01',
    timestamp: yesterday,
    actorId: 'usr-amara',
    actorName: 'Amara Koné',
    actorRole: 'pentester',
    action: 'AUTHORIZATION_VERIFIED',
    target: 'IvoirePay SA / UPK-IVP-2026-01',
    result: 'allowed',
    details: 'Ordre de mission signé enregistré (SHA-256 vérifié). Fenêtre de test active.',
    prevHash: 'GENESIS',
  };

  const auditLogs: AuditLogEntry[] = [
    {
      ...seedAuditBase,
      entryHash: computeAuditHash(seedAuditBase),
    },
  ];

  const scenarios: ScenarioTemplate[] = [
    {
      id: 'scn-fintech-bola',
      title: 'Fintech Mobile Money — Audit BOLA & JWT',
      category: 'API / Fintech',
      profile: 'Fintech / Mobile Money',
      orientationPrompt:
        'Concentre-toi sur les contrôles BOLA entre clients, la manipulation des montants/devises et la vérification des signatures JWT.',
      expectedChecks: ['API1:2023', 'API2:2023', 'API3:2023'],
      author: 'uProtek Red Team',
      createdAt: yesterday,
    },
    {
      id: 'scn-android-release',
      title: 'Audit Statique APK Release (MASVS v2)',
      category: 'Mobile Android',
      profile: 'Application mobile bancaire',
      orientationPrompt:
        'Vérifier debuggable, allowBackup, secrets embarqués dans DEX, network_security_config et composants exportés.',
      expectedChecks: ['MASVS-PLATFORM-1', 'MASVS-STORAGE-1', 'MASVS-NETWORK-1', 'MASVS-RESILIENCE-2'],
      author: 'uProtek Mobile Lab',
      createdAt: yesterday,
    },
  ];

  const retexEntries: RetexEntry[] = [
    {
      id: 'ret-1',
      missionType: 'API Fintech',
      whatWorked:
        'La comparaison systématique de réponses HTTP entre deux rôles dans le Copilote a permis de prouver le BOLA en moins de 15 minutes.',
      pitfalls: 'Attention aux passerelles API qui renvoient HTTP 200 avec un corps vide au lieu de 403.',
      tips: 'Toujours vérifier les schémas de redirection vers les prestataires de paiement tiers afin de ne pas sortir du scope.',
      author: 'Équipe Red Team uProtek',
      createdAt: yesterday,
    },
  ];

  return {
    bootstrapCompleted: false,
    users,
    workspaces,
    workspaceSalts: {
      'ws-ivoirepay': ws1Salt,
      'ws-santeplus': ws2Salt,
    },
    assets,
    vaultSecrets,
    missions,
    findings,
    reports,
    auditLogs,
    scenarios,
    retexEntries,
    recommendationTemplates: DEFAULT_RECOMMENDATION_TEMPLATES,
  };
}

class PersistentStore {
  private state: DatabaseState;
  private dataDir: string;
  private dbPath: string;

  constructor() {
    this.dataDir = DATA_DIR;
    this.dbPath = DB_PATH;
    try {
      if (!fs.existsSync(this.dataDir)) {
        fs.mkdirSync(this.dataDir, { recursive: true });
      }
    } catch {
      this.dataDir = path.join(os.tmpdir(), 'uprotek-data');
      this.dbPath = path.join(this.dataDir, 'uprotek-db.json');
      if (!fs.existsSync(this.dataDir)) {
        fs.mkdirSync(this.dataDir, { recursive: true });
      }
    }
    if (fs.existsSync(this.dbPath)) {
      try {
        const raw = fs.readFileSync(this.dbPath, 'utf8');
        this.state = JSON.parse(raw) as DatabaseState;
      } catch {
        this.state = createInitialState();
        this.save();
      }
    } else {
      this.state = createInitialState();
      this.save();
    }
  }

  getState(): DatabaseState {
    return this.state;
  }

  save(): void {
    try {
      fs.writeFileSync(this.dbPath, JSON.stringify(this.state, null, 2), 'utf8');
    } catch {
      this.dataDir = path.join(os.tmpdir(), 'uprotek-data');
      this.dbPath = path.join(this.dataDir, 'uprotek-db.json');
      if (!fs.existsSync(this.dataDir)) {
        fs.mkdirSync(this.dataDir, { recursive: true });
      }
      fs.writeFileSync(this.dbPath, JSON.stringify(this.state, null, 2), 'utf8');
    }
  }

  appendAudit(entry: Omit<AuditLogEntry, 'id' | 'prevHash' | 'entryHash'>): AuditLogEntry {
    const prev = this.state.auditLogs[this.state.auditLogs.length - 1];
    const prevHash = prev ? prev.entryHash : 'GENESIS';
    const base: Omit<AuditLogEntry, 'entryHash'> = {
      id: `aud-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      prevHash,
      ...entry,
    };
    const full: AuditLogEntry = {
      ...base,
      entryHash: computeAuditHash(base),
    };
    this.state.auditLogs.push(full);
    this.save();
    return full;
  }
}

export const store = new PersistentStore();
