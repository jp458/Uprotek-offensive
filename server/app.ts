import crypto from 'node:crypto';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';
import {
  canManageTargetUser,
  hasWorkspaceAccess,
  resolveInternalBaseUrl,
  usesGlobalStats,
} from './accessControl.js';
import {
  decryptForWorkspace,
  encryptForWorkspace,
  hashPassword,
  signSessionToken,
  verifyAuditChain,
  verifyPassword,
  verifySessionToken,
} from './crypto.js';
import { generateExecutiveReportProse, generateGuidedTestPlan } from './geminiOrchestrator.js';
import {
  INITIAL_PLAYBOOK_BY_TYPE,
  VERIFIED_CWE_REGISTRY,
  WORKER_CONNECTORS,
  getVerifiedCwe,
  isVerifiedCwe,
} from './knowledgeBase.js';
import {
  generateDocxBuffer,
  generateHtmlReport,
  generatePdfBuffer,
  generateSarifJson,
} from './reportGenerator.js';
import { analyzeApkBuffer, buildSampleVulnerableApkBuffer } from './scanners/apkAnalyzer.js';
import { runCopilotRequest, runScopedWebInspection } from './scanners/webScanner.js';
import { isAuthorizationComplete, validateTargetScope } from './scopeEngine.js';
import { store, type StoredUser } from './store.js';
import type {
  AuthorizationForm,
  ClientAsset,
  ClientWorkspace,
  Finding,
  Language,
  Mission,
  PublishedReport,
  UserAccount,
} from '../src/types.js';
import { calculateCvssV31Score, calculateCvssV40Score, parseCvssV40Vector } from '../src/utils/cvss.js';

dotenv.config();

interface AuthedRequest extends Request {
  user?: StoredUser;
  leadActorId?: string;
}

// Active mission AbortControllers for instant Emergency Stop
const activeMissionControllers = new Map<string, AbortController>();

function sanitizeUser(u: StoredUser): UserAccount {
  const { passwordHash: _ph, ...rest } = u;
  return rest;
}

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentification requise.' });
    return;
  }
  const token = header.slice('Bearer '.length).trim();
  const payload = verifySessionToken(token);
  if (!payload) {
    res.status(401).json({ error: 'Session invalide ou expirée.' });
    return;
  }
  const user = store.getState().users.find((u) => u.id === payload.userId);
  if (!user) {
    res.status(401).json({ error: 'Compte utilisateur introuvable.' });
    return;
  }
  req.user = user;
  next();
}

function assertWorkspaceAccess(req: AuthedRequest, res: Response, workspaceId: string): boolean {
  if (!req.user) {
    res.status(401).json({ error: 'Authentification requise.' });
    return false;
  }
  if (!hasWorkspaceAccess(req.user, workspaceId)) {
    store.appendAudit({
      workspaceId,
      timestamp: new Date().toISOString(),
      actorId: req.user.id,
      actorName: req.user.name,
      actorRole: req.user.role,
      action: 'UNAUTHORIZED_WORKSPACE_ACCESS',
      target: workspaceId,
      result: 'blocked',
      details: `Tentative d'accès inter-client bloquée pour ${req.user.email} vers ${workspaceId}.`,
    });
    res.status(403).json({
      error: "Accès refusé : vous n'êtes pas affecté à cet espace client.",
    });
    return false;
  }
  return true;
}

export function createApiApp(): express.Express {
  const app = express();
  app.use(express.json({ limit: '25mb' }));

  // ============================================================================
  // SANDBOX VULNERABLE TARGET (ONLY REACHABLE WHEN EXPLICITLY AUTHORIZED IN SCOPE)
  // Intentionally omits security headers, exposes sample JS secret & unauthenticated BOLA endpoint
  // ============================================================================
  app.get('/sandbox/vuln-app', (_req, res) => {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Set-Cookie', 'upk_sandbox_sid=demo_session_cookie; Path=/sandbox');
    res.send(`<!doctype html>
<html>
<head><title>IvoirePay Sandbox Target</title></head>
<body>
  <h1>IvoirePay Sandbox Portal</h1>
  <p>Cible d'entraînement contrôlée uProtek Offensive.</p>
  <script src="/sandbox/vuln-app/app.js"></script>
</body>
</html>`);
  });

  app.get('/sandbox/vuln-app/app.js', (_req, res) => {
    res.setHeader('Content-Type', 'application/javascript');
    res.send(`
      const API_ENDPOINT = "/sandbox/vuln-app/api/users/1001";
      const apiKey = "upk_sandbox_exposed_client_key_2026";
      console.log("Loaded sandbox client", API_ENDPOINT);
    `);
  });

  app.get('/sandbox/vuln-app/robots.txt', (_req, res) => {
    res.type('text/plain').send('User-agent: *\nDisallow: /sandbox/vuln-app/api/\n');
  });

  app.get('/sandbox/vuln-app/api/users/:id', (req, res) => {
    const id = Number(req.params.id) || 1001;
    res.json({
      id,
      fullName: id === 1001 ? 'Kouadio Yao' : `Client Test #${id}`,
      email: `client.${id}@sandbox-exemple.ci`,
      phone: '+225 07 11 22 33 44',
      balanceXof: 245000,
      role: 'customer',
    });
  });

  // ============================================================================
  // AUTHENTICATION & FIRST-RUN BOOTSTRAP (PRIMARY + COLLABORATOR EMPTY CONSOLE)
  // ============================================================================
  app.get('/api/auth/status', (_req, res) => {
    const state = store.getState();
    const envPasscodeConfigured = Boolean(
      process.env.UPROTEK_ADMIN_PASSCODE && process.env.UPROTEK_ADMIN_PASSCODE.trim().length > 0
    );
    const collabEnvConfigured = Boolean(
      process.env.UPROTEK_COLLAB_ADMIN_PASSCODE &&
        process.env.UPROTEK_COLLAB_ADMIN_PASSCODE.trim().length > 0
    );
    const hasPrimaryLead = state.users.some(
      (u) => u.role === 'lead' && !u.ownWorkspacesOnly && Boolean(u.passwordHash)
    );
    const hasCollabLead = state.users.some(
      (u) => u.role === 'lead' && Boolean(u.ownWorkspacesOnly) && Boolean(u.passwordHash)
    );
    res.json({
      bootstrapRequired: !state.bootstrapCompleted && !envPasscodeConfigured && !hasPrimaryLead,
      envPasscodeConfigured,
      collabBootstrapRequired: !collabEnvConfigured && !hasCollabLead,
      collabEnvConfigured,
      defaultCollabEmail: process.env.UPROTEK_COLLAB_ADMIN_EMAIL?.trim() || 'collab@uprotek.internal',
      geminiConfigured: Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY.trim().length > 0),
    });
  });

  app.post('/api/auth/bootstrap', (req, res) => {
    const state = store.getState();
    const envPasscode = process.env.UPROTEK_ADMIN_PASSCODE?.trim();
    const hasPrimaryLead = state.users.some(
      (u) => u.role === 'lead' && !u.ownWorkspacesOnly && Boolean(u.passwordHash)
    );
    if (state.bootstrapCompleted || hasPrimaryLead || envPasscode) {
      res.status(409).json({ error: 'Le compte responsable initial est déjà configuré.' });
      return;
    }

    const { name, email, passcode } = req.body as {
      name?: string;
      email?: string;
      passcode?: string;
    };

    if (!name?.trim() || !email?.trim() || !passcode || passcode.length < 6) {
      res.status(400).json({ error: 'Nom, email professionnel et code secret (6+ caractères) requis.' });
      return;
    }

    const leadUser: StoredUser = {
      id: `usr-lead-${Date.now()}`,
      name: name.trim(),
      email: email.trim().toLowerCase(),
      role: 'lead',
      assignedWorkspaceIds: state.workspaces.map((w) => w.id),
      ownWorkspacesOnly: false,
      mfaEnabled: true,
      passwordHash: hashPassword(passcode),
      createdAt: new Date().toISOString(),
    };

    state.users.unshift(leadUser);
    state.bootstrapCompleted = true;
    store.save();

    const token = signSessionToken(leadUser.id, leadUser.role);
    res.json({ token, user: sanitizeUser(leadUser) });
  });

  // One-time setup for the second Admin account with an empty isolated console (for collaborators/demo)
  app.post('/api/auth/bootstrap-collab', (req, res) => {
    const state = store.getState();
    const collabEnvPasscode = process.env.UPROTEK_COLLAB_ADMIN_PASSCODE?.trim();
    const hasCollabLead = state.users.some(
      (u) => u.role === 'lead' && Boolean(u.ownWorkspacesOnly) && Boolean(u.passwordHash)
    );
    if (hasCollabLead || collabEnvPasscode) {
      res.status(409).json({ error: 'Le compte Admin collaborateurs (console vide) est déjà configuré.' });
      return;
    }

    const { name, email, passcode } = req.body as {
      name?: string;
      email?: string;
      passcode?: string;
    };

    if (!name?.trim() || !email?.trim() || !passcode || passcode.length < 6) {
      res.status(400).json({ error: 'Nom, email professionnel et code secret (6+ caractères) requis.' });
      return;
    }

    const normalizedEmail = email.trim().toLowerCase();
    if (state.users.some((u) => u.email.toLowerCase() === normalizedEmail)) {
      res.status(409).json({ error: 'Cet email est déjà utilisé par un autre compte uProtek.' });
      return;
    }

    const collabLead: StoredUser = {
      id: `usr-collab-lead-${Date.now()}`,
      name: name.trim(),
      email: normalizedEmail,
      role: 'lead',
      assignedWorkspaceIds: [],
      ownWorkspacesOnly: true,
      mfaEnabled: true,
      passwordHash: hashPassword(passcode),
      createdAt: new Date().toISOString(),
    };

    state.users.push(collabLead);
    store.save();

    const token = signSessionToken(collabLead.id, collabLead.role);
    res.json({ token, user: sanitizeUser(collabLead) });
  });

  app.post('/api/auth/login', (req, res) => {
    const state = store.getState();
    const { email, passcode } = req.body as { email?: string; passcode?: string };
    if (!email?.trim() || !passcode) {
      res.status(400).json({ error: 'Email et mot de passe requis.' });
      return;
    }

    const normalizedEmail = email.trim().toLowerCase();
    const envPasscode = process.env.UPROTEK_ADMIN_PASSCODE?.trim();
    const envCollabEmail = (process.env.UPROTEK_COLLAB_ADMIN_EMAIL?.trim() || 'collab@uprotek.internal').toLowerCase();
    const envCollabPasscode = process.env.UPROTEK_COLLAB_ADMIN_PASSCODE?.trim();

    let user = state.users.find((u) => u.email.toLowerCase() === normalizedEmail);

    // Provision second empty-console Admin on first env-passcode login
    if (!user && envCollabPasscode && normalizedEmail === envCollabEmail && passcode === envCollabPasscode) {
      user = {
        id: `usr-collab-lead-${Date.now()}`,
        name: 'Admin Collaborateurs (Console vide)',
        email: normalizedEmail,
        role: 'lead',
        assignedWorkspaceIds: [],
        ownWorkspacesOnly: true,
        mfaEnabled: true,
        passwordHash: hashPassword(envCollabPasscode),
        createdAt: new Date().toISOString(),
      };
      state.users.push(user);
      store.save();
    } else if (!user && envPasscode && normalizedEmail !== envCollabEmail && passcode === envPasscode) {
      // Provision primary Lead on first env passcode login
      user = {
        id: `usr-lead-${Date.now()}`,
        name: 'Responsable uProtek',
        email: normalizedEmail,
        role: 'lead',
        assignedWorkspaceIds: state.workspaces.map((w) => w.id),
        ownWorkspacesOnly: false,
        mfaEnabled: true,
        passwordHash: hashPassword(envPasscode),
        createdAt: new Date().toISOString(),
      };
      state.users.unshift(user);
      state.bootstrapCompleted = true;
      store.save();
    }

    if (!user) {
      res.status(401).json({ error: 'Identifiants invalides.' });
      return;
    }

    const envPrimaryLeadOk =
      user.role === 'lead' && !user.ownWorkspacesOnly && Boolean(envPasscode) && passcode === envPasscode;
    const envCollabLeadOk =
      user.role === 'lead' &&
      Boolean(user.ownWorkspacesOnly) &&
      user.email.toLowerCase() === envCollabEmail &&
      Boolean(envCollabPasscode) &&
      passcode === envCollabPasscode;
    const hashOk = user.passwordHash ? verifyPassword(passcode, user.passwordHash) : false;

    if (!envPrimaryLeadOk && !envCollabLeadOk && !hashOk) {
      res.status(401).json({ error: 'Identifiants invalides.' });
      return;
    }

    const token = signSessionToken(user.id, user.role);
    res.json({ token, user: sanitizeUser(user) });
  });

  app.get('/api/auth/me', requireAuth, (req: AuthedRequest, res) => {
    res.json({ user: sanitizeUser(req.user!) });
  });

  // Lead-only RBAC perspective switcher to test multi-client isolation live
  app.post('/api/auth/impersonate', requireAuth, (req: AuthedRequest, res) => {
    if (req.user?.role !== 'lead') {
      res.status(403).json({ error: 'Réservé au responsable de mission (lead).' });
      return;
    }
    const { targetUserId } = req.body as { targetUserId?: string };
    const target = store.getState().users.find((u) => u.id === targetUserId);
    if (!target) {
      res.status(404).json({ error: 'Membre introuvable.' });
      return;
    }
    if (!canManageTargetUser(req.user, target)) {
      res.status(403).json({ error: 'Accès interdit : ce membre appartient à un autre périmètre.' });
      return;
    }
    const token = signSessionToken(target.id, target.role);
    res.json({ token, user: sanitizeUser(target) });
  });

  // ============================================================================
  // KNOWLEDGE BASE & TEAM MANAGEMENT
  // ============================================================================
  app.get('/api/knowledge-base', requireAuth, (_req, res) => {
    const state = store.getState();
    res.json({
      cwes: Object.values(VERIFIED_CWE_REGISTRY),
      connectors: WORKER_CONNECTORS,
      scenarios: state.scenarios,
      retexEntries: state.retexEntries,
      recommendationTemplates: state.recommendationTemplates,
    });
  });

  app.post('/api/knowledge-base/recommendations', requireAuth, (req: AuthedRequest, res) => {
    const state = store.getState();
    const { cweId, titleFr, titleEn, recommendationFr, recommendationEn, codeExample } = req.body as {
      cweId: string;
      titleFr: string;
      titleEn: string;
      recommendationFr: string;
      recommendationEn: string;
      codeExample: string;
    };
    if (!isVerifiedCwe(cweId)) {
      res.status(400).json({ error: 'CWE non présent dans le référentiel vérifié.' });
      return;
    }
    const item = {
      id: `rec-tpl-${Date.now()}`,
      cweId: cweId.toUpperCase(),
      titleFr,
      titleEn: titleEn || titleFr,
      recommendationFr,
      recommendationEn: recommendationEn || recommendationFr,
      codeExample: codeExample || '',
      updatedBy: req.user!.name,
      updatedAt: new Date().toISOString(),
    };
    state.recommendationTemplates.unshift(item);
    store.save();
    res.json(item);
  });

  app.post('/api/knowledge-base/scenarios', requireAuth, (req: AuthedRequest, res) => {
    const state = store.getState();
    const { title, category, profile, orientationPrompt, expectedChecks } = req.body as {
      title: string;
      category: string;
      profile: string;
      orientationPrompt: string;
      expectedChecks: string[];
    };
    const item = {
      id: `scn-${Date.now()}`,
      title,
      category,
      profile,
      orientationPrompt,
      expectedChecks: expectedChecks ?? [],
      author: req.user!.name,
      createdAt: new Date().toISOString(),
    };
    state.scenarios.unshift(item);
    store.save();
    res.json(item);
  });

  app.post('/api/knowledge-base/retex', requireAuth, (req: AuthedRequest, res) => {
    const state = store.getState();
    const { missionType, whatWorked, pitfalls, tips } = req.body as {
      missionType: string;
      whatWorked: string;
      pitfalls: string;
      tips: string;
    };
    const entry = {
      id: `ret-${Date.now()}`,
      missionType,
      whatWorked,
      pitfalls,
      tips,
      author: req.user!.name,
      createdAt: new Date().toISOString(),
    };
    state.retexEntries.unshift(entry);
    store.save();
    res.json(entry);
  });

  app.get('/api/team', requireAuth, (req: AuthedRequest, res) => {
    if (req.user?.role !== 'lead') {
      res.status(403).json({ error: 'Accès réservé aux responsables de mission.' });
      return;
    }
    const allUsers = store.getState().users;
    const visibleUsers = allUsers.filter((u) => canManageTargetUser(req.user!, u));
    res.json({ users: visibleUsers.map(sanitizeUser) });
  });

  app.post('/api/team', requireAuth, (req: AuthedRequest, res) => {
    if (req.user?.role !== 'lead') {
      res.status(403).json({ error: 'Accès réservé aux responsables de mission.' });
      return;
    }
    const state = store.getState();
    const { name, email, role, assignedWorkspaceIds, passcode, ownWorkspacesOnly } = req.body as {
      name: string;
      email: string;
      role: 'lead' | 'pentester' | 'reviewer';
      assignedWorkspaceIds: string[];
      passcode?: string;
      ownWorkspacesOnly?: boolean;
    };
    if (!name?.trim() || !email?.trim() || !passcode || passcode.length < 6) {
      res.status(400).json({ error: 'Nom, email et mot de passe (6+ caractères) requis.' });
      return;
    }
    const normalizedEmail = email.trim().toLowerCase();
    if (state.users.some((u) => u.email.toLowerCase() === normalizedEmail)) {
      res.status(409).json({ error: 'Un compte avec cet email existe déjà.' });
      return;
    }

    const isCreatorIsolated = Boolean(req.user.ownWorkspacesOnly);
    const effectiveOwnWorkspacesOnly =
      role === 'lead' ? (isCreatorIsolated ? true : Boolean(ownWorkspacesOnly)) : false;

    const filteredAssigned = (assignedWorkspaceIds ?? []).filter((wsId) =>
      hasWorkspaceAccess(req.user!, wsId)
    );

    const newUser: StoredUser = {
      id: `usr-${Date.now()}`,
      name: name.trim(),
      email: normalizedEmail,
      role,
      assignedWorkspaceIds:
        role === 'lead' && !effectiveOwnWorkspacesOnly
          ? state.workspaces.map((w) => w.id)
          : filteredAssigned,
      ownWorkspacesOnly: effectiveOwnWorkspacesOnly || undefined,
      managedById: isCreatorIsolated ? req.user.id : undefined,
      mfaEnabled: true,
      passwordHash: hashPassword(passcode),
      createdAt: new Date().toISOString(),
    };
    state.users.push(newUser);
    store.save();
    res.json(sanitizeUser(newUser));
  });

  app.patch('/api/team/:userId', requireAuth, (req: AuthedRequest, res) => {
    if (req.user?.role !== 'lead') {
      res.status(403).json({ error: 'Accès réservé aux responsables de mission.' });
      return;
    }
    const state = store.getState();
    const user = state.users.find((u) => u.id === req.params.userId);
    if (!user) {
      res.status(404).json({ error: 'Membre introuvable.' });
      return;
    }
    if (!canManageTargetUser(req.user, user)) {
      res.status(403).json({ error: 'Accès interdit : ce membre appartient à un autre périmètre.' });
      return;
    }
    const { assignedWorkspaceIds, role, passcode } = req.body as {
      assignedWorkspaceIds?: string[];
      role?: 'lead' | 'pentester' | 'reviewer';
      passcode?: string;
    };
    if (assignedWorkspaceIds) {
      user.assignedWorkspaceIds = assignedWorkspaceIds.filter((wsId) =>
        hasWorkspaceAccess(req.user!, wsId)
      );
    }
    if (role) {
      user.role = role;
      if (role === 'lead' && req.user.ownWorkspacesOnly) {
        user.ownWorkspacesOnly = true;
      }
    }
    if (passcode && passcode.length >= 6) user.passwordHash = hashPassword(passcode);
    store.save();
    res.json(sanitizeUser(user));
  });

  // ============================================================================
  // LEAD TRANSVERSE OVERVIEW (ANONYMIZED METRICS, ZERO CROSS-CLIENT EVIDENCE LEAK)
  // ============================================================================
  app.get('/api/overview', requireAuth, (req: AuthedRequest, res) => {
    const state = store.getState();
    const visibleWorkspaces = state.workspaces.filter(
      (w) => !w.archived && hasWorkspaceAccess(req.user!, w.id)
    );
    const visibleIds = new Set(visibleWorkspaces.map((w) => w.id));
    const visibleMissions = state.missions.filter((m) => visibleIds.has(m.workspaceId));
    const visibleFindings = state.findings.filter((f) => visibleIds.has(f.workspaceId));

    const globalScope = usesGlobalStats(req.user!);
    const allMissions = globalScope ? state.missions : visibleMissions;
    const allFindings = globalScope ? state.findings : visibleFindings;

    const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    const topCwes: Record<string, number> = {};
    for (const f of allFindings) {
      if (f.status === 'false_positive') continue;
      severityCounts[f.severity] = (severityCounts[f.severity] || 0) + 1;
      topCwes[f.cweId] = (topCwes[f.cweId] || 0) + 1;
    }

    res.json({
      workspaceCount: visibleWorkspaces.length,
      missionCount: allMissions.length,
      activeMissionsCount: allMissions.filter((m) => ['authorized', 'running'].includes(m.status)).length,
      totalFindingsCount: allFindings.filter((f) => f.status !== 'false_positive').length,
      severityCounts,
      topCwes: Object.entries(topCwes)
        .map(([cweId, count]) => ({ cweId, name: getVerifiedCwe(cweId).nameFr, count }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 5),
      recentMissions: visibleMissions.slice(0, 8),
    });
  });

  // ============================================================================
  // CLIENT WORKSPACES (ISOLATED TENANT BLOCKS)
  // ============================================================================
  app.get('/api/workspaces', requireAuth, (req: AuthedRequest, res) => {
    const state = store.getState();
    const accessible = state.workspaces.filter((w) => hasWorkspaceAccess(req.user!, w.id));
    res.json({ workspaces: accessible });
  });

  app.post('/api/workspaces', requireAuth, (req: AuthedRequest, res) => {
    const state = store.getState();
    const { name, sector, primaryContact, contactEmail, contractRef, dataSensitivity, retentionDays, communicationRules } =
      req.body as Partial<ClientWorkspace>;

    if (!name?.trim() || !sector?.trim() || !primaryContact?.trim()) {
      res.status(400).json({ error: 'Raison sociale, secteur et contact principal requis.' });
      return;
    }

    const id = `ws-${Date.now()}`;
    const salt = crypto.randomBytes(16).toString('hex');
    const ws: ClientWorkspace = {
      id,
      name: name.trim(),
      sector: sector.trim(),
      primaryContact: primaryContact.trim(),
      contactEmail: contactEmail?.trim() || '',
      contractRef: contractRef?.trim() || `CTR-UPK-${new Date().getFullYear()}`,
      dataSensitivity: dataSensitivity ?? 'high',
      retentionDays: Number(retentionDays) || 90,
      communicationRules: communicationRules?.trim() || 'Canaux chiffrés internes uProtek.',
      encryptionKeyFingerprint: crypto.createHash('sha256').update(salt).digest('hex').slice(0, 16).toUpperCase(),
      archived: false,
      createdAt: new Date().toISOString(),
    };

    state.workspaces.push(ws);
    state.workspaceSalts[id] = salt;
    // Always bind newly created workspace to creator's assigned list (essential for ownWorkspacesOnly leads)
    if (!req.user!.assignedWorkspaceIds.includes(id)) {
      req.user!.assignedWorkspaceIds.push(id);
    }
    store.appendAudit({
      workspaceId: id,
      timestamp: new Date().toISOString(),
      actorId: req.user!.id,
      actorName: req.user!.name,
      actorRole: req.user!.role,
      action: 'WORKSPACE_CREATED',
      target: ws.name,
      result: 'info',
      details: `Espace client cloisonné créé avec empreinte de chiffrement ${ws.encryptionKeyFingerprint}.`,
    });
    res.json(ws);
  });

  app.get('/api/workspaces/:workspaceId', requireAuth, (req: AuthedRequest, res) => {
    const { workspaceId } = req.params;
    if (!assertWorkspaceAccess(req, res, workspaceId)) return;

    const state = store.getState();
    const workspace = state.workspaces.find((w) => w.id === workspaceId);
    if (!workspace) {
      res.status(404).json({ error: 'Espace client introuvable.' });
      return;
    }

    const assets = state.assets.filter((a) => a.workspaceId === workspaceId);
    const missions = state.missions.filter((m) => m.workspaceId === workspaceId);
    const findings = state.findings.filter((f) => f.workspaceId === workspaceId);
    const reports = state.reports.filter((r) => r.workspaceId === workspaceId);
    const auditLogs = state.auditLogs.filter((l) => l.workspaceId === workspaceId);
    const vaultSecrets = state.vaultSecrets
      .filter((s) => s.workspaceId === workspaceId)
      .map((s) => ({
        id: s.id,
        workspaceId: s.workspaceId,
        label: s.label,
        roleContext: s.roleContext,
        createdAt: s.createdAt,
        wipeOnClose: s.wipeOnClose,
        maskedPreview: '•••••••••••• (AES-256-GCM)',
      }));

    res.json({ workspace, assets, missions, findings, reports, auditLogs, vaultSecrets });
  });

  app.post('/api/workspaces/:workspaceId/archive', requireAuth, (req: AuthedRequest, res) => {
    const { workspaceId } = req.params;
    if (!assertWorkspaceAccess(req, res, workspaceId)) return;
    const state = store.getState();
    const ws = state.workspaces.find((w) => w.id === workspaceId);
    if (!ws) {
      res.status(404).json({ error: 'Espace client introuvable.' });
      return;
    }
    ws.archived = true;
    const beforeCount = state.vaultSecrets.length;
    state.vaultSecrets = state.vaultSecrets.filter(
      (s) => !(s.workspaceId === workspaceId && s.wipeOnClose)
    );
    const purged = beforeCount - state.vaultSecrets.length;
    store.appendAudit({
      workspaceId,
      timestamp: new Date().toISOString(),
      actorId: req.user!.id,
      actorName: req.user!.name,
      actorRole: req.user!.role,
      action: 'WORKSPACE_ARCHIVED_AND_SECRETS_WIPED',
      target: ws.name,
      result: 'info',
      details: `Espace archivé selon rétention (${ws.retentionDays}j). ${purged} secret(s) du coffre effacé(s).`,
    });
    res.json({ workspace: ws, purgedSecrets: purged });
  });

  // Encrypted Vault Secrets
  app.post('/api/workspaces/:workspaceId/vault', requireAuth, (req: AuthedRequest, res) => {
    const { workspaceId } = req.params;
    if (!assertWorkspaceAccess(req, res, workspaceId)) return;
    const state = store.getState();
    const salt = state.workspaceSalts[workspaceId];
    const { label, roleContext, plaintextSecret, wipeOnClose } = req.body as {
      label: string;
      roleContext: string;
      plaintextSecret: string;
      wipeOnClose?: boolean;
    };
    if (!label?.trim() || !plaintextSecret) {
      res.status(400).json({ error: 'Libellé et secret requis.' });
      return;
    }
    const enc = encryptForWorkspace(plaintextSecret, workspaceId, salt);
    const secret = {
      id: `sec-${Date.now()}`,
      workspaceId,
      label: label.trim(),
      roleContext: roleContext?.trim() || 'standard',
      ...enc,
      createdAt: new Date().toISOString(),
      wipeOnClose: wipeOnClose ?? true,
    };
    state.vaultSecrets.push(secret);
    store.appendAudit({
      workspaceId,
      timestamp: new Date().toISOString(),
      actorId: req.user!.id,
      actorName: req.user!.name,
      actorRole: req.user!.role,
      action: 'VAULT_SECRET_STORED',
      target: secret.label,
      result: 'info',
      details: `Secret chiffré AES-256-GCM enregistré dans le coffre du client.`,
    });
    res.json({ id: secret.id, label: secret.label, roleContext: secret.roleContext, createdAt: secret.createdAt });
  });

  app.post('/api/workspaces/:workspaceId/vault/:secretId/reveal', requireAuth, (req: AuthedRequest, res) => {
    const { workspaceId, secretId } = req.params;
    if (!assertWorkspaceAccess(req, res, workspaceId)) return;
    const state = store.getState();
    const secret = state.vaultSecrets.find((s) => s.id === secretId && s.workspaceId === workspaceId);
    if (!secret) {
      res.status(404).json({ error: 'Secret introuvable dans cet espace.' });
      return;
    }
    const salt = state.workspaceSalts[workspaceId];
    const plaintext = decryptForWorkspace(secret.encryptedValue, secret.iv, secret.authTag, workspaceId, salt);
    store.appendAudit({
      workspaceId,
      timestamp: new Date().toISOString(),
      actorId: req.user!.id,
      actorName: req.user!.name,
      actorRole: req.user!.role,
      action: 'VAULT_SECRET_DECRYPTED',
      target: secret.label,
      result: 'info',
      details: `Secret déchiffré par ${req.user!.name} pour test autorisé.`,
    });
    res.json({ plaintext });
  });

  // Assets Inventory
  app.post('/api/workspaces/:workspaceId/assets', requireAuth, (req: AuthedRequest, res) => {
    const { workspaceId } = req.params;
    if (!assertWorkspaceAccess(req, res, workspaceId)) return;
    const state = store.getState();
    const { name, kind, target, environment, ownerContact, notes } = req.body as Partial<ClientAsset>;
    if (!name?.trim() || !kind || !target?.trim()) {
      res.status(400).json({ error: 'Nom, type et cible requis.' });
      return;
    }
    const asset: ClientAsset = {
      id: `ast-${Date.now()}`,
      workspaceId,
      name: name.trim(),
      kind,
      target: target.trim(),
      environment: environment ?? 'staging',
      ownerContact: ownerContact?.trim() || '',
      authorizationStatus: 'pending',
      notes,
    };
    state.assets.push(asset);
    store.save();
    res.json(asset);
  });

  // Audit Integrity Verification
  app.get('/api/workspaces/:workspaceId/audit/verify', requireAuth, (req: AuthedRequest, res) => {
    const { workspaceId } = req.params;
    if (!assertWorkspaceAccess(req, res, workspaceId)) return;
    const state = store.getState();
    const verification = verifyAuditChain(state.auditLogs);
    const workspaceLogs = state.auditLogs.filter((l) => l.workspaceId === workspaceId);
    res.json({
      chainValid: verification.valid,
      brokenIndex: verification.brokenIndex,
      totalEntriesGlobal: state.auditLogs.length,
      workspaceEntries: workspaceLogs.length,
    });
  });

  // ============================================================================
  // MISSIONS, AUTHORIZATION GATE, SCOPE ENGINE & EXECUTION
  // ============================================================================
  app.post('/api/workspaces/:workspaceId/missions', requireAuth, (req: AuthedRequest, res) => {
    const { workspaceId } = req.params;
    if (!assertWorkspaceAccess(req, res, workspaceId)) return;
    const state = store.getState();
    const { title, missionType, targetAssetId, intrusionLevel, rateLimitRps, profilePreset, expertOrientation, focusAreas, complianceFrameworks } =
      req.body as Partial<Mission>;

    if (!title?.trim() || !missionType || !targetAssetId) {
      res.status(400).json({ error: 'Titre, type de mission et actif cible requis.' });
      return;
    }

    const asset = state.assets.find((a) => a.id === targetAssetId && a.workspaceId === workspaceId);
    if (!asset) {
      res.status(400).json({ error: "L'actif cible doit appartenir à cet espace client." });
      return;
    }

    const playbookItems = INITIAL_PLAYBOOK_BY_TYPE[missionType].map((p) => ({
      ...p,
      status: 'not_tested' as const,
    }));

    const now = new Date().toISOString();
    const mission: Mission = {
      id: `mis-${Date.now()}`,
      workspaceId,
      code: `UPK-${workspaceId.slice(3, 6).toUpperCase()}-${String(state.missions.length + 1).padStart(2, '0')}`,
      title: title.trim(),
      missionType,
      targetAssetId,
      intrusionLevel: intrusionLevel ?? 2,
      rateLimitRps: rateLimitRps ?? 3,
      profilePreset: profilePreset || 'Standard Web/API',
      expertOrientation: expertOrientation || '',
      focusAreas: focusAreas ?? [],
      expertHypotheses: '',
      complianceFrameworks: complianceFrameworks ?? ['OWASP', 'ISO 27001:2022'],
      status: 'draft',
      testPlan: [],
      actionLog: [],
      playbookChecks: playbookItems,
      attackChains: [],
      timeSpentMinutes: 0,
      targetHealth: { avgLatencyMs: 0, consecutive5xx: 0, degraded: false },
      createdBy: req.user!.id,
      createdAt: now,
      updatedAt: now,
    };

    state.missions.unshift(mission);
    store.appendAudit({
      workspaceId,
      missionId: mission.id,
      timestamp: now,
      actorId: req.user!.id,
      actorName: req.user!.name,
      actorRole: req.user!.role,
      action: 'MISSION_CREATED',
      target: `${mission.code} — ${mission.title}`,
      result: 'info',
      details: `Nouvelle mission créée en statut brouillon (autorisation requise avant exécution).`,
    });
    res.json(mission);
  });

  app.get('/api/missions/:missionId', requireAuth, (req: AuthedRequest, res) => {
    const state = store.getState();
    const mission = state.missions.find((m) => m.id === req.params.missionId);
    if (!mission) {
      res.status(404).json({ error: 'Mission introuvable.' });
      return;
    }
    if (!assertWorkspaceAccess(req, res, mission.workspaceId)) return;

    const workspace = state.workspaces.find((w) => w.id === mission.workspaceId);
    const asset = state.assets.find((a) => a.id === mission.targetAssetId);
    const findings = state.findings.filter((f) => f.missionId === mission.id);
    const reports = state.reports.filter((r) => r.missionId === mission.id);
    const auditLogs = state.auditLogs.filter((l) => l.missionId === mission.id);

    res.json({ mission, workspace, asset, findings, reports, auditLogs });
  });

  // Save & validate Authorization Form (unlocks offensive modules only when complete)
  app.put('/api/missions/:missionId/authorization', requireAuth, (req: AuthedRequest, res) => {
    const state = store.getState();
    const mission = state.missions.find((m) => m.id === req.params.missionId);
    if (!mission) {
      res.status(404).json({ error: 'Mission introuvable.' });
      return;
    }
    if (!assertWorkspaceAccess(req, res, mission.workspaceId)) return;

    const authBody = req.body as AuthorizationForm & { documentBase64?: string };
    const docHash = authBody.documentBase64
      ? crypto.createHash('sha256').update(Buffer.from(authBody.documentBase64, 'base64')).digest('hex')
      : authBody.documentHashSha256 ||
        crypto.createHash('sha256').update(authBody.documentFileName || '').digest('hex');

    const form: AuthorizationForm = {
      clientLegalName: authBody.clientLegalName ?? '',
      clientLegalContact: authBody.clientLegalContact ?? '',
      providerName: authBody.providerName || 'uProtek Offensive',
      testerName: authBody.testerName || req.user!.name,
      attestationSigned: Boolean(authBody.attestationSigned),
      allowedDomains: (authBody.allowedDomains ?? []).filter((d) => d.trim().length > 0),
      allowedIps: (authBody.allowedIps ?? []).filter((d) => d.trim().length > 0),
      allowedMobileIds: (authBody.allowedMobileIds ?? []).filter((d) => d.trim().length > 0),
      exclusions: (authBody.exclusions ?? []).filter((d) => d.trim().length > 0),
      allowInternalSandbox: Boolean(authBody.allowInternalSandbox),
      windowStart: authBody.windowStart,
      windowEnd: authBody.windowEnd,
      constraints: authBody.constraints ?? {
        noDos: true,
        noSocialEngineering: true,
        noProdDataMutation: true,
        testAccountsProvided: false,
      },
      emergencyContact: authBody.emergencyContact ?? '',
      documentFileName: authBody.documentFileName ?? '',
      documentHashSha256: docHash,
      signedAt: new Date().toISOString(),
    };

    const validation = isAuthorizationComplete(form);
    if (!validation.allowed) {
      res.status(400).json({ error: validation.message, reasonCode: validation.reasonCode });
      return;
    }

    mission.authorization = form;
    if (mission.status === 'draft' || mission.status === 'halted') {
      mission.status = 'authorized';
    }
    mission.updatedAt = new Date().toISOString();

    const asset = state.assets.find((a) => a.id === mission.targetAssetId);
    if (asset) asset.authorizationStatus = 'authorized';

    store.appendAudit({
      workspaceId: mission.workspaceId,
      missionId: mission.id,
      timestamp: new Date().toISOString(),
      actorId: req.user!.id,
      actorName: req.user!.name,
      actorRole: req.user!.role,
      action: 'AUTHORIZATION_SIGNED_AND_UNLOCKED',
      target: `${form.clientLegalName} (${form.documentFileName})`,
      result: 'allowed',
      details: `Périmètre débloqué (${form.allowedDomains.join(', ') || 'sandbox'}). SHA-256: ${docHash.slice(0, 16)}...`,
    });

    res.json({ mission, validation });
  });

  // Update mission settings (orientation, intrusion level, rate limit, time spent)
  app.patch('/api/missions/:missionId', requireAuth, (req: AuthedRequest, res) => {
    const state = store.getState();
    const mission = state.missions.find((m) => m.id === req.params.missionId);
    if (!mission) {
      res.status(404).json({ error: 'Mission introuvable.' });
      return;
    }
    if (!assertWorkspaceAccess(req, res, mission.workspaceId)) return;

    const {
      intrusionLevel,
      rateLimitRps,
      profilePreset,
      expertOrientation,
      focusAreas,
      expertHypotheses,
      timeSpentMinutes,
      testPlan,
    } = req.body as Partial<Mission>;

    if (intrusionLevel !== undefined) mission.intrusionLevel = intrusionLevel;
    if (rateLimitRps !== undefined) mission.rateLimitRps = Math.max(1, Math.min(50, rateLimitRps));
    if (profilePreset !== undefined) mission.profilePreset = profilePreset;
    if (expertOrientation !== undefined) mission.expertOrientation = expertOrientation;
    if (focusAreas !== undefined) mission.focusAreas = focusAreas;
    if (expertHypotheses !== undefined) mission.expertHypotheses = expertHypotheses;
    if (timeSpentMinutes !== undefined) mission.timeSpentMinutes = timeSpentMinutes;
    if (testPlan !== undefined) mission.testPlan = testPlan;

    mission.updatedAt = new Date().toISOString();
    store.save();
    res.json({ mission });
  });

  // Delete a created mission (lead or pentester assigned to the client workspace)
  app.delete('/api/missions/:missionId', requireAuth, (req: AuthedRequest, res) => {
    if (req.user?.role === 'reviewer') {
      res.status(403).json({ error: 'Un relecteur GRC ne peut pas supprimer une mission.' });
      return;
    }
    const state = store.getState();
    const idx = state.missions.findIndex((m) => m.id === req.params.missionId);
    if (idx === -1) {
      res.status(404).json({ error: 'Mission introuvable.' });
      return;
    }
    const mission = state.missions[idx];
    if (!assertWorkspaceAccess(req, res, mission.workspaceId)) return;

    state.missions.splice(idx, 1);
    const beforeFindings = state.findings.length;
    state.findings = state.findings.filter((f) => f.missionId !== mission.id);
    const removedFindings = beforeFindings - state.findings.length;

    const beforeReports = state.reports.length;
    state.reports = state.reports.filter((r) => r.missionId !== mission.id);
    const removedReports = beforeReports - state.reports.length;

    store.appendAudit({
      workspaceId: mission.workspaceId,
      missionId: mission.id,
      timestamp: new Date().toISOString(),
      actorId: req.user!.id,
      actorName: req.user!.name,
      actorRole: req.user!.role,
      action: 'MISSION_DELETED',
      target: `${mission.code} — ${mission.title}`,
      result: 'info',
      details: `Mission supprimée par ${req.user!.name} (${removedFindings} constat(s) et ${removedReports} rapport(s) associés nettoyés).`,
    });

    res.json({
      deletedMissionId: mission.id,
      removedFindings,
      removedReports,
    });
  });

  // Scope Check endpoint (verifies and logs out-of-scope blocking)
  app.post('/api/missions/:missionId/scope-check', requireAuth, (req: AuthedRequest, res) => {
    const state = store.getState();
    const mission = state.missions.find((m) => m.id === req.params.missionId);
    if (!mission) {
      res.status(404).json({ error: 'Mission introuvable.' });
      return;
    }
    if (!assertWorkspaceAccess(req, res, mission.workspaceId)) return;

    const { targetUrl } = req.body as { targetUrl: string };
    const check = validateTargetScope({
      targetUrl,
      authorization: mission.authorization,
      missionHalted: mission.status === 'halted',
    });

    mission.actionLog.unshift({
      id: `act-${Date.now()}`,
      missionId: mission.id,
      timestamp: new Date().toISOString(),
      actor: req.user!.name,
      phase: 'Scope Engine',
      action: 'Test périmètre',
      target: targetUrl,
      engine: 'scope_engine',
      outcome: check.allowed ? 'ok' : 'blocked',
      details: `[${check.reasonCode}] ${check.message}`,
    });

    store.appendAudit({
      workspaceId: mission.workspaceId,
      missionId: mission.id,
      timestamp: new Date().toISOString(),
      actorId: req.user!.id,
      actorName: req.user!.name,
      actorRole: req.user!.role,
      action: 'SCOPE_CHECK',
      target: targetUrl,
      result: check.allowed ? 'allowed' : 'blocked',
      details: check.message,
    });

    res.json({ check, actionLog: mission.actionLog });
  });

  // Emergency Stop (always available, stops active controllers immediately)
  app.post('/api/missions/:missionId/emergency-stop', requireAuth, (req: AuthedRequest, res) => {
    const state = store.getState();
    const mission = state.missions.find((m) => m.id === req.params.missionId);
    if (!mission) {
      res.status(404).json({ error: 'Mission introuvable.' });
      return;
    }
    if (!assertWorkspaceAccess(req, res, mission.workspaceId)) return;

    const controller = activeMissionControllers.get(mission.id);
    if (controller) {
      controller.abort();
      activeMissionControllers.delete(mission.id);
    }

    mission.status = 'halted';
    mission.updatedAt = new Date().toISOString();
    mission.actionLog.unshift({
      id: `act-${Date.now()}`,
      missionId: mission.id,
      timestamp: new Date().toISOString(),
      actor: req.user!.name,
      phase: "Arrêt d'urgence",
      action: 'EMERGENCY_STOP',
      target: mission.code,
      engine: 'scope_engine',
      outcome: 'blocked',
      details: "Tous les processus actifs de la mission ont été immédiatement interrompus par l'opérateur.",
    });

    store.appendAudit({
      workspaceId: mission.workspaceId,
      missionId: mission.id,
      timestamp: new Date().toISOString(),
      actorId: req.user!.id,
      actorName: req.user!.name,
      actorRole: req.user!.role,
      action: 'EMERGENCY_STOP_TRIGGERED',
      target: mission.code,
      result: 'halted',
      details: `Arrêt d'urgence déclenché par ${req.user!.name}.`,
    });

    res.json({ mission });
  });

  // AI Orchestrator: Generate Guided Test Plan
  app.post('/api/missions/:missionId/ai-plan', requireAuth, async (req: AuthedRequest, res) => {
    const state = store.getState();
    const mission = state.missions.find((m) => m.id === req.params.missionId);
    if (!mission) {
      res.status(404).json({ error: 'Mission introuvable.' });
      return;
    }
    if (!assertWorkspaceAccess(req, res, mission.workspaceId)) return;

    const authCheck = isAuthorizationComplete(mission.authorization);
    if (!authCheck.allowed) {
      res.status(403).json({ error: authCheck.message });
      return;
    }

    const asset = state.assets.find((a) => a.id === mission.targetAssetId);
    try {
      const result = await generateGuidedTestPlan({
        mission,
        targetDescription: `${asset?.name ?? ''} (${asset?.target ?? ''})`,
      });
      mission.testPlan = result.steps;
      mission.updatedAt = new Date().toISOString();
      store.appendAudit({
        workspaceId: mission.workspaceId,
        missionId: mission.id,
        timestamp: new Date().toISOString(),
        actorId: req.user!.id,
        actorName: req.user!.name,
        actorRole: req.user!.role,
        action: 'AI_TEST_PLAN_GENERATED',
        target: mission.code,
        result: 'info',
        details: `Plan IA généré (${result.steps.length} étapes) selon consigne : ${mission.expertOrientation.slice(0, 120)}`,
      });
      res.json({ reasoning: result.reasoning, testPlan: mission.testPlan });
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      res.status(502).json({ error: `Orchestrateur Gemini indisponible : ${message}` });
    }
  });

  // Execute Real Scoped Web Inspection
  app.post('/api/missions/:missionId/execute/web-recon', requireAuth, async (req: AuthedRequest, res) => {
    const state = store.getState();
    const mission = state.missions.find((m) => m.id === req.params.missionId);
    if (!mission) {
      res.status(404).json({ error: 'Mission introuvable.' });
      return;
    }
    if (!assertWorkspaceAccess(req, res, mission.workspaceId)) return;

    if (mission.status === 'halted') {
      res.status(409).json({ error: "Mission en arrêt d'urgence. Réautorisez la mission pour reprendre." });
      return;
    }

    const asset = state.assets.find((a) => a.id === mission.targetAssetId);
    const { targetUrl } = req.body as { targetUrl?: string };
    const effectiveTarget = targetUrl?.trim() || asset?.target || '';

    const controller = new AbortController();
    activeMissionControllers.set(mission.id, controller);
    mission.status = 'running';
    store.save();

    try {
      const internalBaseUrl = resolveInternalBaseUrl(req.headers);
      const result = await runScopedWebInspection({
        targetUrl: effectiveTarget,
        authorization: mission.authorization,
        missionHalted: false,
        rateLimitRps: mission.rateLimitRps,
        actorName: req.user!.name,
        signal: controller.signal,
        internalBaseUrl,
      });

      const now = new Date().toISOString();
      for (const l of result.logs.reverse()) {
        mission.actionLog.unshift({
          id: `act-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          missionId: mission.id,
          ...l,
        });
      }

      const addedFindings: Finding[] = [];
      for (const f of result.findings) {
        const duplicate = state.findings.find(
          (ex) => ex.missionId === mission.id && ex.title === f.title && ex.affectedAsset === f.affectedAsset
        );
        if (!duplicate) {
          const created: Finding = {
            ...f,
            id: `fnd-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
            workspaceId: mission.workspaceId,
            missionId: mission.id,
            referenceCode: `UPK-${mission.code.split('-')[1] || 'WEB'}-${String(state.findings.length + 1).padStart(3, '0')}`,
            createdAt: now,
            updatedAt: now,
          };
          state.findings.push(created);
          addedFindings.push(created);
        }
      }

      for (const pb of mission.playbookChecks) {
        if (['WSTG-INFO-02', 'WSTG-CONF-07', 'API4:2023'].includes(pb.code)) {
          pb.status = addedFindings.length > 0 ? 'finding' : 'tested_clean';
          pb.updatedBy = req.user!.name;
          pb.updatedAt = now;
        }
      }

      mission.targetHealth = {
        avgLatencyMs: result.avgLatencyMs,
        consecutive5xx: result.consecutive5xx,
        degraded: result.degraded,
        lastCheckedAt: now,
      };
      mission.status = result.degraded ? 'paused_degradation' : 'authorized';
      mission.updatedAt = now;

      store.appendAudit({
        workspaceId: mission.workspaceId,
        missionId: mission.id,
        timestamp: now,
        actorId: req.user!.id,
        actorName: req.user!.name,
        actorRole: req.user!.role,
        action: 'WEB_RECON_EXECUTED',
        target: effectiveTarget,
        result: 'allowed',
        details: `Reconnaissance HTTP/TLS exécutée (${result.httpEvidence.length} requêtes, ${addedFindings.length} nouveau(x) constat(s)).`,
      });

      res.json({
        result,
        addedFindings,
        mission,
      });
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      const code = (error as Error & { code?: string }).code;

      mission.actionLog.unshift({
        id: `act-${Date.now()}`,
        missionId: mission.id,
        timestamp: new Date().toISOString(),
        actor: req.user!.name,
        phase: 'Scope / Execution',
        action: 'Web Recon',
        target: effectiveTarget,
        engine: 'scope_engine',
        outcome: 'blocked',
        details: msg,
      });
      if ((mission.status as string) !== 'halted') {
        mission.status = 'authorized';
      }

      store.appendAudit({
        workspaceId: mission.workspaceId,
        missionId: mission.id,
        timestamp: new Date().toISOString(),
        actorId: req.user!.id,
        actorName: req.user!.name,
        actorRole: req.user!.role,
        action: 'WEB_RECON_BLOCKED',
        target: effectiveTarget,
        result: 'blocked',
        details: `[${code ?? 'BLOCKED'}] ${msg}`,
      });

      res.status(403).json({ error: msg, code });
    } finally {
      activeMissionControllers.delete(mission.id);
    }
  });

  // Copilote Manual HTTP Request Replay/Mutate
  app.post('/api/missions/:missionId/copilot', requireAuth, async (req: AuthedRequest, res) => {
    const state = store.getState();
    const mission = state.missions.find((m) => m.id === req.params.missionId);
    if (!mission) {
      res.status(404).json({ error: 'Mission introuvable.' });
      return;
    }
    if (!assertWorkspaceAccess(req, res, mission.workspaceId)) return;

    const { method, url, headers, body } = req.body as {
      method: string;
      url: string;
      headers?: Record<string, string>;
      body?: string;
    };

    try {
      const internalBaseUrl = resolveInternalBaseUrl(req.headers);
      const evidence = await runCopilotRequest({
        method: method || 'GET',
        url,
        headers: headers ?? {},
        body,
        authorization: mission.authorization,
        missionHalted: mission.status === 'halted',
        internalBaseUrl,
      });

      mission.actionLog.unshift({
        id: `act-${Date.now()}`,
        missionId: mission.id,
        timestamp: evidence.timestamp,
        actor: req.user!.name,
        phase: 'Copilote HTTP',
        action: evidence.method,
        target: evidence.url,
        engine: 'copilot',
        outcome: 'ok',
        httpStatus: evidence.statusCode,
        durationMs: evidence.durationMs,
        details: `Copilote : ${evidence.method} ${evidence.url} -> HTTP ${evidence.statusCode} (${evidence.durationMs}ms)`,
      });

      store.appendAudit({
        workspaceId: mission.workspaceId,
        missionId: mission.id,
        timestamp: evidence.timestamp,
        actorId: req.user!.id,
        actorName: req.user!.name,
        actorRole: req.user!.role,
        action: 'COPILOT_HTTP_REPLAY',
        target: `${evidence.method} ${evidence.url}`,
        result: 'allowed',
        details: `HTTP ${evidence.statusCode} en ${evidence.durationMs}ms`,
      });

      res.json({ evidence });
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      mission.actionLog.unshift({
        id: `act-${Date.now()}`,
        missionId: mission.id,
        timestamp: new Date().toISOString(),
        actor: req.user!.name,
        phase: 'Copilote HTTP',
        action: method || 'GET',
        target: url,
        engine: 'scope_engine',
        outcome: 'blocked',
        details: msg,
      });
      store.appendAudit({
        workspaceId: mission.workspaceId,
        missionId: mission.id,
        timestamp: new Date().toISOString(),
        actorId: req.user!.id,
        actorName: req.user!.name,
        actorRole: req.user!.role,
        action: 'COPILOT_BLOCKED',
        target: url,
        result: 'blocked',
        details: msg,
      });
      res.status(403).json({ error: msg });
    }
  });

  // Real APK Static Analysis (uploaded base64 .apk/.zip or voluntary DIVA-like sandbox APK)
  app.post('/api/missions/:missionId/execute/apk-static', requireAuth, (req: AuthedRequest, res) => {
    const state = store.getState();
    const mission = state.missions.find((m) => m.id === req.params.missionId);
    if (!mission) {
      res.status(404).json({ error: 'Mission introuvable.' });
      return;
    }
    if (!assertWorkspaceAccess(req, res, mission.workspaceId)) return;

    if (mission.status === 'halted') {
      res.status(409).json({ error: "Mission en arrêt d'urgence." });
      return;
    }

    const authCheck = isAuthorizationComplete(mission.authorization);
    if (!authCheck.allowed) {
      res.status(403).json({ error: authCheck.message });
      return;
    }

    const { fileName, fileBase64, useSampleApk } = req.body as {
      fileName?: string;
      fileBase64?: string;
      useSampleApk?: boolean;
    };

    let buffer: Buffer;
    let effectiveFileName = fileName || 'uploaded-app.apk';
    if (useSampleApk) {
      buffer = buildSampleVulnerableApkBuffer();
      effectiveFileName = 'IvoirePay-Sandbox-v2.4.1-debug.apk';
    } else if (fileBase64) {
      buffer = Buffer.from(fileBase64, 'base64');
    } else {
      res.status(400).json({ error: 'Fichier .apk/.zip ou option APK de démonstration requis.' });
      return;
    }

    try {
      const analysis = analyzeApkBuffer(buffer, effectiveFileName);
      const now = new Date().toISOString();

      if (
        analysis.extractedPackageName &&
        mission.authorization?.allowedMobileIds.length &&
        !mission.authorization.allowedMobileIds.includes(analysis.extractedPackageName) &&
        !mission.authorization.allowInternalSandbox
      ) {
        const msg = `Package ID ${analysis.extractedPackageName} absent de la liste allowedMobileIds du formulaire d'autorisation.`;
        store.appendAudit({
          workspaceId: mission.workspaceId,
          missionId: mission.id,
          timestamp: now,
          actorId: req.user!.id,
          actorName: req.user!.name,
          actorRole: req.user!.role,
          action: 'APK_OUT_OF_SCOPE_BLOCKED',
          target: analysis.extractedPackageName,
          result: 'blocked',
          details: msg,
        });
        res.status(403).json({ error: msg });
        return;
      }

      const asset = state.assets.find((a) => a.id === mission.targetAssetId);
      if (asset) {
        asset.apkMetadata = {
          fileName: analysis.fileName,
          packageName: analysis.extractedPackageName,
          versionName: analysis.extractedVersionName,
          permissionsCount: analysis.permissions.length,
          fileSizeBytes: analysis.fileSizeBytes,
        };
        asset.lastScannedAt = now;
      }

      const addedFindings: Finding[] = [];
      for (const f of analysis.findings) {
        const duplicate = state.findings.find(
          (ex) => ex.missionId === mission.id && ex.title === f.title
        );
        if (!duplicate) {
          const created: Finding = {
            ...f,
            id: `fnd-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
            workspaceId: mission.workspaceId,
            missionId: mission.id,
            referenceCode: `UPK-MOB-${String(state.findings.length + 1).padStart(3, '0')}`,
            createdAt: now,
            updatedAt: now,
          };
          state.findings.push(created);
          addedFindings.push(created);
        }
      }

      for (const pb of mission.playbookChecks) {
        if (['MASVS-PLATFORM-1', 'MASVS-STORAGE-1', 'MASVS-NETWORK-1', 'MASVS-CODE-4'].includes(pb.code)) {
          pb.status = addedFindings.some((f) => f.masvsControl?.startsWith(pb.code.split('-').slice(0, 2).join('-')))
            ? 'finding'
            : 'tested_clean';
          pb.updatedBy = req.user!.name;
          pb.updatedAt = now;
        }
      }

      mission.actionLog.unshift({
        id: `act-${Date.now()}`,
        missionId: mission.id,
        timestamp: now,
        actor: req.user!.name,
        phase: 'Analyse Statique Mobile',
        action: 'APK_STATIC_ANALYZER',
        target: `${effectiveFileName} (${analysis.extractedPackageName ?? 'package inconnu'})`,
        engine: 'node_apk',
        outcome: 'ok',
        details: `${analysis.entriesCount} entrées analysées (${analysis.manifestMode}), ${addedFindings.length} nouveau(x) constat(s) MASVS v2.`,
      });

      store.appendAudit({
        workspaceId: mission.workspaceId,
        missionId: mission.id,
        timestamp: now,
        actorId: req.user!.id,
        actorName: req.user!.name,
        actorRole: req.user!.role,
        action: 'APK_STATIC_ANALYSIS_COMPLETED',
        target: effectiveFileName,
        result: 'allowed',
        details: `SHA-256 ${analysis.sha256.slice(0, 16)}... — ${addedFindings.length} constat(s) extraits.`,
      });

      res.json({ analysis, addedFindings, mission });
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      res.status(400).json({ error: `Impossible de parser l'archive APK/ZIP : ${msg}` });
    }
  });

  // Playbook item status update
  app.patch('/api/missions/:missionId/playbook/:itemId', requireAuth, (req: AuthedRequest, res) => {
    const state = store.getState();
    const mission = state.missions.find((m) => m.id === req.params.missionId);
    if (!mission) {
      res.status(404).json({ error: 'Mission introuvable.' });
      return;
    }
    if (!assertWorkspaceAccess(req, res, mission.workspaceId)) return;

    const item = mission.playbookChecks.find((p) => p.itemId === req.params.itemId);
    if (!item) {
      res.status(404).json({ error: 'Contrôle playbook introuvable.' });
      return;
    }
    const { status, justification } = req.body as {
      status: 'not_tested' | 'tested_clean' | 'finding' | 'not_applicable';
      justification?: string;
    };
    if (status === 'not_applicable' && !justification?.trim()) {
      res.status(400).json({ error: 'Une justification est obligatoire pour marquer un contrôle Non Applicable.' });
      return;
    }
    item.status = status;
    item.justification = justification;
    item.updatedBy = req.user!.name;
    item.updatedAt = new Date().toISOString();
    store.save();
    res.json({ playbookChecks: mission.playbookChecks });
  });

  // Retest cloning
  app.post('/api/missions/:missionId/retest', requireAuth, (req: AuthedRequest, res) => {
    const state = store.getState();
    const source = state.missions.find((m) => m.id === req.params.missionId);
    if (!source) {
      res.status(404).json({ error: 'Mission source introuvable.' });
      return;
    }
    if (!assertWorkspaceAccess(req, res, source.workspaceId)) return;

    const now = new Date().toISOString();
    const retestMission: Mission = {
      ...source,
      id: `mis-${Date.now()}`,
      code: `${source.code}-RT`,
      title: `[Retest] ${source.title}`,
      status: 'draft',
      retestOfMissionId: source.id,
      actionLog: [],
      timeSpentMinutes: 0,
      createdBy: req.user!.id,
      createdAt: now,
      updatedAt: now,
      authorization: undefined,
    };

    state.missions.unshift(retestMission);

    const openFindings = state.findings.filter(
      (f) => f.missionId === source.id && ['new', 'confirmed'].includes(f.status)
    );
    for (const f of openFindings) {
      state.findings.push({
        ...f,
        id: `fnd-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        missionId: retestMission.id,
        createdAt: now,
        updatedAt: now,
      });
    }

    store.appendAudit({
      workspaceId: source.workspaceId,
      missionId: retestMission.id,
      timestamp: now,
      actorId: req.user!.id,
      actorName: req.user!.name,
      actorRole: req.user!.role,
      action: 'RETEST_MISSION_CREATED',
      target: retestMission.code,
      result: 'info',
      details: `Mission de retest créée depuis ${source.code} (${openFindings.length} constats ouverts repris).`,
    });

    res.json({ mission: retestMission });
  });

  // ============================================================================
  // FINDINGS MANAGEMENT (MANUAL CREATION, TRIAGE, CVSS, HUMAN VALIDATION)
  // ============================================================================
  app.post('/api/missions/:missionId/findings', requireAuth, (req: AuthedRequest, res) => {
    const state = store.getState();
    const mission = state.missions.find((m) => m.id === req.params.missionId);
    if (!mission) {
      res.status(404).json({ error: 'Mission introuvable.' });
      return;
    }
    if (!assertWorkspaceAccess(req, res, mission.workspaceId)) return;

    const body = req.body as Partial<Finding>;
    if (!body.title?.trim() || !body.cweId || !body.evidenceSummary?.trim()) {
      res.status(400).json({ error: 'Titre, CWE vérifié et preuve minimale requis.' });
      return;
    }
    if (!isVerifiedCwe(body.cweId)) {
      res.status(400).json({ error: `Référence ${body.cweId} absente du référentiel CWE vérifié.` });
      return;
    }

    const cwe = getVerifiedCwe(body.cweId);
    const cvssVer = body.cvssVersion ?? '4.0';
    let score = body.cvssScore ?? 5.0;
    let severity = body.severity ?? 'medium';
    let vector = body.cvssVector ?? '';

    if (cvssVer === '4.0' && vector.startsWith('CVSS:4.0')) {
      const calc = calculateCvssV40Score(parseCvssV40Vector(vector));
      score = calc.score;
      severity = body.severityOverridden && body.severity ? body.severity : calc.severity;
      vector = calc.vector;
    } else if (!vector) {
      const calc = calculateCvssV40Score(parseCvssV40Vector(''));
      score = calc.score;
      severity = body.severity ?? calc.severity;
      vector = calc.vector;
    }

    const now = new Date().toISOString();
    const finding: Finding = {
      id: `fnd-${Date.now()}`,
      workspaceId: mission.workspaceId,
      missionId: mission.id,
      referenceCode: `UPK-${mission.code.split('-')[1] || 'MAN'}-${String(state.findings.length + 1).padStart(3, '0')}`,
      title: body.title.trim(),
      titleEn: body.titleEn?.trim() || body.title.trim(),
      affectedAsset: body.affectedAsset?.trim() || mission.targetAssetId,
      severity,
      cvssVersion: cvssVer,
      cvssVector: vector,
      cvssScore: score,
      severityOverridden: body.severityOverridden,
      severityJustification: body.severityJustification,
      confidence: body.confidence ?? 'confirmed',
      status: body.status ?? 'confirmed',
      cweId: cwe.id,
      owaspCategory: body.owaspCategory || cwe.owaspWeb,
      masvsControl: body.masvsControl || cwe.masvs,
      mitreAttackId: cwe.mitreAttack,
      capecId: cwe.capec,
      iso27001Controls: cwe.iso27001,
      pciDssControls: cwe.pciDss,
      artciRgpdNote: cwe.artciRgpd,
      technicalDescription: body.technicalDescription?.trim() || '',
      technicalDescriptionEn: body.technicalDescriptionEn?.trim() || body.technicalDescription?.trim() || '',
      businessImpact: body.businessImpact?.trim() || '',
      businessImpactEn: body.businessImpactEn?.trim() || body.businessImpact?.trim() || '',
      reproductionSteps: body.reproductionSteps ?? [],
      evidenceSummary: body.evidenceSummary.trim(),
      httpEvidence: body.httpEvidence,
      recommendation: body.recommendation?.trim() || '',
      recommendationEn: body.recommendationEn?.trim() || body.recommendation?.trim() || '',
      remediationEffort: body.remediationEffort ?? 'short_term',
      manuallyModified: true,
      humanValidatedBy: req.user!.name,
      humanValidatedAt: now,
      createdAt: now,
      updatedAt: now,
    };

    state.findings.unshift(finding);
    store.appendAudit({
      workspaceId: mission.workspaceId,
      missionId: mission.id,
      timestamp: now,
      actorId: req.user!.id,
      actorName: req.user!.name,
      actorRole: req.user!.role,
      action: 'FINDING_ADDED_MANUAL',
      target: `${finding.referenceCode} — ${finding.title}`,
      result: 'info',
      details: `Constat saisi manuellement (${finding.cweId}, CVSS ${finding.cvssScore}).`,
    });

    res.json(finding);
  });

  app.patch('/api/findings/:findingId', requireAuth, (req: AuthedRequest, res) => {
    const state = store.getState();
    const finding = state.findings.find((f) => f.id === req.params.findingId);
    if (!finding) {
      res.status(404).json({ error: 'Constat introuvable.' });
      return;
    }
    if (!assertWorkspaceAccess(req, res, finding.workspaceId)) return;

    const patch = req.body as Partial<Finding> & { validateHuman?: boolean };
    if (patch.cweId) {
      if (!isVerifiedCwe(patch.cweId)) {
        res.status(400).json({ error: `Référence ${patch.cweId} non reconnue dans la base vérifiée.` });
        return;
      }
      const cwe = getVerifiedCwe(patch.cweId);
      finding.cweId = cwe.id;
      finding.owaspCategory = patch.owaspCategory ?? cwe.owaspWeb;
      finding.iso27001Controls = cwe.iso27001;
      finding.pciDssControls = cwe.pciDss;
      finding.mitreAttackId = cwe.mitreAttack;
      finding.capecId = cwe.capec;
    }

    if (patch.title !== undefined) finding.title = patch.title;
    if (patch.technicalDescription !== undefined) finding.technicalDescription = patch.technicalDescription;
    if (patch.businessImpact !== undefined) finding.businessImpact = patch.businessImpact;
    if (patch.recommendation !== undefined) finding.recommendation = patch.recommendation;
    if (patch.evidenceSummary !== undefined) finding.evidenceSummary = patch.evidenceSummary;
    if (patch.status !== undefined) finding.status = patch.status;
    if (patch.confidence !== undefined) finding.confidence = patch.confidence;
    if (patch.remediationEffort !== undefined) finding.remediationEffort = patch.remediationEffort;
    if (patch.cvssVector !== undefined) finding.cvssVector = patch.cvssVector;
    if (patch.cvssScore !== undefined) finding.cvssScore = patch.cvssScore;
    if (patch.severity !== undefined) finding.severity = patch.severity;
    if (patch.severityOverridden !== undefined) finding.severityOverridden = patch.severityOverridden;
    if (patch.severityJustification !== undefined) finding.severityJustification = patch.severityJustification;

    if (finding.confidence === 'confirmed' && !finding.evidenceSummary.trim()) {
      res.status(400).json({ error: 'Une preuve minimale est obligatoire pour confirmer un constat.' });
      return;
    }

    finding.manuallyModified = true;
    if (patch.validateHuman) {
      finding.humanValidatedBy = req.user!.name;
      finding.humanValidatedAt = new Date().toISOString();
      finding.confidence = 'confirmed';
      if (finding.status === 'new') finding.status = 'confirmed';
    }
    finding.updatedAt = new Date().toISOString();
    store.save();

    res.json(finding);
  });

  app.post('/api/cvss/calculate', requireAuth, (req, res) => {
    const { version, metrics } = req.body as { version: '4.0' | '3.1'; metrics: any };
    if (version === '3.1') {
      res.json(calculateCvssV31Score(metrics));
    } else {
      res.json(calculateCvssV40Score(metrics));
    }
  });

  // ============================================================================
  // REPORTS, CROSS-REVIEW & BINARY EXPORTS (PDF / DOCX / HTML / JSON / SARIF)
  // ============================================================================
  app.post('/api/missions/:missionId/reports', requireAuth, async (req: AuthedRequest, res) => {
    const state = store.getState();
    const mission = state.missions.find((m) => m.id === req.params.missionId);
    if (!mission) {
      res.status(404).json({ error: 'Mission introuvable.' });
      return;
    }
    if (!assertWorkspaceAccess(req, res, mission.workspaceId)) return;

    const { language, useAiSummary } = req.body as { language?: Language; useAiSummary?: boolean };
    const lang: Language = language === 'en' ? 'en' : 'fr';
    const missionFindings = state.findings.filter((f) => f.missionId === mission.id);
    const confirmed = missionFindings.filter(
      (f) => f.status !== 'false_positive' && (f.confidence === 'confirmed' || Boolean(f.humanValidatedBy))
    );

    const counts = confirmed.reduce(
      (acc, f) => {
        acc[f.severity] = (acc[f.severity] || 0) + 1;
        return acc;
      },
      { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
    );

    let summaryFr = `La mission ${mission.title} (${mission.code}) a identifié ${confirmed.length} constat(s) confirmé(s) : ${counts.critical} critique(s), ${counts.high} élevé(s), ${counts.medium} moyen(s) et ${counts.low} faible(s).`;
    let summaryEn = `Engagement ${mission.title} (${mission.code}) identified ${confirmed.length} confirmed finding(s): ${counts.critical} critical, ${counts.high} high, ${counts.medium} medium, and ${counts.low} low.`;
    let positiveFr = [
      'Respect strict du périmètre autorisé et traçabilité complète des opérations.',
      'Surface d’exposition documentée et vérifiée selon la méthodologie uProtek.',
    ];
    let positiveEn = [
      'Strict adherence to authorized scope and complete timestamped audit trail.',
      'Exposure surface verified following the uProtek methodology.',
    ];
    let limitsFr = [
      `Niveau d'intrusion limité à ${mission.intrusionLevel}/4 conformément à l'ordre de mission.`,
      'Les contrôles actifs lourds (fuzzing exhaustif, émulateur Android) requièrent un worker externe dédié.',
    ];
    let limitsEn = [
      `Intrusion level restricted to ${mission.intrusionLevel}/4 per signed authorization.`,
      'Heavy active tooling (exhaustive fuzzing, Android emulator) requires an external isolated worker.',
    ];

    if (useAiSummary) {
      try {
        const aiText = await generateExecutiveReportProse({
          mission,
          findings: missionFindings,
          language: lang,
        });
        if (lang === 'fr') {
          summaryFr = aiText.executiveSummary || summaryFr;
          if (aiText.positivePoints.length) positiveFr = aiText.positivePoints;
          if (aiText.limitations.length) limitsFr = aiText.limitations;
        } else {
          summaryEn = aiText.executiveSummary || summaryEn;
          if (aiText.positivePoints.length) positiveEn = aiText.positivePoints;
          if (aiText.limitations.length) limitsEn = aiText.limitations;
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        res.status(502).json({ error: `Erreur Gemini lors de la génération de synthèse : ${msg}` });
        return;
      }
    }

    const existingCount = state.reports.filter((r) => r.missionId === mission.id).length;
    const report: PublishedReport = {
      id: `rep-${Date.now()}`,
      workspaceId: mission.workspaceId,
      missionId: mission.id,
      version: `1.${existingCount}`,
      language: lang,
      title: `Rapport ${mission.code} — ${mission.title}`,
      reviewStatus: 'draft',
      createdBy: req.user!.name,
      shareToken: crypto.randomBytes(16).toString('hex'),
      shareExpiresAt: new Date(Date.now() + 14 * 24 * 60 * 60 * 1000).toISOString(),
      publishedAt: new Date().toISOString(),
      executiveSummaryFr: summaryFr,
      executiveSummaryEn: summaryEn,
      positivePointsFr: positiveFr,
      positivePointsEn: positiveEn,
      limitationsFr: limitsFr,
      limitationsEn: limitsEn,
      findingCountSnapshot: counts,
    };

    state.reports.unshift(report);
    store.appendAudit({
      workspaceId: mission.workspaceId,
      missionId: mission.id,
      timestamp: new Date().toISOString(),
      actorId: req.user!.id,
      actorName: req.user!.name,
      actorRole: req.user!.role,
      action: 'REPORT_DRAFT_GENERATED',
      target: `${report.title} (v${report.version})`,
      result: 'info',
      details: `Brouillon de rapport généré (${lang.toUpperCase()}). Relecture croisée requise avant retrait du filigrane BROUILLON.`,
    });

    res.json({ report });
  });

  app.post('/api/reports/:reportId/approve', requireAuth, (req: AuthedRequest, res) => {
    const state = store.getState();
    const report = state.reports.find((r) => r.id === req.params.reportId);
    if (!report) {
      res.status(404).json({ error: 'Rapport introuvable.' });
      return;
    }
    if (!assertWorkspaceAccess(req, res, report.workspaceId)) return;

    const { reviewComment } = req.body as { reviewComment?: string };
    report.reviewStatus = 'approved';
    report.reviewedBy = req.user!.name;
    report.reviewedAt = new Date().toISOString();
    report.reviewComment = reviewComment || 'Relecture croisée validée.';
    store.appendAudit({
      workspaceId: report.workspaceId,
      missionId: report.missionId,
      timestamp: report.reviewedAt,
      actorId: req.user!.id,
      actorName: req.user!.name,
      actorRole: req.user!.role,
      action: 'REPORT_CROSS_REVIEW_APPROVED',
      target: `${report.title} (v${report.version})`,
      result: 'allowed',
      details: `Validation finale par ${req.user!.name}. Filigrane BROUILLON retiré.`,
    });
    res.json({ report });
  });

  app.get('/api/reports/:reportId/export', requireAuth, async (req: AuthedRequest, res) => {
    const state = store.getState();
    const report = state.reports.find((r) => r.id === req.params.reportId);
    if (!report) {
      res.status(404).json({ error: 'Rapport introuvable.' });
      return;
    }
    if (!assertWorkspaceAccess(req, res, report.workspaceId)) return;

    const workspace = state.workspaces.find((w) => w.id === report.workspaceId)!;
    const mission = state.missions.find((m) => m.id === report.missionId)!;
    const findings = state.findings.filter((f) => f.missionId === report.missionId);
    const auditLogs = state.auditLogs.filter((l) => l.missionId === report.missionId);
    const language: Language = req.query.lang === 'en' ? 'en' : req.query.lang === 'fr' ? 'fr' : report.language;
    const format = String(req.query.format || 'pdf').toLowerCase();

    const bundle = { workspace, mission, findings, auditLogs, report, language };
    const safeSlug = mission.code.replace(/[^a-zA-Z0-9_-]/g, '_');

    if (format === 'pdf') {
      const pdf = generatePdfBuffer(bundle);
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `attachment; filename="${safeSlug}-${language}.pdf"`);
      res.send(pdf);
      return;
    }

    if (format === 'docx') {
      const docxBuf = await generateDocxBuffer(bundle);
      res.setHeader(
        'Content-Type',
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
      );
      res.setHeader('Content-Disposition', `attachment; filename="${safeSlug}-${language}.docx"`);
      res.send(docxBuf);
      return;
    }

    if (format === 'html') {
      const html = generateHtmlReport(bundle);
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="${safeSlug}-${language}.html"`);
      res.send(html);
      return;
    }

    if (format === 'sarif') {
      res.setHeader('Content-Type', 'application/sarif+json');
      res.setHeader('Content-Disposition', `attachment; filename="${safeSlug}.sarif.json"`);
      res.json(generateSarifJson(bundle));
      return;
    }

    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', `attachment; filename="${safeSlug}.json"`);
    res.json({ workspace: workspace.name, mission, findings, report });
  });

  // Public time-limited read-only client report link (Section 4.1: client does not log into the tool)
  app.get('/api/shared-report/:shareToken', (req, res) => {
    const state = store.getState();
    const report = state.reports.find((r) => r.shareToken === req.params.shareToken);
    if (!report) {
      res.status(404).json({ error: 'Lien de rapport introuvable ou révoqué.' });
      return;
    }
    if (new Date(report.shareExpiresAt) < new Date()) {
      res.status(410).json({ error: 'Ce lien sécurisé de rapport a expiré.' });
      return;
    }
    const workspace = state.workspaces.find((w) => w.id === report.workspaceId);
    const mission = state.missions.find((m) => m.id === report.missionId);
    const findings = state.findings.filter(
      (f) => f.missionId === report.missionId && f.status !== 'false_positive' && (f.confidence === 'confirmed' || Boolean(f.humanValidatedBy))
    );
    res.json({
      clientName: workspace?.name,
      missionTitle: mission?.title,
      missionCode: mission?.code,
      report,
      findings,
    });
  });

  return app;
}
