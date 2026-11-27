import assert from 'node:assert/strict';
import test from 'node:test';
import {
  computeAuditHash,
  decryptForWorkspace,
  encryptForWorkspace,
  verifyAuditChain,
} from './crypto.js';
import { buildSampleVulnerableApkBuffer, analyzeApkBuffer } from './scanners/apkAnalyzer.js';
import { validateTargetScope } from './scopeEngine.js';
import type { AuditLogEntry, AuthorizationForm } from '../src/types.js';
import { calculateCvssV31Score, calculateCvssV40Score } from '../src/utils/cvss.js';

const VALID_AUTH: AuthorizationForm = {
  clientLegalName: 'IvoirePay SA',
  clientLegalContact: 'Mamadou Touré',
  providerName: 'uProtek Offensive',
  testerName: 'Amara Koné',
  attestationSigned: true,
  allowedDomains: ['ivoirepay-exemple.ci', '*.ivoirepay-exemple.ci'],
  allowedIps: [],
  allowedMobileIds: ['ci.ivoirepay.mobile.sandbox'],
  exclusions: ['/admin/wipe', 'legacy.ivoirepay-exemple.ci'],
  allowInternalSandbox: true,
  windowStart: '2026-01-01T00:00:00.000Z',
  windowEnd: '2027-12-31T23:59:59.000Z',
  constraints: {
    noDos: true,
    noSocialEngineering: true,
    noProdDataMutation: true,
    testAccountsProvided: true,
  },
  emergencyContact: '+225 07 00 00 00 01',
  documentFileName: 'ODM_Signe.pdf',
  documentHashSha256: 'abc123',
  signedAt: '2026-01-01T00:00:00.000Z',
};

test('Scope Engine blocks execution when authorization is missing or unsigned', () => {
  const noAuth = validateTargetScope({
    targetUrl: 'https://api.ivoirepay-exemple.ci/v1',
    authorization: undefined,
  });
  assert.equal(noAuth.allowed, false);
  assert.equal(noAuth.reasonCode, 'NO_AUTHORIZATION');

  const unsigned = validateTargetScope({
    targetUrl: 'https://api.ivoirepay-exemple.ci/v1',
    authorization: { ...VALID_AUTH, attestationSigned: false },
  });
  assert.equal(unsigned.allowed, false);
  assert.equal(unsigned.reasonCode, 'ATTESTATION_MISSING');
});

test('Scope Engine allows authorized subdomains and blocks out-of-scope, exclusions, third parties, and SSRF IPs', () => {
  const now = new Date('2026-11-26T12:00:00.000Z');

  const ok = validateTargetScope({
    targetUrl: 'https://api.ivoirepay-exemple.ci/v1/balance',
    authorization: VALID_AUTH,
    now,
  });
  assert.equal(ok.allowed, true);

  const excludedPath = validateTargetScope({
    targetUrl: 'https://api.ivoirepay-exemple.ci/admin/wipe',
    authorization: VALID_AUTH,
    now,
  });
  assert.equal(excludedPath.allowed, false);
  assert.equal(excludedPath.reasonCode, 'EXPLICITLY_EXCLUDED');

  const thirdParty = validateTargetScope({
    targetUrl: 'https://api.stripe.com/v1/charges',
    authorization: VALID_AUTH,
    now,
  });
  assert.equal(thirdParty.allowed, false);
  assert.equal(thirdParty.reasonCode, 'THIRD_PARTY_SERVICE_BLOCKED');

  const outOfScope = validateTargetScope({
    targetUrl: 'https://evil-target.org/login',
    authorization: VALID_AUTH,
    now,
  });
  assert.equal(outOfScope.allowed, false);
  assert.equal(outOfScope.reasonCode, 'OUT_OF_SCOPE');

  const ssrfMetadata = validateTargetScope({
    targetUrl: 'http://169.254.169.254/latest/meta-data',
    authorization: VALID_AUTH,
    now,
  });
  assert.equal(ssrfMetadata.allowed, false);
  assert.equal(ssrfMetadata.reasonCode, 'SSRF_PRIVATE_IP_BLOCKED');

  const halted = validateTargetScope({
    targetUrl: 'https://api.ivoirepay-exemple.ci/v1/balance',
    authorization: VALID_AUTH,
    missionHalted: true,
    now,
  });
  assert.equal(halted.allowed, false);
  assert.equal(halted.reasonCode, 'MISSION_HALTED');
});

test('CVSS v4.0 and v3.1 calculations produce consistent scores and severities', () => {
  const crit40 = calculateCvssV40Score({
    AV: 'N', AC: 'L', AT: 'N', PR: 'N', UI: 'N',
    VC: 'H', VI: 'H', VA: 'H', SC: 'N', SI: 'N', SA: 'N',
  });
  assert.equal(crit40.severity, 'critical');
  assert.ok(crit40.score >= 9.0);

  const info40 = calculateCvssV40Score({
    AV: 'N', AC: 'L', AT: 'N', PR: 'N', UI: 'N',
    VC: 'N', VI: 'N', VA: 'N', SC: 'N', SI: 'N', SA: 'N',
  });
  assert.equal(info40.score, 0.0);
  assert.equal(info40.severity, 'info');

  const high31 = calculateCvssV31Score({
    AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'L', A: 'N',
  });
  assert.equal(high31.severity, 'high');
  assert.ok(high31.score >= 7.0 && high31.score < 9.0);
});

test('Per-client AES-256-GCM encryption prevents cross-client decryption', () => {
  const enc = encryptForWorkspace('super-secret-token', 'ws-client-a', 'salt-a');
  const decA = decryptForWorkspace(enc.encryptedValue, enc.iv, enc.authTag, 'ws-client-a', 'salt-a');
  assert.equal(decA, 'super-secret-token');

  assert.throws(() => {
    decryptForWorkspace(enc.encryptedValue, enc.iv, enc.authTag, 'ws-client-b', 'salt-b');
  });
});

test('Audit log SHA-256 chain detects tampering', () => {
  const base1: Omit<AuditLogEntry, 'entryHash'> = {
    id: 'a1',
    workspaceId: 'ws-1',
    timestamp: '2026-11-26T10:00:00Z',
    actorId: 'u1',
    actorName: 'Amara',
    actorRole: 'pentester',
    action: 'TEST_1',
    target: 'target-1',
    result: 'allowed',
    details: 'ok',
    prevHash: 'GENESIS',
  };
  const e1: AuditLogEntry = { ...base1, entryHash: computeAuditHash(base1) };

  const base2: Omit<AuditLogEntry, 'entryHash'> = {
    id: 'a2',
    workspaceId: 'ws-1',
    timestamp: '2026-11-26T10:01:00Z',
    actorId: 'u1',
    actorName: 'Amara',
    actorRole: 'pentester',
    action: 'TEST_2',
    target: 'target-2',
    result: 'blocked',
    details: 'blocked',
    prevHash: e1.entryHash,
  };
  const e2: AuditLogEntry = { ...base2, entryHash: computeAuditHash(base2) };

  assert.equal(verifyAuditChain([e1, e2]).valid, true);

  const tampered = [{ ...e1, details: 'modified!' }, e2];
  assert.equal(verifyAuditChain(tampered).valid, false);
  assert.equal(verifyAuditChain(tampered).brokenIndex, 0);
});

test('APK static analyzer detects debuggable, allowBackup, hardcoded secret, cleartext traffic, and maps MASVS v2', () => {
  const apkBuf = buildSampleVulnerableApkBuffer();
  const result = analyzeApkBuffer(apkBuf, 'sample-sandbox.apk');

  assert.equal(result.extractedPackageName, 'ci.ivoirepay.mobile.sandbox');
  assert.ok(result.findings.some((f) => f.masvsControl === 'MASVS-RESILIENCE-2' && f.cweId === 'CWE-489'));
  assert.ok(result.findings.some((f) => f.masvsControl === 'MASVS-STORAGE-2' && f.cweId === 'CWE-922'));
  assert.ok(result.findings.some((f) => f.masvsControl === 'MASVS-STORAGE-1' && f.cweId === 'CWE-798'));
  assert.ok(result.findings.some((f) => f.masvsControl === 'MASVS-NETWORK-1' && f.cweId === 'CWE-319'));
});

test('CWE helper catalog and mission formatters provide junior-friendly labels', async () => {
  const { CWE_HELP_CATALOG, formatMissionStatus, formatMissionType, getCweHelp } = await import(
    '../src/utils/cweLabels.js'
  );
  assert.ok(CWE_HELP_CATALOG.length >= 18);
  const bola = getCweHelp('cwe-639');
  assert.ok(bola);
  assert.ok(bola.labelFr.includes('IDOR / BOLA'));
  assert.ok(bola.defaultRecommendationFr.length > 10);
  assert.equal(formatMissionType('mobile_android', 'fr'), 'Mobile Android');
  assert.equal(formatMissionStatus('draft', 'fr'), 'Brouillon (autorisation requise)');
});

test('Isolated collaborator admin (ownWorkspacesOnly) is restricted to its own workspaces and sub-users', async () => {
  const { canManageTargetUser, hasWorkspaceAccess, resolveInternalBaseUrl, usesGlobalStats } =
    await import('./accessControl.js');
  const { resolveDataDir } = await import('./store.js');

  const globalLead = {
    id: 'usr-lead',
    name: 'Lead Global',
    email: 'lead@uprotek.internal',
    role: 'lead' as const,
    assignedWorkspaceIds: ['ws-ivoirepay'],
    mfaEnabled: true,
    createdAt: '2026-01-01T00:00:00.000Z',
  };

  const collabAdmin = {
    id: 'usr-collab',
    name: 'Collab Admin',
    email: 'collab@uprotek.internal',
    role: 'lead' as const,
    assignedWorkspaceIds: ['ws-collab-1'],
    ownWorkspacesOnly: true,
    mfaEnabled: true,
    createdAt: '2026-01-01T00:00:00.000Z',
  };

  const collabTester = {
    id: 'usr-collab-tester',
    name: 'Testeur Collab',
    email: 'tester.collab@uprotek.internal',
    role: 'pentester' as const,
    assignedWorkspaceIds: ['ws-collab-1'],
    managedById: 'usr-collab',
    mfaEnabled: true,
    createdAt: '2026-01-01T00:00:00.000Z',
  };

  assert.equal(hasWorkspaceAccess(globalLead, 'ws-santeplus'), true);
  assert.equal(usesGlobalStats(globalLead), true);

  assert.equal(hasWorkspaceAccess(collabAdmin, 'ws-ivoirepay'), false);
  assert.equal(hasWorkspaceAccess(collabAdmin, 'ws-santeplus'), false);
  assert.equal(hasWorkspaceAccess(collabAdmin, 'ws-collab-1'), true);
  assert.equal(usesGlobalStats(collabAdmin), false);

  assert.equal(canManageTargetUser(collabAdmin, globalLead), false);
  assert.equal(canManageTargetUser(collabAdmin, collabAdmin), true);
  assert.equal(canManageTargetUser(collabAdmin, collabTester), true);
  assert.equal(canManageTargetUser(globalLead, collabTester), true);

  assert.equal(
    resolveInternalBaseUrl(
      { 'x-forwarded-host': 'uprotek.vercel.app', 'x-forwarded-proto': 'https' },
      { VERCEL: '1' }
    ),
    'https://uprotek.vercel.app'
  );
  assert.equal(resolveInternalBaseUrl({}, { PORT: '3000' }), 'http://127.0.0.1:3000');
  assert.ok(resolveDataDir({ VERCEL: '1' }).endsWith('uprotek-data'));
});

test('Gemini candidate model resolution defaults cleanly and keeps fallback order', async () => {
  const { resolveCandidateModels } = await import('./geminiOrchestrator.js');
  assert.deepEqual(resolveCandidateModels({ VERCEL: '1' }), ['gemini-3.8-flash', 'gemini-4-hydrogen']);
  assert.deepEqual(resolveCandidateModels({}), ['gemini-4-hydrogen', 'gemini-3.8-flash']);
  assert.deepEqual(resolveCandidateModels({ VERCEL: '1', GEMINI_MODEL: 'gemini-2.5-flash' }), [
    'gemini-2.5-flash',
    'gemini-3.8-flash',
    'gemini-4-hydrogen',
  ]);
});



