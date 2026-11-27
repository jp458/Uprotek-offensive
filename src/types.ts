export type UserRole = 'lead' | 'pentester' | 'reviewer';

export type Language = 'fr' | 'en';

export type IntrusionLevel = 1 | 2 | 3 | 4;

export type AssetKind = 'web' | 'api' | 'mobile_android' | 'mobile_ios' | 'domain';

export type AssetEnvironment = 'production' | 'staging' | 'uat' | 'sandbox';

export type MissionStatus =
  | 'draft'
  | 'authorized'
  | 'running'
  | 'paused_degradation'
  | 'halted'
  | 'review'
  | 'completed'
  | 'archived';

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type FindingConfidence = 'confirmed' | 'probable' | 'to_verify';

export type FindingStatus =
  | 'new'
  | 'confirmed'
  | 'remediated'
  | 'retest_ok'
  | 'risk_accepted'
  | 'false_positive';

export type PlaybookItemStatus =
  | 'not_tested'
  | 'tested_clean'
  | 'finding'
  | 'not_applicable';

export interface UserAccount {
  id: string;
  name: string;
  email: string;
  role: UserRole;
  assignedWorkspaceIds: string[];
  ownWorkspacesOnly?: boolean;
  managedById?: string;
  mfaEnabled: boolean;
  createdAt: string;
}

export interface ClientAsset {
  id: string;
  workspaceId: string;
  name: string;
  kind: AssetKind;
  target: string; // URL, domain, package name or bundle ID
  environment: AssetEnvironment;
  ownerContact: string;
  authorizationStatus: 'authorized' | 'pending' | 'expired';
  notes?: string;
  lastScannedAt?: string;
  apkMetadata?: {
    fileName: string;
    packageName?: string;
    versionName?: string;
    minSdk?: string;
    targetSdk?: string;
    permissionsCount: number;
    fileSizeBytes: number;
  };
}

export interface VaultSecret {
  id: string;
  workspaceId: string;
  label: string;
  roleContext: string;
  encryptedValue: string;
  iv: string;
  authTag: string;
  createdAt: string;
  wipeOnClose: boolean;
}

export interface AuthorizationForm {
  clientLegalName: string;
  clientLegalContact: string;
  providerName: string;
  testerName: string;
  attestationSigned: boolean;
  allowedDomains: string[];
  allowedIps: string[];
  allowedMobileIds: string[];
  exclusions: string[];
  allowInternalSandbox: boolean;
  windowStart: string;
  windowEnd: string;
  constraints: {
    noDos: boolean;
    noSocialEngineering: boolean;
    noProdDataMutation: boolean;
    testAccountsProvided: boolean;
  };
  emergencyContact: string;
  documentFileName: string;
  documentHashSha256: string;
  signedAt: string;
}

export interface TestPlanStep {
  id: string;
  phase: 'recon' | 'config' | 'app_testing' | 'mobile_static' | 'mobile_dynamic' | 'correlation';
  title: string;
  objective: string;
  playbookRef: string;
  engine: 'node_web' | 'node_apk' | 'external_worker';
  externalToolName?: string;
  riskLevel: 'safe' | 'moderate' | 'high_risk';
  requiresHumanConfirmation: boolean;
  approved: boolean;
  status: 'pending' | 'awaiting_confirmation' | 'running' | 'completed' | 'blocked' | 'skipped' | 'worker_required';
  notes?: string;
}

export interface ActionLogEntry {
  id: string;
  missionId: string;
  timestamp: string;
  actor: string;
  phase: string;
  action: string;
  target: string;
  engine: 'node_web' | 'node_apk' | 'copilot' | 'external_worker' | 'scope_engine';
  outcome: 'ok' | 'blocked' | 'warning' | 'error' | 'worker_required';
  details: string;
  durationMs?: number;
  httpStatus?: number;
}

export interface HttpExchangeEvidence {
  id: string;
  label: string;
  timestamp: string;
  method: string;
  url: string;
  requestHeaders: Record<string, string>;
  requestBody?: string;
  statusCode: number;
  responseHeaders: Record<string, string>;
  responseBodySnippet: string;
  durationMs: number;
}

export interface Finding {
  id: string;
  workspaceId: string;
  missionId: string;
  referenceCode: string; // e.g., UPK-2026-001
  title: string;
  titleEn?: string;
  affectedAsset: string;
  severity: FindingSeverity;
  cvssVersion: '4.0' | '3.1';
  cvssVector: string;
  cvssScore: number;
  severityOverridden?: boolean;
  severityJustification?: string;
  confidence: FindingConfidence;
  status: FindingStatus;
  cweId: string;
  owaspCategory: string;
  masvsControl?: string;
  mitreAttackId?: string;
  capecId?: string;
  iso27001Controls: string[];
  pciDssControls: string[];
  artciRgpdNote?: string;
  technicalDescription: string;
  technicalDescriptionEn?: string;
  businessImpact: string;
  businessImpactEn?: string;
  reproductionSteps: string[];
  evidenceSummary: string;
  httpEvidence?: HttpExchangeEvidence[];
  recommendation: string;
  recommendationEn?: string;
  remediationEffort: 'quick_win' | 'short_term' | 'long_term';
  manuallyModified: boolean;
  humanValidatedBy?: string;
  humanValidatedAt?: string;
  createdAt: string;
  updatedAt: string;
}

export interface AttackChain {
  id: string;
  missionId: string;
  title: string;
  description: string;
  findingIds: string[];
  resultingImpact: string;
  likelihood: 'high' | 'medium' | 'low';
}

export interface PlaybookCheckState {
  itemId: string;
  code: string;
  phase: string;
  title: string;
  titleEn: string;
  standardRef: string;
  recommendedTools: string[];
  expectedEvidence: string;
  status: PlaybookItemStatus;
  justification?: string;
  updatedBy?: string;
  updatedAt?: string;
}

export interface PublishedReport {
  id: string;
  workspaceId: string;
  missionId: string;
  version: string;
  language: Language;
  title: string;
  reviewStatus: 'draft' | 'approved';
  createdBy: string;
  reviewedBy?: string;
  reviewedAt?: string;
  reviewComment?: string;
  shareToken: string;
  shareExpiresAt: string;
  publishedAt: string;
  executiveSummaryFr: string;
  executiveSummaryEn: string;
  positivePointsFr: string[];
  positivePointsEn: string[];
  limitationsFr: string[];
  limitationsEn: string[];
  findingCountSnapshot: Record<FindingSeverity, number>;
}

export interface AuditLogEntry {
  id: string;
  workspaceId: string;
  missionId?: string;
  timestamp: string;
  actorId: string;
  actorName: string;
  actorRole: UserRole;
  action: string;
  target: string;
  result: 'allowed' | 'blocked' | 'info' | 'error' | 'halted';
  details: string;
  prevHash: string;
  entryHash: string;
}

export interface Mission {
  id: string;
  workspaceId: string;
  code: string;
  title: string;
  missionType: 'web' | 'api' | 'mobile_android' | 'mobile_ios';
  targetAssetId: string;
  intrusionLevel: IntrusionLevel;
  rateLimitRps: number;
  profilePreset: string;
  expertOrientation: string;
  focusAreas: string[];
  expertHypotheses: string;
  complianceFrameworks: string[];
  status: MissionStatus;
  authorization?: AuthorizationForm;
  testPlan: TestPlanStep[];
  actionLog: ActionLogEntry[];
  playbookChecks: PlaybookCheckState[];
  attackChains: AttackChain[];
  retestOfMissionId?: string;
  timeSpentMinutes: number;
  targetHealth: {
    avgLatencyMs: number;
    consecutive5xx: number;
    degraded: boolean;
    lastCheckedAt?: string;
  };
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface ClientWorkspace {
  id: string;
  name: string;
  sector: string;
  primaryContact: string;
  contactEmail: string;
  contractRef: string;
  dataSensitivity: 'critical' | 'high' | 'standard';
  retentionDays: number;
  communicationRules: string;
  encryptionKeyFingerprint: string;
  archived: boolean;
  createdAt: string;
}

export interface ScenarioTemplate {
  id: string;
  title: string;
  category: string;
  profile: string;
  orientationPrompt: string;
  expectedChecks: string[];
  author: string;
  createdAt: string;
}

export interface RetexEntry {
  id: string;
  missionType: string;
  whatWorked: string;
  pitfalls: string;
  tips: string;
  author: string;
  createdAt: string;
}

export interface RecommendationTemplate {
  id: string;
  cweId: string;
  titleFr: string;
  titleEn: string;
  recommendationFr: string;
  recommendationEn: string;
  codeExample: string;
  updatedBy: string;
  updatedAt: string;
}

export interface WorkerConnector {
  id: string;
  name: string;
  category: 'web' | 'api' | 'mobile_static' | 'mobile_dynamic';
  tools: string[];
  executionMode: 'integrated_node' | 'external_worker';
  status: 'active' | 'external_worker_required';
  description: string;
  endpointSpec: string;
}
