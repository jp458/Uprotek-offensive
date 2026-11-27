import dns from 'node:dns/promises';
import tls from 'node:tls';
import type { ActionLogEntry, AuthorizationForm, Finding, HttpExchangeEvidence } from '../../src/types.js';
import { calculateCvssV40Score } from '../../src/utils/cvss.js';
import { getVerifiedCwe } from '../knowledgeBase.js';
import { validateTargetScope } from '../scopeEngine.js';

export interface WebReconResult {
  targetUrl: string;
  resolvedIps: string[];
  tlsInfo?: {
    protocol: string | null;
    cipher: string;
    subjectCN?: string;
    issuerO?: string;
    validTo?: string;
    authorized: boolean;
  };
  discoveredEndpoints: string[];
  extractedJsSecrets: string[];
  httpEvidence: HttpExchangeEvidence[];
  findings: Omit<Finding, 'id' | 'workspaceId' | 'missionId' | 'referenceCode' | 'createdAt' | 'updatedAt'>[];
  logs: Omit<ActionLogEntry, 'id' | 'missionId'>[];
  avgLatencyMs: number;
  consecutive5xx: number;
  degraded: boolean;
}

async function resolveTargetIps(hostname: string): Promise<string[]> {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(':')) {
    return [hostname];
  }
  try {
    const records = await dns.lookup(hostname, { all: true });
    return records.map((r) => r.address);
  } catch {
    return [];
  }
}

async function inspectTlsCertificate(hostname: string, port: number): Promise<WebReconResult['tlsInfo'] | undefined> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host: hostname, port, servername: hostname, rejectUnauthorized: false, timeout: 5000 },
      () => {
        const cipher = socket.getCipher();
        const cert = socket.getPeerCertificate();
        const protocol = socket.getProtocol();
        const authorized = socket.authorized;
        socket.end();
        const cn = cert?.subject?.CN;
        const org = cert?.issuer?.O;
        resolve({
          protocol,
          cipher: cipher?.name ?? 'unknown',
          subjectCN: Array.isArray(cn) ? cn.join(', ') : cn,
          issuerO: Array.isArray(org) ? org.join(', ') : org,
          validTo: cert?.valid_to,
          authorized,
        });
      }
    );
    socket.on('error', () => resolve(undefined));
    socket.on('timeout', () => {
      socket.destroy();
      resolve(undefined);
    });
  });
}

function delay(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(new Error('ABORTED_BY_EMERGENCY_STOP'));
    const timer = setTimeout(resolve, ms);
    signal?.addEventListener('abort', () => {
      clearTimeout(timer);
      reject(new Error('ABORTED_BY_EMERGENCY_STOP'));
    });
  });
}

export async function runScopedWebInspection(params: {
  targetUrl: string;
  authorization?: AuthorizationForm;
  missionHalted: boolean;
  rateLimitRps: number;
  actorName: string;
  signal?: AbortSignal;
  internalBaseUrl?: string;
}): Promise<WebReconResult> {
  const logs: Omit<ActionLogEntry, 'id' | 'missionId'>[] = [];
  const findings: WebReconResult['findings'] = [];
  const httpEvidence: HttpExchangeEvidence[] = [];
  const discoveredEndpoints = new Set<string>();
  const extractedJsSecrets: string[] = [];

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(params.targetUrl);
  } catch {
    throw new Error(`URL invalide : ${params.targetUrl}`);
  }

  const resolvedIps =
    parsedUrl.hostname === '127.0.0.1' || parsedUrl.hostname === 'localhost'
      ? [parsedUrl.hostname]
      : await resolveTargetIps(parsedUrl.hostname);

  const scopeCheck = validateTargetScope({
    targetUrl: params.targetUrl,
    authorization: params.authorization,
    missionHalted: params.missionHalted,
    resolvedIps,
  });

  if (!scopeCheck.allowed) {
    logs.push({
      timestamp: new Date().toISOString(),
      actor: params.actorName,
      phase: 'Scope Engine',
      action: 'Validation cible sortante',
      target: params.targetUrl,
      engine: 'scope_engine',
      outcome: 'blocked',
      details: `[${scopeCheck.reasonCode}] ${scopeCheck.message}`,
    });
    const err = new Error(scopeCheck.message) as Error & { code?: string };
    err.code = scopeCheck.reasonCode;
    throw err;
  }

  logs.push({
    timestamp: new Date().toISOString(),
    actor: params.actorName,
    phase: 'Scope Engine',
    action: 'Validation cible sortante',
    target: params.targetUrl,
    engine: 'scope_engine',
    outcome: 'ok',
    details: `${scopeCheck.message} (IPs: ${resolvedIps.join(', ') || 'résolution locale'})`,
  });

  // TLS inspection if HTTPS
  let tlsInfo: WebReconResult['tlsInfo'] | undefined;
  if (parsedUrl.protocol === 'https:') {
    const port = parsedUrl.port ? Number(parsedUrl.port) : 443;
    tlsInfo = await inspectTlsCertificate(parsedUrl.hostname, port);
    logs.push({
      timestamp: new Date().toISOString(),
      actor: params.actorName,
      phase: 'Reconnaissance TLS',
      action: 'Inspection certificat & protocole TLS',
      target: `${parsedUrl.hostname}:${port}`,
      engine: 'node_web',
      outcome: tlsInfo ? 'ok' : 'warning',
      details: tlsInfo
        ? `Protocole=${tlsInfo.protocol ?? 'inconnu'}, Suite=${tlsInfo.cipher}, CN=${tlsInfo.subjectCN ?? '-'}, Exp=${tlsInfo.validTo ?? '-'}`
        : 'Impossible de finaliser le handshake TLS direct depuis le conteneur.',
    });
  }

  // Rate-limited HTTP GET on target + robots.txt + security.txt
  const minDelayMs = Math.max(150, Math.round(1000 / Math.max(1, params.rateLimitRps)));
  const pathsToCheck = [params.targetUrl];
  const baseOrigin = parsedUrl.origin;
  const isSandbox = parsedUrl.pathname.startsWith('/sandbox/vuln-app');

  if (isSandbox) {
    pathsToCheck.push(`${baseOrigin}/sandbox/vuln-app/api/users/1001`);
    pathsToCheck.push(`${baseOrigin}/sandbox/vuln-app/app.js`);
    pathsToCheck.push(`${baseOrigin}/sandbox/vuln-app/robots.txt`);
  } else {
    pathsToCheck.push(`${baseOrigin}/robots.txt`);
    pathsToCheck.push(`${baseOrigin}/.well-known/security.txt`);
  }

  let totalLatency = 0;
  let requestCount = 0;
  let consecutive5xx = 0;
  let degraded = false;

  for (const url of pathsToCheck) {
    if (params.signal?.aborted) {
      throw new Error('ABORTED_BY_EMERGENCY_STOP');
    }

    // Re-check scope on every sub-URL
    const subScope = validateTargetScope({
      targetUrl: url,
      authorization: params.authorization,
      missionHalted: params.missionHalted,
      resolvedIps,
    });
    if (!subScope.allowed) {
      logs.push({
        timestamp: new Date().toISOString(),
        actor: params.actorName,
        phase: 'Scope Engine',
        action: 'Sous-requête bloquée',
        target: url,
        engine: 'scope_engine',
        outcome: 'blocked',
        details: subScope.message,
      });
      continue;
    }

    await delay(minDelayMs, params.signal);

    const started = Date.now();
    try {
      const fetchUrl =
        isSandbox && params.internalBaseUrl
          ? url.replace(baseOrigin, params.internalBaseUrl)
          : url;

      const response = await fetch(fetchUrl, {
        method: 'GET',
        redirect: 'manual',
        signal: AbortSignal.any([AbortSignal.timeout(8000), ...(params.signal ? [params.signal] : [])]),
        headers: { 'User-Agent': 'uProtek-Offensive-Audit/1.0' },
      });

      const durationMs = Date.now() - started;
      totalLatency += durationMs;
      requestCount += 1;

      if (response.status >= 500) {
        consecutive5xx += 1;
      } else {
        consecutive5xx = 0;
      }
      if (consecutive5xx >= 3 || durationMs > 6000) {
        degraded = true;
      }

      // Block unvalidated third-party redirects (Section 3.2)
      const locationHeader = response.headers.get('location');
      if (response.status >= 300 && response.status < 400 && locationHeader) {
        try {
          const redirUrl = new URL(locationHeader, url).toString();
          const redirCheck = validateTargetScope({
            targetUrl: redirUrl,
            authorization: params.authorization,
            missionHalted: params.missionHalted,
          });
          if (!redirCheck.allowed) {
            logs.push({
              timestamp: new Date().toISOString(),
              actor: params.actorName,
              phase: 'Scope Engine',
              action: 'Redirection tierce bloquée',
              target: redirUrl,
              engine: 'scope_engine',
              outcome: 'blocked',
              details: `Redirection depuis ${url} vers domaine non autorisé (${redirUrl}) bloquée sans suivi.`,
            });
          }
        } catch {
          // ignore malformed location
        }
      }

      const bodyText = await response.text();
      const respHeaders: Record<string, string> = {};
      response.headers.forEach((v, k) => {
        respHeaders[k] = v;
      });

      const evidenceItem: HttpExchangeEvidence = {
        id: `ev-${Date.now()}-${requestCount}`,
        label: `GET ${new URL(url).pathname || '/'}`,
        timestamp: new Date().toISOString(),
        method: 'GET',
        url,
        requestHeaders: { 'User-Agent': 'uProtek-Offensive-Audit/1.0' },
        statusCode: response.status,
        responseHeaders: respHeaders,
        responseBodySnippet: bodyText.slice(0, 1800),
        durationMs,
      };
      httpEvidence.push(evidenceItem);

      logs.push({
        timestamp: new Date().toISOString(),
        actor: params.actorName,
        phase: 'Analyse HTTP',
        action: 'GET',
        target: url,
        engine: 'node_web',
        outcome: response.status >= 500 ? 'warning' : 'ok',
        httpStatus: response.status,
        durationMs,
        details: `HTTP ${response.status} (${bodyText.length} octets) en ${durationMs}ms`,
      });

      // Extract endpoints from HTML/JS
      for (const m of bodyText.matchAll(/["'](\/api\/[a-zA-Z0-9_\/{}-]+|\/sandbox\/vuln-app\/[a-zA-Z0-9_\/.-]+)["']/g)) {
        discoveredEndpoints.add(m[1]);
      }

      // Extract potential leaked secrets in JS
      if (url.endsWith('.js') || bodyText.includes('<script')) {
        for (const m of bodyText.matchAll(/(?:apiKey|secret|token|jwt_secret)\s*[:=]\s*["']([^"']{8,})["']/gi)) {
          extractedJsSecrets.push(`${new URL(url).pathname}: ${m[0].slice(0, 48)}...`);
        }
      }

      // Analyze primary endpoint configuration headers
      if (url === params.targetUrl) {
        const missingHeaders: string[] = [];
        if (!respHeaders['content-security-policy']) missingHeaders.push('Content-Security-Policy');
        if (!respHeaders['x-frame-options']) missingHeaders.push('X-Frame-Options');
        if (!respHeaders['x-content-type-options']) missingHeaders.push('X-Content-Type-Options');
        if (parsedUrl.protocol === 'https:' && !respHeaders['strict-transport-security']) {
          missingHeaders.push('Strict-Transport-Security');
        }

        if (missingHeaders.length > 0) {
          const cwe = getVerifiedCwe('CWE-693');
          const cvss = calculateCvssV40Score({
            AV: 'N', AC: 'L', AT: 'P', PR: 'N', UI: 'P',
            VC: 'L', VI: 'L', VA: 'N', SC: 'N', SI: 'N', SA: 'N',
          });
          findings.push({
            title: `En-têtes de sécurité HTTP manquants (${missingHeaders.join(', ')})`,
            titleEn: `Missing HTTP security headers (${missingHeaders.join(', ')})`,
            affectedAsset: params.targetUrl,
            severity: cvss.severity,
            cvssVersion: '4.0',
            cvssVector: cvss.vector,
            cvssScore: cvss.score,
            confidence: 'confirmed',
            status: 'new',
            cweId: cwe.id,
            owaspCategory: cwe.owaspWeb,
            mitreAttackId: cwe.mitreAttack,
            capecId: cwe.capec,
            iso27001Controls: cwe.iso27001,
            pciDssControls: cwe.pciDss,
            artciRgpdNote: cwe.artciRgpd,
            technicalDescription: `La réponse HTTP sur ${params.targetUrl} omet les en-têtes de défense en profondeur suivants : ${missingHeaders.join(', ')}.`,
            technicalDescriptionEn: `HTTP response on ${params.targetUrl} omits security headers: ${missingHeaders.join(', ')}.`,
            businessImpact: 'Augmente la surface d’exposition aux attaques XSS, clickjacking et rétrogradation de transport.',
            businessImpactEn: 'Increases exposure to XSS, clickjacking, and transport downgrade risks.',
            reproductionSteps: [
              `Exécuter une requête GET vers ${params.targetUrl}`,
              'Observer les en-têtes de réponse HTTP retournés par le serveur.',
            ],
            evidenceSummary: `HTTP ${response.status} — En-têtes absents : ${missingHeaders.join(', ')}`,
            httpEvidence: [evidenceItem],
            recommendation:
              'Configurer le serveur web / reverse proxy pour injecter CSP, X-Frame-Options: DENY, X-Content-Type-Options: nosniff et HSTS.',
            recommendationEn:
              'Configure web server or reverse proxy to enforce strict CSP, X-Frame-Options, nosniff, and HSTS.',
            remediationEffort: 'quick_win',
            manuallyModified: false,
          });
        }

        // Permissive CORS check
        const acao = respHeaders['access-control-allow-origin'];
        const acac = respHeaders['access-control-allow-credentials'];
        if (acao === '*' && acac === 'true') {
          const cwe = getVerifiedCwe('CWE-942');
          const cvss = calculateCvssV40Score({
            AV: 'N', AC: 'L', AT: 'N', PR: 'N', UI: 'P',
            VC: 'H', VI: 'L', VA: 'N', SC: 'N', SI: 'N', SA: 'N',
          });
          findings.push({
            title: 'Politique CORS permissive avec Allow-Credentials activé',
            titleEn: 'Overly permissive CORS policy with Allow-Credentials enabled',
            affectedAsset: params.targetUrl,
            severity: cvss.severity,
            cvssVersion: '4.0',
            cvssVector: cvss.vector,
            cvssScore: cvss.score,
            confidence: 'confirmed',
            status: 'new',
            cweId: cwe.id,
            owaspCategory: cwe.owaspWeb,
            mitreAttackId: cwe.mitreAttack,
            capecId: cwe.capec,
            iso27001Controls: cwe.iso27001,
            pciDssControls: cwe.pciDss,
            artciRgpdNote: cwe.artciRgpd,
            technicalDescription:
              'L’en-tête Access-Control-Allow-Origin: * combiné à Access-Control-Allow-Credentials: true expose les réponses authentifiées à des origines tierces.',
            technicalDescriptionEn:
              'Access-Control-Allow-Origin: * combined with Allow-Credentials: true risks cross-origin data exposure.',
            businessImpact: 'Lecture potentielle de données applicatives depuis un domaine tiers malveillant.',
            businessImpactEn: 'Potential cross-origin exfiltration of authenticated responses.',
            reproductionSteps: [
              `Envoyer une requête GET vers ${params.targetUrl}`,
              'Vérifier les en-têtes CORS dans la réponse.',
            ],
            evidenceSummary: `Access-Control-Allow-Origin: ${acao} | Access-Control-Allow-Credentials: ${acac}`,
            httpEvidence: [evidenceItem],
            recommendation: 'Restreindre Access-Control-Allow-Origin à une liste blanche stricte de domaines autorisés.',
            recommendationEn: 'Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.',
            remediationEffort: 'quick_win',
            manuallyModified: false,
          });
        }

        // Cookie flags check
        const setCookie = respHeaders['set-cookie'];
        if (setCookie && (!/httponly/i.test(setCookie) || !/samesite/i.test(setCookie))) {
          const cwe = getVerifiedCwe('CWE-614');
          const cvss = calculateCvssV40Score({
            AV: 'N', AC: 'L', AT: 'P', PR: 'N', UI: 'P',
            VC: 'L', VI: 'L', VA: 'N', SC: 'N', SI: 'N', SA: 'N',
          });
          findings.push({
            title: 'Cookie émis sans attribut HttpOnly ou SameSite',
            titleEn: 'Cookie set without HttpOnly or SameSite attribute',
            affectedAsset: params.targetUrl,
            severity: cvss.severity,
            cvssVersion: '4.0',
            cvssVector: cvss.vector,
            cvssScore: cvss.score,
            confidence: 'confirmed',
            status: 'new',
            cweId: cwe.id,
            owaspCategory: cwe.owaspWeb,
            mitreAttackId: cwe.mitreAttack,
            capecId: cwe.capec,
            iso27001Controls: cwe.iso27001,
            pciDssControls: cwe.pciDss,
            artciRgpdNote: cwe.artciRgpd,
            technicalDescription: `L'en-tête Set-Cookie observé (${setCookie.split(';')[0]}) ne force pas HttpOnly et/ou SameSite.`,
            technicalDescriptionEn: `Set-Cookie (${setCookie.split(';')[0]}) omits HttpOnly and/or SameSite attributes.`,
            businessImpact: 'Expose les cookies de session au vol via XSS ou aux attaques CSRF.',
            businessImpactEn: 'Exposes session cookies to script access or cross-site request forgery.',
            reproductionSteps: [
              `Intercepter la réponse HTTP de ${params.targetUrl}`,
              'Examiner les directives Set-Cookie.',
            ],
            evidenceSummary: `Set-Cookie: ${setCookie}`,
            httpEvidence: [evidenceItem],
            recommendation: 'Positionner systématiquement HttpOnly; Secure; SameSite=Lax (ou Strict) sur les cookies sensibles.',
            recommendationEn: 'Always set HttpOnly; Secure; SameSite=Lax or Strict on session cookies.',
            remediationEffort: 'quick_win',
            manuallyModified: false,
          });
        }
      }

      if (extractedJsSecrets.length > 0 && url.endsWith('.js')) {
        const cwe = getVerifiedCwe('CWE-798');
        const cvss = calculateCvssV40Score({
          AV: 'N', AC: 'L', AT: 'N', PR: 'N', UI: 'N',
          VC: 'H', VI: 'N', VA: 'N', SC: 'N', SI: 'N', SA: 'N',
        });
        findings.push({
          title: 'Clé ou secret exposé dans un fichier JavaScript client',
          titleEn: 'Secret or key exposed in client-side JavaScript bundle',
          affectedAsset: url,
          severity: cvss.severity,
          cvssVersion: '4.0',
          cvssVector: cvss.vector,
          cvssScore: cvss.score,
          confidence: 'confirmed',
          status: 'new',
          cweId: cwe.id,
          owaspCategory: cwe.owaspWeb,
          mitreAttackId: cwe.mitreAttack,
          capecId: cwe.capec,
          iso27001Controls: cwe.iso27001,
          pciDssControls: cwe.pciDss,
          artciRgpdNote: cwe.artciRgpd,
          technicalDescription: `Un secret potentiellement sensible a été extrait directement du bundle JavaScript public ${url}.`,
          technicalDescriptionEn: `A potentially sensitive credential was extracted from public JavaScript file ${url}.`,
          businessImpact: 'Permet à tout visiteur d’extraire la clé et d’abuser des services associés.',
          businessImpactEn: 'Any visitor can extract the secret from browser DevTools.',
          reproductionSteps: [`Télécharger ${url}`, 'Rechercher les affectations de clés/jetons dans le code source JS.'],
          evidenceSummary: extractedJsSecrets.join('\n'),
          httpEvidence: [evidenceItem],
          recommendation: 'Révoquer le secret exposé et le déplacer exclusivement côté serveur.',
          recommendationEn: 'Rotate the exposed credential and keep it strictly server-side.',
          remediationEffort: 'quick_win',
          manuallyModified: false,
        });
      }

      if (url.includes('/api/users/1001') && response.status === 200 && bodyText.includes('email')) {
        const cwe = getVerifiedCwe('CWE-639');
        const cvss = calculateCvssV40Score({
          AV: 'N', AC: 'L', AT: 'N', PR: 'N', UI: 'N',
          VC: 'H', VI: 'N', VA: 'N', SC: 'N', SI: 'N', SA: 'N',
        });
        findings.push({
          title: 'Exposition directe de données utilisateur sans authentification (BOLA / IDOR)',
          titleEn: 'Unauthenticated user record exposure (BOLA / IDOR)',
          affectedAsset: url,
          severity: cvss.severity,
          cvssVersion: '4.0',
          cvssVector: cvss.vector,
          cvssScore: cvss.score,
          confidence: 'confirmed',
          status: 'new',
          cweId: cwe.id,
          owaspCategory: cwe.owaspWeb,
          mitreAttackId: cwe.mitreAttack,
          capecId: cwe.capec,
          iso27001Controls: cwe.iso27001,
          pciDssControls: cwe.pciDss,
          artciRgpdNote: cwe.artciRgpd,
          technicalDescription: `L'endpoint ${url} retourne des données personnelles (PII) en HTTP 200 sans jeton d'autorisation ni vérification de propriété.`,
          technicalDescriptionEn: `Endpoint ${url} returns user PII with HTTP 200 without authentication or ownership checks.`,
          businessImpact: 'Extraction non autorisée des comptes et données personnelles par énumération séquentielle d’identifiants.',
          businessImpactEn: 'Unauthorized enumeration and extraction of customer PII.',
          reproductionSteps: [
            `Envoyer GET ${url} sans en-tête Authorization`,
            'Constater le retour HTTP 200 contenant les champs utilisateur complets.',
          ],
          evidenceSummary: `HTTP 200 — Extrait : ${bodyText.slice(0, 220)}`,
          httpEvidence: [evidenceItem],
          recommendation: 'Exiger un jeton authentifié et vérifier que l’utilisateur courant est propriétaire de la ressource ou habilité.',
          recommendationEn: 'Require authentication and verify resource ownership server-side before returning records.',
          remediationEffort: 'short_term',
          manuallyModified: false,
        });
      }
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      if (msg === 'ABORTED_BY_EMERGENCY_STOP') throw error;
      logs.push({
        timestamp: new Date().toISOString(),
        actor: params.actorName,
        phase: 'Analyse HTTP',
        action: 'GET',
        target: url,
        engine: 'node_web',
        outcome: 'error',
        details: `Erreur réseau sur ${url} : ${msg}`,
      });
    }
  }

  return {
    targetUrl: params.targetUrl,
    resolvedIps,
    tlsInfo,
    discoveredEndpoints: Array.from(discoveredEndpoints),
    extractedJsSecrets,
    httpEvidence,
    findings,
    logs,
    avgLatencyMs: requestCount > 0 ? Math.round(totalLatency / requestCount) : 0,
    consecutive5xx,
    degraded,
  };
}

export async function runCopilotRequest(params: {
  method: string;
  url: string;
  headers: Record<string, string>;
  body?: string;
  authorization?: AuthorizationForm;
  missionHalted: boolean;
  internalBaseUrl?: string;
}): Promise<HttpExchangeEvidence> {
  const parsedUrl = new URL(params.url);
  const resolvedIps =
    parsedUrl.hostname === '127.0.0.1' || parsedUrl.hostname === 'localhost'
      ? [parsedUrl.hostname]
      : await resolveTargetIps(parsedUrl.hostname);

  const scopeCheck = validateTargetScope({
    targetUrl: params.url,
    authorization: params.authorization,
    missionHalted: params.missionHalted,
    resolvedIps,
  });

  if (!scopeCheck.allowed) {
    const err = new Error(scopeCheck.message) as Error & { code?: string };
    err.code = scopeCheck.reasonCode;
    throw err;
  }

  const isSandbox = parsedUrl.pathname.startsWith('/sandbox/vuln-app');
  const fetchUrl =
    isSandbox && params.internalBaseUrl
      ? params.url.replace(parsedUrl.origin, params.internalBaseUrl)
      : params.url;

  const started = Date.now();
  const response = await fetch(fetchUrl, {
    method: params.method,
    headers: params.headers,
    body: ['GET', 'HEAD'].includes(params.method.toUpperCase()) ? undefined : params.body,
    redirect: 'manual',
    signal: AbortSignal.timeout(10000),
  });

  const durationMs = Date.now() - started;
  const text = await response.text();
  const respHeaders: Record<string, string> = {};
  response.headers.forEach((v, k) => {
    respHeaders[k] = v;
  });

  return {
    id: `cop-${Date.now()}`,
    label: `${params.method.toUpperCase()} ${parsedUrl.pathname}`,
    timestamp: new Date().toISOString(),
    method: params.method.toUpperCase(),
    url: params.url,
    requestHeaders: params.headers,
    requestBody: params.body,
    statusCode: response.status,
    responseHeaders: respHeaders,
    responseBodySnippet: text.slice(0, 4000),
    durationMs,
  };
}
