import type { AuthorizationForm } from '../src/types.js';

export interface ScopeCheckResult {
  allowed: boolean;
  reasonCode:
    | 'ALLOWED'
    | 'NO_AUTHORIZATION'
    | 'ATTESTATION_MISSING'
    | 'DOCUMENT_MISSING'
    | 'WINDOW_EXPIRED'
    | 'INVALID_URL'
    | 'DISALLOWED_PROTOCOL'
    | 'EXPLICITLY_EXCLUDED'
    | 'THIRD_PARTY_SERVICE_BLOCKED'
    | 'OUT_OF_SCOPE'
    | 'SSRF_PRIVATE_IP_BLOCKED'
    | 'MISSION_HALTED';
  message: string;
  normalizedHost?: string;
}

const KNOWN_THIRD_PARTY_DOMAINS = [
  'stripe.com',
  'paypal.com',
  'cloudflare.com',
  'akamai.net',
  'fastly.net',
  'google-analytics.com',
  'googletagmanager.com',
  'auth0.com',
  'okta.com',
  'accounts.google.com',
  'login.microsoftonline.com',
  'sentry.io',
  'datadoghq.com',
  'facebook.com',
];

export function isPrivateOrLoopbackIp(ip: string): boolean {
  const clean = ip.trim().toLowerCase();
  if (
    clean === 'localhost' ||
    clean === '::1' ||
    clean === '0:0:0:0:0:0:0:1' ||
    clean.startsWith('fe80:') ||
    clean.startsWith('fc') ||
    clean.startsWith('fd')
  ) {
    return true;
  }

  const ipv4Match = clean.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!ipv4Match) return false;

  const octets = ipv4Match.slice(1).map(Number);
  if (octets.some((o) => o < 0 || o > 255)) return true;

  const [a, b] = octets;
  if (a === 10) return true;
  if (a === 127) return true;
  if (a === 0) return true;
  if (a === 169 && b === 254) return true; // Cloud metadata / link-local
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  return false;
}

function hostMatchesPattern(host: string, pattern: string): boolean {
  const h = host.toLowerCase().trim();
  let p = pattern.toLowerCase().trim();
  if (!p) return false;
  // Strip scheme/path if user typed a URL in scope pattern
  if (p.includes('://')) {
    try {
      p = new URL(p).hostname.toLowerCase();
    } catch {
      p = p.replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
    }
  } else {
    p = p.split('/')[0].split(':')[0];
  }
  if (p.startsWith('*.')) {
    const suffix = p.slice(2);
    return h === suffix || h.endsWith('.' + suffix);
  }
  return h === p;
}

export function isAuthorizationComplete(auth?: AuthorizationForm, now: Date = new Date()): ScopeCheckResult {
  if (!auth) {
    return {
      allowed: false,
      reasonCode: 'NO_AUTHORIZATION',
      message: "Aucune fiche d'autorisation enregistrée pour cette mission.",
    };
  }
  if (
    !auth.clientLegalName.trim() ||
    !auth.clientLegalContact.trim() ||
    !auth.providerName.trim() ||
    !auth.testerName.trim() ||
    !auth.emergencyContact.trim()
  ) {
    return {
      allowed: false,
      reasonCode: 'NO_AUTHORIZATION',
      message: "Identité client, testeur ou contact d'urgence manquant dans le formulaire d'autorisation.",
    };
  }
  if (!auth.attestationSigned) {
    return {
      allowed: false,
      reasonCode: 'ATTESTATION_MISSING',
      message: "La déclaration légale d'autorisation doit être cochée avant toute action.",
    };
  }
  if (!auth.documentFileName.trim()) {
    return {
      allowed: false,
      reasonCode: 'DOCUMENT_MISSING',
      message: "Un document d'autorisation signé (ordre de mission / lettre d'engagement) est obligatoire.",
    };
  }
  const hasAnyScope =
    auth.allowedDomains.some((d) => d.trim().length > 0) ||
    auth.allowedIps.some((ip) => ip.trim().length > 0) ||
    auth.allowedMobileIds.some((id) => id.trim().length > 0) ||
    auth.allowInternalSandbox;

  if (!hasAnyScope) {
    return {
      allowed: false,
      reasonCode: 'NO_AUTHORIZATION',
      message: 'Au moins une cible autorisée (domaine, IP, bundle ID ou sandbox) doit être définie.',
    };
  }

  const start = new Date(auth.windowStart);
  const end = new Date(auth.windowEnd);
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime()) || now < start || now > end) {
    return {
      allowed: false,
      reasonCode: 'WINDOW_EXPIRED',
      message: `Fenêtre d'autorisation expirée ou non encore ouverte (${auth.windowStart} -> ${auth.windowEnd}).`,
    };
  }

  return {
    allowed: true,
    reasonCode: 'ALLOWED',
    message: 'Autorisation valide.',
  };
}

/**
 * Pure Scope Engine validator (Section 3.2).
 * Enforces legal authorization, exclusions, third-party protection, strict allowlist, and SSRF protection.
 */
export function validateTargetScope(params: {
  targetUrl: string;
  authorization?: AuthorizationForm;
  missionHalted?: boolean;
  resolvedIps?: string[];
  now?: Date;
}): ScopeCheckResult {
  if (params.missionHalted) {
    return {
      allowed: false,
      reasonCode: 'MISSION_HALTED',
      message: "Mission interrompue par arrêt d'urgence.",
    };
  }

  const authCheck = isAuthorizationComplete(params.authorization, params.now);
  if (!authCheck.allowed || !params.authorization) {
    return authCheck;
  }

  let parsed: URL;
  try {
    parsed = new URL(params.targetUrl);
  } catch {
    return {
      allowed: false,
      reasonCode: 'INVALID_URL',
      message: `URL cible invalide : ${params.targetUrl}`,
    };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      allowed: false,
      reasonCode: 'DISALLOWED_PROTOCOL',
      message: `Protocole non autorisé (${parsed.protocol}). Seuls http: et https: sont permis.`,
    };
  }

  const host = parsed.hostname.toLowerCase();

  // Internal uProtek training sandbox explicit opt-in check
  if (
    params.authorization.allowInternalSandbox &&
    (host === '127.0.0.1' || host === 'localhost') &&
    parsed.pathname.startsWith('/sandbox/vuln-app')
  ) {
    return {
      allowed: true,
      reasonCode: 'ALLOWED',
      message: 'Cible uProtek Sandbox explicitement autorisée dans le périmètre.',
      normalizedHost: host,
    };
  }

  // Block private/loopback/metadata IPs (SSRF protection)
  if (isPrivateOrLoopbackIp(host)) {
    return {
      allowed: false,
      reasonCode: 'SSRF_PRIVATE_IP_BLOCKED',
      message: `Adresse privée, loopback ou métadonnée bloquée par protection SSRF (${host}).`,
      normalizedHost: host,
    };
  }

  if (params.resolvedIps && params.resolvedIps.some((ip) => isPrivateOrLoopbackIp(ip))) {
    return {
      allowed: false,
      reasonCode: 'SSRF_PRIVATE_IP_BLOCKED',
      message: `Résolution DNS vers une IP privée/interne bloquée (${params.resolvedIps.join(', ')}).`,
      normalizedHost: host,
    };
  }

  // Explicit exclusions take precedence over everything
  for (const excl of params.authorization.exclusions) {
    const e = excl.trim().toLowerCase();
    if (!e) continue;
    if (e.startsWith('/')) {
      if (parsed.pathname.toLowerCase().startsWith(e)) {
        return {
          allowed: false,
          reasonCode: 'EXPLICITLY_EXCLUDED',
          message: `Chemin explicitement exclu du scope (${excl}).`,
          normalizedHost: host,
        };
      }
    } else if (hostMatchesPattern(host, e) || params.targetUrl.toLowerCase().includes(e)) {
      return {
        allowed: false,
        reasonCode: 'EXPLICITLY_EXCLUDED',
        message: `Cible explicitement exclue du scope (${excl}).`,
        normalizedHost: host,
      };
    }
  }

  // Check allowlist (domains + IPs)
  const inAllowedDomains = params.authorization.allowedDomains.some((pattern) =>
    hostMatchesPattern(host, pattern)
  );
  const inAllowedIps = params.authorization.allowedIps.some(
    (ip) => ip.trim().toLowerCase() === host || (params.resolvedIps ?? []).includes(ip.trim())
  );

  // Detect known third-party services not explicitly allowlisted
  if (!inAllowedDomains && !inAllowedIps) {
    const isThirdParty = KNOWN_THIRD_PARTY_DOMAINS.some(
      (tp) => host === tp || host.endsWith('.' + tp)
    );
    if (isThirdParty) {
      return {
        allowed: false,
        reasonCode: 'THIRD_PARTY_SERVICE_BLOCKED',
        message: `Service tiers détecté (${host}) — marqué hors scope par défaut.`,
        normalizedHost: host,
      };
    }

    return {
      allowed: false,
      reasonCode: 'OUT_OF_SCOPE',
      message: `Cible hors périmètre autorisé (${host}). Requête bloquée et journalisée.`,
      normalizedHost: host,
    };
  }

  return {
    allowed: true,
    reasonCode: 'ALLOWED',
    message: `Cible ${host} validée dans le périmètre autorisé.`,
    normalizedHost: host,
  };
}
