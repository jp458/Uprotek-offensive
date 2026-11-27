import type { Language, Mission, MissionStatus } from '../types';

export interface CweQuickHelp {
  id: string;
  labelFr: string;
  labelEn: string;
  juniorTipFr: string;
  defaultImpactFr: string;
  defaultRecommendationFr: string;
}

export const CWE_HELP_CATALOG: CweQuickHelp[] = [
  {
    id: 'CWE-639',
    labelFr: 'CWE-639 — IDOR / BOLA (Accès objet via identifiant manipulable)',
    labelEn: 'CWE-639 — Authorization Bypass Through User-Controlled Key (IDOR/BOLA)',
    juniorTipFr: 'Vérifiez si changer un ID dans l’URL ou le JSON permet d’accéder aux données d’un autre compte.',
    defaultImpactFr: "Un utilisateur authentifié (ou anonyme) peut consulter ou modifier les données d'autres clients.",
    defaultRecommendationFr: "Contrôler systématiquement côté serveur que l'utilisateur authentifié est bien propriétaire de la ressource demandée.",
  },
  {
    id: 'CWE-287',
    labelFr: 'CWE-287 — Authentification absente ou contournable',
    labelEn: 'CWE-287 — Improper Authentication',
    juniorTipFr: 'Testez l’accès à l’endpoint sans cookie ni en-tête Authorization.',
    defaultImpactFr: 'Accès non autorisé à des fonctionnalités ou données sensibles sans authentification valide.',
    defaultRecommendationFr: "Exiger un jeton d'authentification valide vérifié par un middleware global sur toutes les routes protégées.",
  },
  {
    id: 'CWE-284',
    labelFr: 'CWE-284 — Contrôle d’accès insuffisant (BFLA / Rôles)',
    labelEn: 'CWE-284 — Improper Access Control (BFLA)',
    juniorTipFr: 'Essayez d’appeler une route administrateur ou gestionnaire avec un compte client standard.',
    defaultImpactFr: 'Élévation de privilèges horizontale ou verticale vers des fonctions d’administration.',
    defaultRecommendationFr: 'Implémenter une matrice RBAC stricte vérifiée côté serveur sur chaque action sensible.',
  },
  {
    id: 'CWE-89',
    labelFr: 'CWE-89 — Injection SQL (SQLi)',
    labelEn: 'CWE-89 — SQL Injection',
    juniorTipFr: 'Observez les erreurs SQL ou comportements anormaux sur les paramètres filtrés ou triés.',
    defaultImpactFr: 'Lecture, altération ou suppression complète des bases de données applicatives.',
    defaultRecommendationFr: 'Utiliser exclusivement des requêtes paramétrées / préparées et un ORM typé.',
  },
  {
    id: 'CWE-79',
    labelFr: 'CWE-79 — Cross-Site Scripting (XSS)',
    labelEn: 'CWE-79 — Cross-Site Scripting (XSS)',
    juniorTipFr: 'Vérifiez si des saisies utilisateur non encodées sont réinjectées dans le DOM ou les réponses HTML.',
    defaultImpactFr: 'Exécution de scripts arbitraires dans le navigateur de la victime (vol de session, actions forcées).',
    defaultRecommendationFr: 'Encoder contextuellement toutes les sorties HTML et appliquer une Content-Security-Policy stricte.',
  },
  {
    id: 'CWE-347',
    labelFr: 'CWE-347 — Signature JWT non vérifiée ou faible',
    labelEn: 'CWE-347 — Improper Verification of Cryptographic Signature',
    juniorTipFr: 'Testez si le serveur accepte alg=none ou un jeton dont la signature a été modifiée.',
    defaultImpactFr: 'Forgerie de jetons d’identité et usurpation de n’importe quel compte.',
    defaultRecommendationFr: 'Forcer une liste blanche d’algorithmes asymétriques/HMAC robustes et rejeter alg=none.',
  },
  {
    id: 'CWE-319',
    labelFr: 'CWE-319 — Transmission de données sensibles en clair (HTTP)',
    labelEn: 'CWE-319 — Cleartext Transmission of Sensitive Information',
    juniorTipFr: 'Repérez les URLs http:// ou usesCleartextTraffic="true" dans le manifeste Android.',
    defaultImpactFr: 'Interception ou altération du trafic réseau en clair (Attaque Man-in-the-Middle).',
    defaultRecommendationFr: 'Imposer HTTPS (TLS 1.2/1.3) avec HSTS et désactiver le trafic en clair côté mobile.',
  },
  {
    id: 'CWE-295',
    labelFr: 'CWE-295 — Validation de certificat TLS défaillante',
    labelEn: 'CWE-295 — Improper Certificate Validation',
    juniorTipFr: 'Vérifiez si l’application accepte des certificats auto-signés ou contourne TrustManager.',
    defaultImpactFr: 'Exposition aux écoutes et usurpations de serveur malgré l’usage apparent de HTTPS.',
    defaultRecommendationFr: 'Supprimer tout TrustManager permissif et utiliser les ancres de confiance système + certificate pinning.',
  },
  {
    id: 'CWE-798',
    labelFr: 'CWE-798 — Secrets ou clés API codés en dur',
    labelEn: 'CWE-798 — Use of Hard-coded Credentials',
    juniorTipFr: 'Inspectez les bundles JS publics, les fichiers strings.xml et le code décompilé.',
    defaultImpactFr: 'Compromission directe d’API tierces, bases de données ou clés de signature exposées côté client.',
    defaultRecommendationFr: 'Révoquer immédiatement les clés exposées et déplacer tout secret vers le backend serveur.',
  },
  {
    id: 'CWE-922',
    labelFr: 'CWE-922 — Stockage local non sécurisé (allowBackup / prefs)',
    labelEn: 'CWE-922 — Insecure Storage of Sensitive Information',
    juniorTipFr: 'Vérifiez android:allowBackup="true" et la présence de secrets en clair dans SharedPreferences/SQLite.',
    defaultImpactFr: 'Extraction des jetons et données locales depuis une sauvegarde ADB ou un appareil compromis.',
    defaultRecommendationFr: 'Définir android:allowBackup="false" et chiffrer les secrets locaux via Android Keystore / Keychain.',
  },
  {
    id: 'CWE-489',
    labelFr: 'CWE-489 — Mode debug actif en production (debuggable=true)',
    labelEn: 'CWE-489 — Active Debug Code',
    juniorTipFr: 'Contrôlez android:debuggable="true" ou les routes /debug, /actuator exposées.',
    defaultImpactFr: 'Inspection mémoire, débogage dynamique facilité ou fuite de configuration interne.',
    defaultRecommendationFr: 'Désactiver le mode debug sur tous les builds de distribution et fermer les endpoints de diagnostic.',
  },
  {
    id: 'CWE-926',
    labelFr: 'CWE-926 — Composants Android exportés sans permission',
    labelEn: 'CWE-926 — Improper Export of Android Application Components',
    juniorTipFr: 'Cherchez android:exported="true" sur des Activities, Services ou ContentProviders sans permission.',
    defaultImpactFr: 'Une application malveillante tierce peut invoquer des écrans ou services internes.',
    defaultRecommendationFr: 'Positionner android:exported="false" par défaut ou protéger par permission signature.',
  },
  {
    id: 'CWE-693',
    labelFr: 'CWE-693 — En-têtes de sécurité HTTP manquants (CSP, XFO, HSTS)',
    labelEn: 'CWE-693 — Protection Mechanism Failure',
    juniorTipFr: 'Comparez les en-têtes renvoyés par le serveur avec la base CSP / X-Frame-Options / nosniff.',
    defaultImpactFr: 'Réduction de la défense en profondeur face au clickjacking, MIME sniffing et XSS.',
    defaultRecommendationFr: 'Injecter CSP, X-Frame-Options: DENY, X-Content-Type-Options: nosniff et Strict-Transport-Security.',
  },
  {
    id: 'CWE-942',
    labelFr: 'CWE-942 — Politique CORS trop permissive',
    labelEn: 'CWE-942 — Permissive Cross-domain Policy',
    juniorTipFr: 'Vérifiez si Access-Control-Allow-Origin: * ou un miroir d’Origin s’accompagne de Allow-Credentials: true.',
    defaultImpactFr: 'Lecture de réponses authentifiées depuis un site tiers malveillant visité par l’utilisateur.',
    defaultRecommendationFr: 'Restreindre Access-Control-Allow-Origin à une liste blanche stricte de domaines autorisés.',
  },
  {
    id: 'CWE-614',
    labelFr: 'CWE-614 — Cookie sensible sans HttpOnly / Secure / SameSite',
    labelEn: 'CWE-614 — Sensitive Cookie Without Secure/HttpOnly/SameSite',
    juniorTipFr: 'Inspectez l’en-tête Set-Cookie à la recherche des drapeaux HttpOnly, Secure et SameSite.',
    defaultImpactFr: 'Exposition du cookie de session via XSS, interception réseau ou attaques CSRF.',
    defaultRecommendationFr: 'Appliquer systématiquement HttpOnly; Secure; SameSite=Lax (ou Strict) sur les cookies de session.',
  },
  {
    id: 'CWE-200',
    labelFr: 'CWE-200 — Fuite d’informations sensibles (stack trace, versions)',
    labelEn: 'CWE-200 — Exposure of Sensitive Information',
    juniorTipFr: 'Repérez les traces d’erreurs détaillées, en-têtes X-Powered-By ou métadonnées exposées.',
    defaultImpactFr: 'Facilite la cartographie technique de la cible par un attaquant.',
    defaultRecommendationFr: 'Masquer les bannières serveur et renvoyer des messages d’erreur génériques côté client.',
  },
  {
    id: 'CWE-918',
    labelFr: 'CWE-918 — Server-Side Request Forgery (SSRF)',
    labelEn: 'CWE-918 — Server-Side Request Forgery (SSRF)',
    juniorTipFr: 'Identifiez tout paramètre prenant une URL ou un webhook exécuté par le serveur.',
    defaultImpactFr: 'Rebonds réseau vers des services internes ou métadonnées cloud depuis le serveur.',
    defaultRecommendationFr: 'Valider les hôtes via liste blanche stricte et bloquer les plages IP privées/link-local.',
  },
  {
    id: 'CWE-352',
    labelFr: 'CWE-352 — Cross-Site Request Forgery (CSRF)',
    labelEn: 'CWE-352 — Cross-Site Request Forgery (CSRF)',
    juniorTipFr: 'Vérifiez si une action sensible modifiant l’état s’appuie uniquement sur des cookies sans jeton anti-CSRF.',
    defaultImpactFr: 'Exécution d’actions à l’insu de l’utilisateur authentifié depuis un site tiers.',
    defaultRecommendationFr: 'Exiger des jetons anti-CSRF par session/requête et positionner SameSite=Lax/Strict.',
  },
];

export function getCweHelp(cweId: string): CweQuickHelp | undefined {
  return CWE_HELP_CATALOG.find((c) => c.id === cweId.toUpperCase());
}

export function formatMissionType(type: Mission['missionType'], lang: Language = 'fr'): string {
  const map: Record<Mission['missionType'], { fr: string; en: string }> = {
    web: { fr: 'Web Applicatif', en: 'Web App' },
    api: { fr: 'API REST / GraphQL', en: 'REST / GraphQL API' },
    mobile_android: { fr: 'Mobile Android', en: 'Android Mobile' },
    mobile_ios: { fr: 'Mobile iOS', en: 'iOS Mobile' },
  };
  return map[type]?.[lang] ?? type;
}

export function formatMissionStatus(status: MissionStatus, lang: Language = 'fr'): string {
  const map: Record<MissionStatus, { fr: string; en: string }> = {
    draft: { fr: 'Brouillon (autorisation requise)', en: 'Draft (auth required)' },
    authorized: { fr: 'Autorisée', en: 'Authorized' },
    running: { fr: 'En cours', en: 'Running' },
    paused_degradation: { fr: 'En pause (dégradation)', en: 'Paused (degradation)' },
    halted: { fr: 'Arrêt d’urgence', en: 'Emergency stopped' },
    review: { fr: 'En relecture', en: 'In review' },
    completed: { fr: 'Terminée', en: 'Completed' },
    archived: { fr: 'Archivée', en: 'Archived' },
  };
  return map[status]?.[lang] ?? status;
}

export function formatPlanRisk(risk: 'safe' | 'moderate' | 'high_risk', lang: Language = 'fr'): string {
  if (lang === 'en') {
    return risk === 'safe' ? 'Low risk' : risk === 'moderate' ? 'Moderate' : 'High risk';
  }
  return risk === 'safe' ? 'Faible (non intrusif)' : risk === 'moderate' ? 'Modéré' : 'Élevé (validation requise)';
}

export function formatPlanEngine(engine: string, externalToolName?: string): string {
  if (engine === 'node_web') return 'Moteur Web / TLS interne';
  if (engine === 'apk_static') return 'Analyseur statique APK';
  if (engine === 'external_worker') return `Worker externe (${externalToolName || 'conteneur dédié'})`;
  return engine;
}
