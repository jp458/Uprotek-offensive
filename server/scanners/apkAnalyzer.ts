import AdmZip from 'adm-zip';
import crypto from 'node:crypto';
import type { Finding } from '../../src/types.js';
import { calculateCvssV40Score } from '../../src/utils/cvss.js';
import { getVerifiedCwe } from '../knowledgeBase.js';

export interface ApkAnalysisResult {
  fileName: string;
  sha256: string;
  fileSizeBytes: number;
  entriesCount: number;
  manifestMode: 'xml_plain' | 'axml_strings' | 'missing';
  extractedPackageName?: string;
  extractedVersionName?: string;
  permissions: string[];
  exportedComponents: string[];
  deepLinks: string[];
  cleartextUrls: string[];
  hardcodedSecrets: Array<{ file: string; kind: string; redaction: string }>;
  findings: Omit<Finding, 'id' | 'workspaceId' | 'missionId' | 'referenceCode' | 'createdAt' | 'updatedAt'>[];
  limitations: string[];
}

/**
 * Extracts printable UTF-8 and UTF-16LE strings from binary AXML (AndroidManifest.xml) or DEX buffers.
 */
function extractStringsFromBinary(buf: Buffer): string[] {
  const results = new Set<string>();

  // UTF-8 / ASCII printable runs >= 4 chars
  const asciiMatches = buf.toString('latin1').match(/[\x20-\x7e]{4,}/g) ?? [];
  for (const s of asciiMatches) {
    results.add(s);
  }

  // UTF-16LE runs (Android AXML string pool stores strings in UTF-16LE by default)
  let current = '';
  for (let i = 0; i + 1 < buf.length; i += 2) {
    const code = buf.readUInt16LE(i);
    if (code >= 0x20 && code <= 0x7e) {
      current += String.fromCharCode(code);
    } else {
      if (current.length >= 4) results.add(current);
      current = '';
    }
  }
  if (current.length >= 4) results.add(current);

  return Array.from(results);
}

function redactSecret(raw: string): string {
  if (raw.length <= 10) return `${raw.slice(0, 3)}***`;
  return `${raw.slice(0, 6)}...${raw.slice(-4)} (longueur ${raw.length})`;
}

export function analyzeApkBuffer(buffer: Buffer, fileName: string): ApkAnalysisResult {
  const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
  const zip = new AdmZip(buffer);
  const entries = zip.getEntries();

  const permissions = new Set<string>();
  const exportedComponents = new Set<string>();
  const deepLinks = new Set<string>();
  const cleartextUrls = new Set<string>();
  const hardcodedSecrets: Array<{ file: string; kind: string; redaction: string }> = [];
  const findings: ApkAnalysisResult['findings'] = [];
  const limitations: string[] = [
    "Analyse statique exécutée par le moteur Node.js (manifeste, configuration réseau, chaînes DEX et ressources). L'instrumentation dynamique (Frida / contournement pinning runtime / inspection SQLite sur appareil) nécessite le worker Sandbox Mobile KVM.",
  ];

  let manifestMode: ApkAnalysisResult['manifestMode'] = 'missing';
  let extractedPackageName: string | undefined;
  let extractedVersionName: string | undefined;

  let hasDebuggable = false;
  let hasAllowBackup = false;
  let hasCleartextFlag = false;
  let hasTrustAllCerts = false;
  let hasJsEnabledWebView = false;
  let hasWeakCrypto = false;
  let hasNetworkSecurityConfig = false;
  let networkConfigAllowsUserCertsOrCleartext = false;

  const manifestEntry = entries.find((e) => e.entryName === 'AndroidManifest.xml');
  if (manifestEntry) {
    const rawManifest = manifestEntry.getData();
    const asUtf8 = rawManifest.toString('utf8');
    if (asUtf8.includes('<manifest') && asUtf8.includes('</manifest>')) {
      manifestMode = 'xml_plain';
      const pkgMatch = asUtf8.match(/package=["']([^"']+)["']/);
      if (pkgMatch) extractedPackageName = pkgMatch[1];
      const verMatch = asUtf8.match(/versionName=["']([^"']+)["']/);
      if (verMatch) extractedVersionName = verMatch[1];

      for (const m of asUtf8.matchAll(/android\.permission\.[A-Z0-9_]+/g)) {
        permissions.add(m[0]);
      }
      if (/android:debuggable=["']true["']/i.test(asUtf8)) hasDebuggable = true;
      if (/android:allowBackup=["']true["']/i.test(asUtf8)) hasAllowBackup = true;
      if (/android:usesCleartextTraffic=["']true["']/i.test(asUtf8)) hasCleartextFlag = true;
      for (const m of asUtf8.matchAll(/<(activity|service|receiver|provider)[^>]*android:exported=["']true["'][^>]*>/gi)) {
        const nameMatch = m[0].match(/android:name=["']([^"']+)["']/);
        exportedComponents.add(`${m[1]}:${nameMatch?.[1] ?? 'anonymous'}`);
      }
      for (const m of asUtf8.matchAll(/android:scheme=["']([^"']+)["']/gi)) {
        if (!['http', 'https'].includes(m[1].toLowerCase())) {
          deepLinks.add(`${m[1]}://`);
        }
      }
    } else {
      manifestMode = 'axml_strings';
      const strings = extractStringsFromBinary(rawManifest);
      for (const s of strings) {
        if (/^android\.permission\.[A-Z0-9_]+$/.test(s)) permissions.add(s);
        if (!extractedPackageName && /^[a-z][a-z0-9_]*(\.[a-z0-9_]+){2,}$/.test(s) && !s.startsWith('android.')) {
          extractedPackageName = s;
        }
        if (s === 'debuggable') hasDebuggable = true;
        if (s === 'allowBackup') hasAllowBackup = true;
        if (s === 'usesCleartextTraffic') hasCleartextFlag = true;
        if (s.includes('Activity') || s.includes('Provider') || s.includes('Receiver')) {
          if (s.includes('.')) exportedComponents.add(`component:${s}`);
        }
        if (/^[a-z][a-z0-9+.-]{2,20}$/.test(s) && ['pay', 'wallet', 'ivoirepay', 'app', 'myapp'].some((k) => s.includes(k))) {
          deepLinks.add(`${s}://`);
        }
      }
    }
  }

  // Inspect network_security_config.xml and DEX / config files
  for (const entry of entries) {
    if (entry.isDirectory) continue;
    const name = entry.entryName;

    if (name.endsWith('network_security_config.xml')) {
      hasNetworkSecurityConfig = true;
      const content = entry.getData().toString('utf8');
      if (content.includes('cleartextTrafficPermitted="true"') || content.includes('<certificates src="user"')) {
        networkConfigAllowsUserCertsOrCleartext = true;
      }
    }

    if (
      name.endsWith('.dex') ||
      name.endsWith('.xml') ||
      name.endsWith('.json') ||
      name.endsWith('.properties') ||
      name.endsWith('.js')
    ) {
      const data = entry.getData();
      const strings = extractStringsFromBinary(data);

      for (const s of strings) {
        // Cleartext HTTP URLs (ignoring standard XML schemas)
        const httpMatches = s.match(/http:\/\/[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?::\d+)?[^\s"'<>]*/g);
        if (httpMatches) {
          for (const url of httpMatches) {
            if (
              !url.startsWith('http://schemas.android.com') &&
              !url.startsWith('http://www.w3.org') &&
              !url.startsWith('http://ns.adobe.com')
            ) {
              cleartextUrls.add(url);
            }
          }
        }

        // Hardcoded secret patterns
        const awsMatch = s.match(/AKIA[0-9A-Z]{16}/);
        if (awsMatch) {
          hardcodedSecrets.push({ file: name, kind: 'AWS Access Key ID', redaction: redactSecret(awsMatch[0]) });
        }
        const stripeMatch = s.match(/sk_live_[0-9a-zA-Z]{16,}/);
        if (stripeMatch) {
          hardcodedSecrets.push({ file: name, kind: 'Stripe Live Secret Key', redaction: redactSecret(stripeMatch[0]) });
        }
        const bearerMatch = s.match(/eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}/);
        if (bearerMatch) {
          hardcodedSecrets.push({ file: name, kind: 'JWT statique embarqué', redaction: redactSecret(bearerMatch[0]) });
        }
        const apiKeyAssign = s.match(/(?:api_key|secret_key|client_secret|db_password|private_key)\s*[:=]\s*["']?([A-Za-z0-9_\-!@#]{8,})["']?/i);
        if (apiKeyAssign) {
          hardcodedSecrets.push({ file: name, kind: 'Secret applicatif en dur', redaction: redactSecret(apiKeyAssign[1]) });
        }

        if (s.includes('setJavaScriptEnabled') || s.includes('addJavascriptInterface')) {
          hasJsEnabledWebView = true;
        }
        if (s.includes('TrustAllCerts') || s.includes('ALLOW_ALL_HOSTNAME_VERIFIER') || s.includes('X509TrustManager')) {
          hasTrustAllCerts = true;
        }
        if (s.includes('AES/ECB') || s.includes('DESede') || s.includes('MD5')) {
          hasWeakCrypto = true;
        }
      }
    }
  }

  // Generate verified findings strictly backed by extracted evidence
  if (hasDebuggable) {
    const cwe = getVerifiedCwe('CWE-489');
    const cvss = calculateCvssV40Score({
      AV: 'L', AC: 'L', AT: 'N', PR: 'N', UI: 'N',
      VC: 'H', VI: 'H', VA: 'N', SC: 'N', SI: 'N', SA: 'N',
    });
    findings.push({
      title: `Application compilée avec android:debuggable="true" (${fileName})`,
      titleEn: `Application built with android:debuggable="true" (${fileName})`,
      affectedAsset: extractedPackageName ?? fileName,
      severity: cvss.severity,
      cvssVersion: '4.0',
      cvssVector: cvss.vector,
      cvssScore: cvss.score,
      confidence: 'confirmed',
      status: 'new',
      cweId: cwe.id,
      owaspCategory: 'M8:2024 Security Misconfiguration',
      masvsControl: 'MASVS-RESILIENCE-2',
      mitreAttackId: cwe.mitreAttack,
      capecId: cwe.capec,
      iso27001Controls: cwe.iso27001,
      pciDssControls: cwe.pciDss,
      artciRgpdNote: cwe.artciRgpd,
      technicalDescription:
        "Le manifeste Android autorise le débogage (android:debuggable=\"true\"). Un attaquant disposant d'un accès physique ou ADB peut attacher un débogueur (jdb / Frida sans root), inspecter la mémoire vive et contourner les contrôles métier côté client.",
      technicalDescriptionEn:
        'The AndroidManifest enables debugging (android:debuggable="true"), allowing local attackers via ADB to attach debuggers, inspect runtime memory, and bypass client-side controls.',
      businessImpact:
        "Facilite la rétro-ingénierie, l'extraction de jetons de session en mémoire et la falsification de transactions mobiles.",
      businessImpactEn:
        'Facilitates reverse engineering, memory token extraction, and tampering with client-side security checks.',
      reproductionSteps: [
        `Ouvrir l'archive ${fileName} (SHA-256: ${sha256.slice(0, 16)}...)`,
        'Inspecter AndroidManifest.xml et vérifier la présence de l’attribut debuggable activé.',
      ],
      evidenceSummary: `Archive ${fileName} (${manifestMode}) : attribut debuggable détecté dans AndroidManifest.xml.`,
      recommendation:
        'Désactiver android:debuggable="false" dans le manifeste et vérifier le buildType release Gradle (debuggable false).',
      recommendationEn:
        'Set android:debuggable="false" in release builds and enforce automated CI checks on generated APKs.',
      remediationEffort: 'quick_win',
      manuallyModified: false,
    });
  }

  if (hasAllowBackup) {
    const cwe = getVerifiedCwe('CWE-922');
    const cvss = calculateCvssV40Score({
      AV: 'P', AC: 'L', AT: 'N', PR: 'N', UI: 'N',
      VC: 'H', VI: 'L', VA: 'N', SC: 'N', SI: 'N', SA: 'N',
    });
    findings.push({
      title: `Sauvegarde ADB autorisée (android:allowBackup="true")`,
      titleEn: `ADB backup enabled (android:allowBackup="true")`,
      affectedAsset: extractedPackageName ?? fileName,
      severity: cvss.severity,
      cvssVersion: '4.0',
      cvssVector: cvss.vector,
      cvssScore: cvss.score,
      confidence: 'confirmed',
      status: 'new',
      cweId: cwe.id,
      owaspCategory: 'M9:2024 Insecure Data Storage',
      masvsControl: 'MASVS-STORAGE-2',
      mitreAttackId: cwe.mitreAttack,
      capecId: cwe.capec,
      iso27001Controls: cwe.iso27001,
      pciDssControls: cwe.pciDss,
      artciRgpdNote: cwe.artciRgpd,
      technicalDescription:
        "L'attribut android:allowBackup=\"true\" permet l'extraction du répertoire privé de l'application (SharedPreferences, bases SQLite locales) via sauvegarde ADB ou transfert cloud non chiffré.",
      technicalDescriptionEn:
        'android:allowBackup="true" allows extracting application private directories via ADB backup.',
      businessImpact:
        'Exposition potentielle des préférences utilisateur, jetons locaux et données personnelles stockées localement.',
      businessImpactEn: 'Potential exposure of local session tokens and cached user data.',
      reproductionSteps: [
        `Inspecter AndroidManifest.xml dans ${fileName}.`,
        'Vérifier la présence de allowBackup activé sans règles d’exclusion strictes.',
      ],
      evidenceSummary: `AndroidManifest.xml (${manifestMode}) : allowBackup=true présent.`,
      recommendation:
        'Définir android:allowBackup="false" et android:fullBackupContent="false" (ou dataExtractionRules sur Android 12+).',
      recommendationEn:
        'Set android:allowBackup="false" and configure strict dataExtractionRules for Android 12+.',
      remediationEffort: 'quick_win',
      manuallyModified: false,
    });
  }

  if (hardcodedSecrets.length > 0) {
    const cwe = getVerifiedCwe('CWE-798');
    const cvss = calculateCvssV40Score({
      AV: 'N', AC: 'L', AT: 'N', PR: 'N', UI: 'N',
      VC: 'H', VI: 'L', VA: 'N', SC: 'L', SI: 'N', SA: 'N',
    });
    findings.push({
      title: `Secrets ou clés d'API codés en dur détectés dans le paquet (${hardcodedSecrets.length})`,
      titleEn: `Hardcoded secrets or API keys found in package (${hardcodedSecrets.length})`,
      affectedAsset: extractedPackageName ?? fileName,
      severity: cvss.severity,
      cvssVersion: '4.0',
      cvssVector: cvss.vector,
      cvssScore: cvss.score,
      confidence: 'confirmed',
      status: 'new',
      cweId: cwe.id,
      owaspCategory: 'M1:2024 Improper Credential Usage',
      masvsControl: 'MASVS-STORAGE-1',
      mitreAttackId: cwe.mitreAttack,
      capecId: cwe.capec,
      iso27001Controls: cwe.iso27001,
      pciDssControls: cwe.pciDss,
      artciRgpdNote: cwe.artciRgpd,
      technicalDescription:
        "L'analyse statique des ressources et du bytecode DEX a identifié des secrets statiques embarqués dans l'application distribuée aux utilisateurs finaux.",
      technicalDescriptionEn:
        'Static analysis of DEX bytecode and bundled resources identified hardcoded secrets inside the distributed APK.',
      businessImpact:
        "Tout utilisateur peut décompiler l'APK et réutiliser ces identifiants pour appeler directement les API tierces ou backend.",
      businessImpactEn:
        'Any user can decompile the APK and extract embedded credentials to abuse backend or third-party services.',
      reproductionSteps: [
        `Décompresser ${fileName} et extraire les chaînes des fichiers DEX/config.`,
        'Constater la présence des secrets identifiés (valeurs partiellement masquées ci-dessous).',
      ],
      evidenceSummary: hardcodedSecrets.map((s) => `${s.file} [${s.kind}]: ${s.redaction}`).join('\n'),
      recommendation:
        "Retirer tout secret statique de l'application mobile. Déléguer les appels nécessitant des clés privées à un backend proxy authentifié et utiliser des jetons éphémères par session.",
      recommendationEn:
        'Remove all hardcoded secrets from the mobile binary. Proxy privileged API calls through an authenticated backend using short-lived session tokens.',
      remediationEffort: 'short_term',
      manuallyModified: false,
    });
  }

  if (hasCleartextFlag || cleartextUrls.size > 0 || networkConfigAllowsUserCertsOrCleartext) {
    const cwe = getVerifiedCwe('CWE-319');
    const cvss = calculateCvssV40Score({
      AV: 'A', AC: 'L', AT: 'N', PR: 'N', UI: 'N',
      VC: 'H', VI: 'L', VA: 'N', SC: 'N', SI: 'N', SA: 'N',
    });
    findings.push({
      title: `Trafic réseau HTTP en clair autorisé ou URLs HTTP détectées`,
      titleEn: `Cleartext HTTP traffic permitted or insecure endpoints detected`,
      affectedAsset: extractedPackageName ?? fileName,
      severity: cvss.severity,
      cvssVersion: '4.0',
      cvssVector: cvss.vector,
      cvssScore: cvss.score,
      confidence: 'confirmed',
      status: 'new',
      cweId: cwe.id,
      owaspCategory: 'M5:2024 Insecure Communication',
      masvsControl: 'MASVS-NETWORK-1',
      mitreAttackId: cwe.mitreAttack,
      capecId: cwe.capec,
      iso27001Controls: cwe.iso27001,
      pciDssControls: cwe.pciDss,
      artciRgpdNote: cwe.artciRgpd,
      technicalDescription:
        "L'application autorise le trafic en clair (usesCleartextTraffic=true ou network_security_config permissif) et/ou référence des endpoints HTTP non chiffrés.",
      technicalDescriptionEn:
        'The application permits cleartext network traffic or contains hardcoded non-TLS HTTP endpoints.',
      businessImpact:
        "Exposition des flux réseau à l'écoute passive ou à l'interception (MitM) sur réseau Wi-Fi public.",
      businessImpactEn: 'Network traffic can be intercepted or tampered with on untrusted networks.',
      reproductionSteps: [
        `Inspecter AndroidManifest.xml et network_security_config.xml dans ${fileName}.`,
        'Relever les URLs http:// extraites des fichiers DEX/ressources.',
      ],
      evidenceSummary: [
        hasCleartextFlag ? 'usesCleartextTraffic=true présent dans le manifeste.' : '',
        networkConfigAllowsUserCertsOrCleartext ? 'network_security_config.xml autorise le trafic en clair ou les certificats utilisateur.' : '',
        cleartextUrls.size > 0 ? `URLs HTTP détectées : ${Array.from(cleartextUrls).slice(0, 8).join(', ')}` : '',
      ]
        .filter(Boolean)
        .join('\n'),
      recommendation:
        'Positionner android:usesCleartextTraffic="false", migrer tous les endpoints vers HTTPS (TLS 1.2/1.3) et restreindre network_security_config.xml aux ancres de confiance système.',
      recommendationEn:
        'Set usesCleartextTraffic="false", enforce HTTPS across all endpoints, and tighten network_security_config.xml.',
      remediationEffort: 'quick_win',
      manuallyModified: false,
    });
  }

  if (hasTrustAllCerts) {
    const cwe = getVerifiedCwe('CWE-295');
    const cvss = calculateCvssV40Score({
      AV: 'A', AC: 'L', AT: 'N', PR: 'N', UI: 'N',
      VC: 'H', VI: 'H', VA: 'N', SC: 'N', SI: 'N', SA: 'N',
    });
    findings.push({
      title: `Validation TLS potentiellement contournée (TrustManager / HostnameVerifier permissif)`,
      titleEn: `Potentially bypassed TLS certificate validation`,
      affectedAsset: extractedPackageName ?? fileName,
      severity: cvss.severity,
      cvssVersion: '4.0',
      cvssVector: cvss.vector,
      cvssScore: cvss.score,
      confidence: 'probable',
      status: 'new',
      cweId: cwe.id,
      owaspCategory: 'M5:2024 Insecure Communication',
      masvsControl: 'MASVS-NETWORK-2',
      mitreAttackId: cwe.mitreAttack,
      capecId: cwe.capec,
      iso27001Controls: cwe.iso27001,
      pciDssControls: cwe.pciDss,
      artciRgpdNote: cwe.artciRgpd,
      technicalDescription:
        "Des symboles liés à une surcharge personnalisée de X509TrustManager ou ALLOW_ALL_HOSTNAME_VERIFIER ont été détectés dans le code DEX. Validation manuelle par décompilation complète (jadx) requise pour confirmer l'absence de contrôle de chaîne TLS.",
      technicalDescriptionEn:
        'Custom X509TrustManager or permissive hostname verifier symbols detected in DEX. Requires manual verification in jadx.',
      businessImpact: 'Risque d’attaque Man-in-the-Middle permettant le déchiffrement du trafic applicatif.',
      businessImpactEn: 'Susceptible to Man-in-the-Middle interception if certificates are not strictly verified.',
      reproductionSteps: [
        `Rechercher les implémentations X509TrustManager dans ${fileName}.`,
        'Vérifier si checkServerTrusted() valide effectivement la chaîne et le nom d’hôte.',
      ],
      evidenceSummary: 'Chaînes détectées : X509TrustManager / ALLOW_ALL_HOSTNAME_VERIFIER / TrustAllCerts (statut : Probable — validation humaine requise).',
      recommendation:
        'Supprimer toute implémentation TrustManager permissive et activer le Certificate Pinning via network_security_config.xml ou OkHttp CertificatePinner.',
      recommendationEn:
        'Remove permissive TrustManager implementations and enforce Certificate Pinning.',
      remediationEffort: 'short_term',
      manuallyModified: false,
    });
  }

  if (exportedComponents.size > 0) {
    const cwe = getVerifiedCwe('CWE-926');
    const cvss = calculateCvssV40Score({
      AV: 'L', AC: 'L', AT: 'N', PR: 'N', UI: 'N',
      VC: 'L', VI: 'L', VA: 'N', SC: 'N', SI: 'N', SA: 'N',
    });
    findings.push({
      title: `Composants Android exportés détectés (${exportedComponents.size}) — exposition IPC à vérifier`,
      titleEn: `Exported Android components detected (${exportedComponents.size})`,
      affectedAsset: extractedPackageName ?? fileName,
      severity: cvss.severity,
      cvssVersion: '4.0',
      cvssVector: cvss.vector,
      cvssScore: cvss.score,
      confidence: 'to_verify',
      status: 'new',
      cweId: cwe.id,
      owaspCategory: 'M8:2024 Security Misconfiguration',
      masvsControl: 'MASVS-PLATFORM-1',
      mitreAttackId: cwe.mitreAttack,
      capecId: cwe.capec,
      iso27001Controls: cwe.iso27001,
      pciDssControls: cwe.pciDss,
      artciRgpdNote: cwe.artciRgpd,
      technicalDescription:
        "Plusieurs composants applicatifs (Activity, Service, Receiver ou ContentProvider) sont déclarés comme exportés. Une vérification manuelle via adb / drozer est nécessaire pour confirmer s'ils traitent des Intents non filtrés.",
      technicalDescriptionEn:
        'Exported Android components found in manifest. Manual IPC testing required to verify intent validation.',
      businessImpact: 'Une application tierce malveillante installée sur le téléphone pourrait déclencher des écrans sensibles ou lire des données.',
      businessImpactEn: 'Malicious local apps could invoke sensitive activities or query unprotected ContentProviders.',
      reproductionSteps: [
        'Lister les composants exportés depuis AndroidManifest.xml.',
        'Tester l’invocation via adb shell am start / content query sur émulateur.',
      ],
      evidenceSummary: `Composants relevés : ${Array.from(exportedComponents).join(', ')} (À vérifier sur appareil/émulateur).`,
      recommendation:
        'Positionner android:exported="false" sur tout composant qui n’a pas besoin d’être appelé par une application externe, ou protéger l’accès par une permission de niveau signature.',
      recommendationEn:
        'Set android:exported="false" on internal components or restrict them with signature-level permissions.',
      remediationEffort: 'short_term',
      manuallyModified: false,
    });
  }

  if (hasJsEnabledWebView) {
    limitations.push('WebView avec JavaScript activé détecté : vérifier manuellement les interfaces JS exposées (MASVS-PLATFORM-2).');
  }
  if (hasWeakCrypto) {
    limitations.push('Références à MD5 ou AES/ECB détectées : vérifier le contexte d’utilisation dans jadx (MASVS-CRYPTO-1).');
  }
  if (!hasNetworkSecurityConfig) {
    limitations.push('Aucun fichier res/xml/network_security_config.xml détecté : vérifier l’implémentation du pinning côté code.');
  }

  return {
    fileName,
    sha256,
    fileSizeBytes: buffer.length,
    entriesCount: entries.length,
    manifestMode,
    extractedPackageName,
    extractedVersionName,
    permissions: Array.from(permissions),
    exportedComponents: Array.from(exportedComponents),
    deepLinks: Array.from(deepLinks),
    cleartextUrls: Array.from(cleartextUrls),
    hardcodedSecrets,
    findings,
    limitations,
  };
}

/**
 * Builds a real, valid ZIP-formatted sample APK buffer (for offline DIVA-style verification & demo)
 * containing an AndroidManifest.xml, network_security_config.xml, and simulated classes.dex strings.
 */
export function buildSampleVulnerableApkBuffer(): Buffer {
  const zip = new AdmZip();
  const manifestXml = `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
  package="ci.ivoirepay.mobile.sandbox"
  android:versionName="2.4.1-sandbox">
  <uses-permission android:name="android.permission.INTERNET" />
  <uses-permission android:name="android.permission.READ_CONTACTS" />
  <application
    android:label="IvoirePay Sandbox"
    android:debuggable="true"
    android:allowBackup="true"
    android:usesCleartextTraffic="true"
    android:networkSecurityConfig="@xml/network_security_config">
    <activity android:name=".ui.TransferConfirmActivity" android:exported="true">
      <intent-filter>
        <data android:scheme="ivoirepay" android:host="transfer" />
      </intent-filter>
    </activity>
    <provider android:name=".data.TransactionProvider" android:exported="true" />
  </application>
</manifest>`;

  const netConfig = `<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
  <base-config cleartextTrafficPermitted="true">
    <trust-anchors>
      <certificates src="system" />
      <certificates src="user" />
    </trust-anchors>
  </base-config>
</network-security-config>`;

  const dexStrings = [
    'Lci/ivoirepay/mobile/ApiClient;',
    'http://api-staging.ivoirepay-sandbox.local/v1/transfers',
    'api_key="UPK_SANDBOX_DEMO_KEY_99182736"',
    'setJavaScriptEnabled',
    'X509TrustManager',
  ].join('\0');

  zip.addFile('AndroidManifest.xml', Buffer.from(manifestXml, 'utf8'));
  zip.addFile('res/xml/network_security_config.xml', Buffer.from(netConfig, 'utf8'));
  zip.addFile('classes.dex', Buffer.from(dexStrings, 'utf8'));

  return zip.toBuffer();
}
