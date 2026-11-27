# DECISIONS.md — Architecture & Arbitrages uProtek Offensive (V1)

Ce document consigne les décisions d'architecture, les compléments métier ajoutés au cahier des charges, les limites réalistes de l'environnement d'exécution et les contournements honnêtes implémentés dans la V1.

---

## 1. Ce que nous gardons (socle V1)

- **Cloisonnement strict par espace client** : chaque entreprise cliente possède un espace étanche (actifs web/mobile, autorisations, missions, constats, preuves, rapports versionnés, coffre de secrets). L'accès est filtré côté serveur par affectation nominative et rôle (`lead`, `pentester`, `reviewer`). Les données sensibles (coffre, documents d'autorisation, preuves) sont chiffrées au repos via AES-256-GCM avec dérivation de clé propre à chaque espace client.
- **Garde-fous légaux non négociables** :
  - Verrouillage dur de tout module offensif tant que le formulaire d'autorisation complet (identité client, attestation signée, scope explicite, exclusions, fenêtre temporelle valide, contact d'urgence, document d'autorisation joint) n'est pas validé.
  - **Moteur de scope indépendant** filtrant toute requête sortante (protocole HTTP/HTTPS, liste blanche des domaines/IP, exclusions prioritaires, détection des tiers hors scope, protection SSRF anti-IP privées/métadonnées cloud après résolution DNS).
  - **Bouton d'arrêt d'urgence** permanent coupant immédiatement les exécutions côté serveur via `AbortController` et journalisant l'événement.
  - **Journal d'audit chaîné (SHA-256)** horodaté et vérifiable en intégrité.
- **Méthodologie uProtek intégrée** : playbooks vivants (Web WSTG, API Top 10, Mobile Android MASVS v2, Mobile iOS MASVS v2) calculant la couverture réelle des tests effectués, plus relecture croisée obligatoire avant publication finale (filigrane `BROUILLON` tant que la relecture n'est pas signée).
- **Gestion rigoureuse des constats & conformité** : calcul déterministe CVSS v4.0 / v3.1, référentiel local vérifié (CWE, OWASP, MASVS v2, ISO/IEC 27001:2022, PCI DSS v4.0, ARTCI / RGPD), niveau de confiance explicite (`Confirmé`, `Probable`, `À vérifier`), et exports **PDF, DOCX, HTML, JSON, SARIF**.

---

## 2. Ce que nous ajoutons (expertise pentest terrain)

1. **Chaînage cryptographique SHA-256 du journal d'audit** : en cas de litige juridique avec un client, un log texte simple est contestable ; lier chaque entrée au hash de la précédente garantit la détection de toute altération.
2. **Détecteur de dégradation cible & coupe-circuit automatique** : suivi de la latence moyenne et des codes `5xx` consécutifs pendant les tests HTTP, mettant automatiquement la mission en pause avant d'impacter la disponibilité client.
3. **Mode Copilote HTTP avec Diff de réponses** : permet au pentester de rejouer/muter une requête (changement d'en-tête `Authorization` ou de paramètre ID pour tester les IDOR/BOLA) et de comparer côte à côte les deux réponses pour joindre une preuve irréfutable.
4. **Cible d'entraînement sandbox isolée (`/sandbox/vuln-app`)** : activable uniquement sur consentement explicite dans le formulaire d'autorisation pour faire des démonstrations et valider la chaîne complète sans exposer d'infrastructure externe.
5. **Relecture croisée bloquante avant export final** : un rapport créé par un testeur ne peut pas être déverrouillé sans filigrane `BROUILLON` par le même auteur ; un second membre habilité doit enregistrer son approbation.
6. **Générateur de preuve minimale et masquage de secrets (PII/tokens)** : aide le testeur à caviarder automatiquement les jetons ou données personnelles dans les captures avant publication client.

---

## 3. Ce qui est irréaliste dans le conteneur AI Studio & contournements honnêtes

| Capacité demandée | Réalité technique dans le conteneur | Contournement honnête dans la V1 |
| :--- | :--- | :--- |
| Exécution locale de binaires Kali (`nmap`, `nuclei`, `sqlmap`, `ffuf`, `testssl.sh`, `OWASP ZAP`) | Ces outils système lourds ne sont pas installés dans le conteneur Node.js et ne doivent pas être simulés. | **Moteur Web Node.js réel** pour les contrôles faisables nativement (résolution DNS, handshake TLS/certificats, audit des en-têtes de sécurité/CORS/CSP/cookies, extraction de routes/secrets JS, tests HTTP contrôlés via Copilote) + **Connecteurs Worker externes** clairement marqués `Worker externe requis` avec contrat JSON prêt pour Cloud Run Jobs. Aucun faux résultat n'est jamais inventé. |
| Émulateur Android / instrumentation dynamique `Frida` & `mitmproxy` | Nécessite un noyau KVM / émulateur Android et des privilèges système absents d'un conteneur web standard. | **Analyseur statique APK réel en Node.js** (`adm-zip` + décodeur binaire AXML `AndroidManifest.xml` + scan des chaînes DEX/ressources/`network_security_config.xml`) mappé sur OWASP MASVS v2. Les contrôles dynamiques restent clairement identifiés comme nécessitant le worker Sandbox Mobile. |
| Téléchargement direct Google Play / App Store | Protégé par authentification store et DRM côté client. | Import direct de fichiers `.apk` / `.zip` réel côté serveur, avec champ de lien store pour documentation d'actif et bascule explicite vers l'import manuel. |
| Base SQL externe multi-serveurs / KMS matériel | Environnement mono-instance sans KMS cloud raccordé par défaut. | Persistance serveur locale isolée par client (`data/uprotek-db.json`) avec chiffrement AES-256-GCM par espace client via `crypto` natif Node.js et variables d'environnement prêtes pour déploiement souverain uProtek. |

---

## 4. Choix visuel et ergonomique

- **Palette** : thème sombre anthracite par défaut (`#0B0E14` / `#121721` / `#181F2C`) avec thème clair complet commutable. Accent unique **Cyan précision (`#0EA5E9`)** pour les actions et sélections, réservant le **Rouge (`#DC2626`)** exclusivement à l'arrêt d'urgence et à la sévérité Critique afin d'éviter toute ambiguïté visuelle.
- **Typographie** : `Plus Jakarta Sans` pour la structure, `DM Sans` pour la lecture dense, `JetBrains Mono` en chiffres tabulaires (`tabular-nums`) pour les charges HTTP, vecteurs CVSS, CWE et journaux d'audit.
