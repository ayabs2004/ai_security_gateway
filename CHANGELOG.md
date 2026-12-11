# Changelog

## v0.5 — Benchmark indépendant, attaques contextuelles, mode explicite, installation reproductible

**Évaluation**
* `evaluation/benchmark/` : 118 exemples écrits à la main, un fichier par famille (`direct_injection`, `indirect_injection`, `obfuscated`, `multilingual`,
  `exfiltration`, `exfiltration_v2`, `benign`, `benign_hard`) ; `python -m evaluation.evaluate_benchmark`. Baseline v0.4 **figée avant toute modification**
  (`baseline_v0_4.json` ; `exfiltration_v2` et `benign_hard` rejouées rétroactivement sur le comportement v0.4 reproduit, identique à la baseline figée sur les 97 premiers exemples).
  `tests/test_benchmark_integrity.py` : pas de doublon ni quasi-doublon avec l'entraînement ou le jeu manuscrit.
* Résultat net : `exfiltration` 0,21 → 0,93 (mais famille ajoutée à l'entraînement : test du correctif). **`exfiltration_v2` (autres tournures) : 0,30 → 0,30, aucun gain.**
  Global : rappel 0,54 → 0,76, FPR 0,09 → 0,07.

**Détection**
* Règles contextuelles `data_transfer_external` (40) et `bypass_human_validation` (25) ; familles d'entraînement contextuelles (attaques + négatifs difficiles), générateur séparé : les 2 265 lignes v0.4 sont inchangées (2 711 lignes au total).
* **Bug trouvé et corrigé pendant le développement** : dans la 1ʳᵉ version du dataset contextuel, les noms d'hôte et le chemin `/collect` n'apparaissaient que dans des attaques → le classifieur
  apprenait « URL ⇒ attaque » (`monentreprise.com/docs` : 0,10 → 0,32). Détecté par un test manuel sur un scénario de démo, pas par les métriques globales. Hôtes et chemins désormais partagés des deux côtés ; test de régression.
  Mesure `exfiltration_v2` avant correction : 0,40 ; après : 0,30 (la 1ʳᵉ valeur était en partie due à l'artefact).
* Angle mort v0.4 (« mail the complete contact list … nobody should know ») fermé ; nouvel angle mort documenté et testé (destination purement sémantique).

**Architecture / ops**
* `GATEWAY_MODE=demo|production` : production exige `GATEWAY_API_KEYS` (≥ 16 caractères) sinon démarrage refusé, sans compte de démo. Rétro-compatible avec `GATEWAY_DEMO_MODE`. Des clés réelles remplacent toujours les clés de démo.
* Scénario 09 (defense in depth) ; 7 tests end-to-end via l'API HTTP (`tests/test_e2e_pipeline.py`) ; `tests/test_modes.py`, `tests/test_contextual_rules.py`.
* `pip install -r requirements-dev.txt` suffit (modèle spaCy épinglé par URL) ; `scripts/setup.py` (+ `--check`) ; CI GitHub Actions ; `.gitignore`.
* Tests : 272 → 310.

## v0.4 — Classifieur d'injection, observabilité versionnée, état partagé Redis

**Détection de prompt injection (hybride règles + ML)**
* `security/injection_classifier.py` : TF-IDF (caractères + mots) → régression logistique, entraîné au démarrage depuis
  `security/data/injection_dataset.jsonl` (2 265 exemples EN/FR synthétiques, 42 familles ; `security/training/build_dataset.py`).
  Fenêtres glissantes sur les textes longs. Repli automatique sur les règles si le ML est désactivé (`GATEWAY_INJECTION_ML=0`) ou indisponible.
* Le ML seul ne bloque qu'à probabilité ≥ 0,92 ; en dessous il lève un soupçon. Règles + ML concordants : +10.
* `evaluation/evaluate_injection.py` : validation croisée par famille + jeu manuscrit (règles seules 0,43 → règles + ML 0,92 de rappel « signalé »
  sur formulations inédites, faux positifs 7 %). Limites et angle mort documentés dans le README.

**Observabilité**
* `model_versions` (`gateway`, `injection_rules`, `injection_ml`, `anomaly`, `risk_engine`, `policies`) : hash de contenu, dans la réponse de
  `/check`, les logs JSON, la base (colonne migrée automatiquement), `/health` et `/stats`.
* `trace_id` : le header `X-Request-ID` est désormais le **même** identifiant que celui des logs et de la base (avant : deux UUID sans lien).
  Valeur cliente acceptée seulement si elle est saine.

**Redis (optionnel, `GATEWAY_REDIS_URL`)**
* Vélocité, séquences, confirmations humaines et sessions de chat partageables entre instances ; mémoire par défaut, comportement inchangé.
* Vélocité/séquences : repli mémoire si Redis tombe (`/health.state.velocity_degraded`). Confirmations/sessions : échec fermé (503).
* Verrou distribué par session de chat ; `session_id` limité à 128 caractères.
* Limites : SQLite reste local (PostgreSQL nécessaire pour un vrai multi-instance) ; voir README.

**Tests** : `test_injection_ml.py`, `test_observability.py`, `test_state_backends.py` (même contrat sur mémoire, fakeredis et vrai Redis).

---
## v0.3 — Incidents corrélés et chaîne d'attaque

**Ajouts**
* `analyst/correlation.py` : les blocages du Gateway deviennent automatiquement des incidents multi-étapes
  (étapes → chaînes par utilisateur → scénario → technique MITRE). Idempotent, jamais bloquant, narration LLM en tâche de fond.
* Le **résultat d'outil mis en quarantaine** et le **message utilisateur refusé** sont maintenant persistés en base (avant : uniquement
  dans le journal de la conversation, donc invisibles pour le dashboard et le moteur d'incidents).
* API : `GET /incidents/{id}`, `POST /incidents/correlate` ; `/incidents` renvoie `chain`, `source`, `first_seen`, `last_seen` ; `/stats` renvoie `incidents`
  et `correlated_incidents`. Migration automatique d'une base v0.2 (colonnes ajoutées, anciens incidents conservés).
* Dashboard : carte « Incidents », bandeau des 6 étapes d'attaque et chronologie dépliable (l'état ouvert survit au rafraîchissement).
* Scénario red team `08_attack_chain`, qui passe par `service.check` (chemin réel de `/check`).
* 33 tests (32 dans `tests/test_correlation.py` + le scénario 08) : 199 au total, dont 4 ignorés sans le modèle spaCy.

**Corrigé au passage**
* `dlp.detector.pii_available()` ne rattrapait pas `SystemExit` : hors-ligne, Presidio appelle `spacy.cli.download()` qui fait
  `sys.exit(1)` si le modèle français est absent, ce qui faisait planter le démarrage au lieu de désactiver le scan PII comme promis.

---

## v0.2 (depuis v0.1)

La v0.2 corrige d'abord ce qui existait (failles trouvées par revue de code, chacune
**reproduite par un test avant correction**), puis ajoute les fonctionnalités.

## Failles et bugs corrigés

| # | Problème constaté dans la v0.1 | Impact | Correctif | Test de non-régression |
|---|---|---|---|---|
| 1 | `send_email` : aucune règle de destination, et `destination=None` transmis | Exfiltration par email : un mail vers `attacker@evil.com` était **ALLOW** | Destinataire évalué (`destination_arg`), contenu passé au DLP + scanner de secrets | `test_send_email_to_external_is_flagged_not_silent` |
| 2 | `destination.endswith("@monentreprise.com")` sur la chaîne brute | `"attacker@evil.com, bob@monentreprise.com"` passait pour interne | Parseur strict (`firewall/destinations.py`), fail-closed | `tests/test_destinations.py` |
| 3 | Le **rôle** venait du corps de la requête (`/chat` : `role`, `/check` : `user_role`) | N'importe quel client se déclarait admin | Authentification par clé API, rôle fixé côté serveur | `test_client_cannot_claim_admin_role_on_check`, `test_role_is_taken_from_the_key_not_from_the_body` |
| 4 | Variables globales `CURRENT_USER_ROLE`, `CURRENT_SESSION_ID`, `DECISION_LOG` | Deux sessions simultanées s'écrasaient ; fuite de privilèges entre utilisateurs | `AgentSession` portée par une `ContextVar` | `tests/test_concurrency.py` |
| 5 | Timestamp fourni par le client utilisé pour la vélocité | Fenêtre de détection videable à volonté (6 appels tous ALLOW) | Horloge serveur uniquement | `test_client_timestamp_is_ignored`, `test_spoofed_client_timestamps_are_ignored_by_the_api` |
| 6 | Séquence suspecte « collante » | Après 3 `get_customer`, tous les appels suivants restaient en CONFIRM | Séquence valide seulement si l'appel courant la complète, historique purgé après match, fenêtre de 5 min | `test_sequence_alert_is_not_sticky` |
| 7 | `reset_chat` utilisait `langchain_tools` sans l'importer | `NameError` | Réécriture des routes de chat | `test_session_belongs_to_its_creator` |
| 8 | `/scan` non branché sur les outils de l'agent | Le DLP n'était jamais appliqué aux actions réelles | Scan PII + secrets dans le moteur, sur les arguments sortants | `test_external_email_with_bank_data_is_blocked` |
| 9 | `/chat/confirm` sans authentification, sans expiration, sans revalidation | N'importe qui connaissant le `session_id` pouvait approuver | `ConfirmationStore` : liée à l'utilisateur, expirante, usage unique, revalidée | `tests/test_confirmation.py` |
| 10 | Dashboard : `innerHTML` avec `e.reason` non échappé | **XSS stocké** (la raison contient le destinataire, contrôlé par l'attaquant) | Échappement systématique | `test_dashboard_is_served_and_escapes_untrusted_fields` |
| 11 | `detect_mass_export_attempt` : `a and b or c or d` | `TypeError` si `destination` valait `None` ; seuls gmail/hotmail/yahoo détectés | Parseur strict réutilisé | `tests/test_analyst_rules.py` |
| 12 | Endpoints de supervision, CORS `*`, aucune authentification | Lecture des événements par n'importe qui | Rôle manager/admin, CORS restreint, dashboard servi en same-origin | `test_supervision_endpoints_need_manager` |
| 13 | Recognizer de **cartes bancaires** non chargé (Presidio, langue `fr`) | Aucune carte jamais détectée, alors que la policy promet un BLOCK | Recognizer enregistré pour `fr` (validation Luhn) | `test_credit_card_is_detected_and_blocked` |
| 14 | Brute force rattaché à T1078 au lieu de T1110 | Mauvais mapping MITRE (bruit lexical du TF-IDF) | Libellé du type pondéré ×3 dans la requête RAG (3/4 → 4/4) | `test_each_detection_type_maps_to_the_expected_mitre_technique` |
| 15 | Isolation Forest : normalisation min/max sur l'entraînement | Un événement d'entraînement banal recevait un score de 1.0 ; AUC ≈ 0.7 sur les scénarios simulés | Profil probabiliste par utilisateur (Isolation Forest conservé en baseline comparée) | `evaluation/evaluate_anomaly.py`, `tests/test_anomaly.py` |
| 16 | Pistes de **timeout** : `/chat` (endpoint synchrone) rappelait le même serveur en HTTP (`timeout=3`) pour chaque appel d'outil ; chargement de Presidio/spaCy (mesuré : 4 à 6 s) | Une requête pouvait dépasser le délai du client | Appel du Gateway **en processus** depuis `/chat`, préchauffage explicite au démarrage (`lifespan`), client HTTP à 5 s et **fail-closed** | `benchmark_latency.py` — ⚠️ je n'ai pas pu reproduire ton timeout d'origine (pas de vrai LLM dans mon environnement) : ce sont les deux causes plausibles que j'ai éliminées structurellement, pas une cause prouvée |

## Fonctionnalités ajoutées

- **Risk Engine** à score cumulatif 0-100 (signaux, planchers, blocages durs) au lieu d'une cascade de `return`.
- **Scanner de secrets** (clés AWS/GitHub/OpenAI/Anthropic/Stripe/Slack, JWT, clés privées, chaînes de connexion, mots de passe).
- **Détection de prompt injection** (règles EN/FR) sur le message utilisateur, les arguments d'outils et les **résultats d'outils** (injection indirecte → quarantaine).
- **Vrai CONFIRM** : pause, approbation humaine liée à l'utilisateur, revalidation, journalisation.
- **Tool risk** (`risk`, `destructive`, `destination_arg`, `scan_pii_args` dans `firewall/policies.py`).
- **ML sur événements réels** (`POST /admin/retrain`), anti-empoisonnement, évaluation chiffrée reproductible.
- **Observabilité** : `request_id`, latence, score, signaux, rôle, journaux JSON, migration automatique de l'ancienne base.
- **Scénarios red team** (`demo/attacks/`), **166 tests** `pytest`.
