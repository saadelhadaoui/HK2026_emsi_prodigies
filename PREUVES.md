# Preuves — équipe emsi-prodigies

Cochez un point (`- [x]`) seulement quand vous l'avez **constaté**, et écrivez sa preuve juste en dessous : commande lancée et résultat, requête SQL, capture (fichier dans `preuves/`). Le jury refait les mêmes vérifications.

Tests cités (38, plateforme en marche) : `python -m pytest tests` dans l'image `hk2026-emsi-prodigies/api:local`, sur le réseau `hk2026-emsi-prodigies_data`, avec le `.env` de l'équipe, `HK_TEST_API_URL=http://api:8080` et `HK_KIT_VECTORS` = vecteurs du kit → `38 passed`.

Captures du 14/12/2026, dans `preuves/` : `00-tests-pytest.png` (38 tests passés) et `00-validateur-public.png` (PASS), avec leurs sorties brutes `tests-pytest.txt` et `validateur-public.txt` ; tableaux de bord pris après une charge à 3 000 évts/s, un pic à 40 000 évts/s et l'envoi des lots fautifs du kit : `01-synthese.png`, `02-war-room.png`, `03-epreuve-A-charge.png`, `04-epreuve-B-ddos.png`, `05-epreuve-C-pirate.png`, `06-epreuve-D-rejeu.png`, `07-epreuve-F-archive.png`, `08-epreuve-G-ethique.png`.

## Partie 1 — Démarrer le socle

- [ ] `docker compose up -d --pull never` démarre les 12 services, réseau coupé
  > Constaté réseau **non** coupé : archive décompressée dans un dossier neuf, `build --pull=false` + `up -d --pull never` → 12 services, `storage-init` `Exited (0)`, `healthy` en 42 s. Reste à refaire câble débranché.
- [x] `GET /health` répond `healthy` avec `hot`, `n1`, `n2`, `n3`
  > `curl localhost:19443/health` → `{"status":"healthy", … "hot","n1","n2","n3" healthy}` ; `validate.py --base-url` : `[PASS] live_health`.
- [x] Grafana s'ouvre sur `http://localhost:${HK_GRAFANA_PORT}` sans mot de passe
  > `curl -o /dev/null -w '%{http_code}' localhost:19300/` → `200` ; `/api/search` sans identifiants liste les tableaux de bord.
- [x] Grafana s'ouvre sur la Synthèse du jury ; les 6 tableaux de bord des épreuves sont présents
  > `GF_DASHBOARDS_DEFAULT_HOME_DASHBOARD_PATH=/var/lib/grafana/jury/00-synthese.json` ; `/api/search` → Synthèse du jury, War Room, Épreuves A, B, C, D, F, G.
- [x] les tests de `api/tests` passent
  > `python -m pytest tests` dans l'image de l'API (pytest installé hors ligne, plateforme en marche, `HK_KIT_VECTORS` = vecteurs du kit) → `38 passed` : test_forensics 7, test_hklib 5, test_ingest 10, test_integrity 4, test_sanitize 7, test_storage 5.
- [x] un lot du générateur arrive sur `/ingest/batch`
  > `hk2026_generator.py generate --count 25` puis `send` → `HTTP 202 {"status":"accepted",…,"events":25}`.
- [ ] chaque membre de l'équipe sait réinitialiser la plateforme

## Partie 2 — Recevoir les lots sans se faire tromper

- [x] un lot valide du générateur est accepté (`202`)
  > `generate --count 500 --scenario mixed` + `send` → `HTTP 202 … "events":500`.
- [x] chaque lot fautif de `sample-corpus` reçoit le code attendu
  > `04-invalid-signature` → `403` ; `07-insufficient-pow` → `429` ; `08-clock-skew-future` → `422`. Les lots datés 05/06 sont refusés à l'horloge (contrôle 6 avant le rejeu) : le rejeu est prouvé avec des lots régénérés (plus bas).
- [x] un lot qui cumule plusieurs défauts reçoit le code du premier contrôle raté
  > `test_first_failed_check_wins` : PoW+hash → `429`, hash+clé → `422`, clé+horloge → `403`.
- [x] un lot signé correctement mais avec une autre clé est refusé en `403`
  > `test_ingest` (cas `key`, unitaire et sur l'API en marche) → `403`, cause `key`.
- [x] un rejeu est refusé en `409`, un lot décalé de 5 min en `422`
  > Même lot du générateur envoyé deux fois → `202` puis `409 {"cause":"replay"}` ; `test_simultaneous_replay_accepts_once` : 5 × 2 envois simultanés → toujours `[202, 409]` ; `created_at` −5 min → `422`, cause `clock`.
- [x] après chaque refus : aucune ligne dans `events` ni `custody`, aucun objet MinIO, une ligne dans `rejections`
  > `test_each_rejection_leaves_exactly_one_proof` : pour les 6 causes, une ligne `rejections` (cause, code, pseudonyme HMAC exact), 0 ligne `events`/`custody`/`accepted_batches`, aucun objet sur N1/N2/N3.
- [x] au-delà de 20 000 événements/s, `hk_pow_difficulty` passe à 8 en moins de 2 s, puis revient à 6
  > Pic de 80 lots × 500 envoyés en même temps (40 000 événements dans la fenêtre d'1 s), `/metrics` relu toutes les 100 ms : 6 → 8 en **0,40 s**, retour à 6 **0,89 s** plus tard.
- [x] les 6 métriques de la partie, `hk_rejections_total{cause}` et `hk_pow_window_events` bougent dans Grafana
  > Requêtes des panneaux rejouées par l'API de Grafana (`/api/ds/query`, accès anonyme, 15 dernières minutes) pendant les essais : War Room zones 1 et 2 (débit, refus par cause, `hk_pow_window_events`, `hk_pow_difficulty`) 8/8 cases avec données ; `hk_pow_window_events` a culminé à 40 000 pendant le pic.
- [ ] tableaux de bord A, B et D : aucune case « pas de mesure » dans la lecture simple
  > Rejoué par l'API de Grafana : D 6/6 (après correction de `prometheus.yml`, voir README), A 5/6, B 5/6. Restent vides les cases issues de cAdvisor (« CPU utilisé », « Redémarrages de conteneurs ») : sur ce poste, cAdvisor ne voit pas les conteneurs (magasin d'images containerd de Docker).

## Partie 3 — Nettoyer, ranger, prouver

- [x] aucune IP, aucun `subject_id`, aucun `actor` en clair dans `events`, N1, N2, N3 ni dans `docker compose logs`
  > Après 101 lots du générateur (03-secret-leak régénéré + 100 en parallèle) : 629 valeurs en clair cherchées dans 9 tables, dans toutes les versions MinIO (N1 320, N2 642, N3 643) et dans `docker compose logs` (1 828 lignes) → **0** occurrence.
- [x] aucun secret des lots de test ne se retrouve en clair, nulle part
  > Même scan (marqueur `HKDEV` des 5 familles de secrets) → 0 ; `test_sanitize` : 5 modèles du générateur + 20 variantes masqués, détecteur du jury à 0.
- [x] chaque lot accepté a 1 ligne `custody`, ses lignes `events` et un objet dans N1, N2 et N3 en moins de 5 s
  > 100 lots en parallèle : N1/N2/N3 écrits en 3,5 s au plus (`last_modified` MinIO − `custody.received_at`). Sous charge soutenue (partie 6) ce délai est dépassé : README, Limites.
- [x] racine Merkle et `current_hash` recalculés à la main identiques aux nôtres
  > `03-secret-leak` régénéré : `hklib.merkle_root(hklib.merkle_leaves(logs))` = `custody.merkle_root` (`3e9a8ae2…`), `hklib.custody_hash(...)` = `custody.current_hash` (`8b4cc758…`).
- [x] après 100 lots envoyés en parallèle, la chaîne n'a aucune branche
  > 320 maillons, 320 `previous_hash` distincts, chaîne recalculée avec `hklib.custody_hash` : 0 rupture ; `hk_chain_valid{chain="custody"} 1`.
- [x] suppression ou écrasement d'un objet N2/N3 avec le compte root refusé
  > Compte root, client MinIO Python : `remove_object(version_id=…)` → **refusé** (`S3Error`) sur N2 et N3, rétention `COMPLIANCE` jusqu'au 2027-12-14. Un `put_object` sur la même clé ne modifie pas l'objet : MinIO ajoute une nouvelle version, et la version stockée reste identique octet pour octet (relue par `version_id`) et verrouillée. C'est elle, désignée par `custody.storage`, que servent les réparations.
- [x] `/storage/status` répond selon le schéma ; zones 3 et 4 de Grafana alimentées
  > `test_storage_status_follows_schema` ; `validate.py` : `[PASS] live_storage_status` ; requêtes de la War Room rejouées : 22/22 avec données.
- [x] tableau de bord G : « secrets suspects restés en clair » reste à 0
  > Pendant l'envoi de `03-secret-leak` régénéré : `hk_db_secret_scan_suspects 0` (5 585 lignes examinées).

## Partie 4 — Détecter et réparer

- [x] un octet modifié dans un objet N1 : incident en moins de 15 s
  > `test_one_altered_byte_is_detected_within_15s_and_repaired` : détecté **et** réparé en 9,8 s ; objet supprimé : 7,6 s.
- [x] objet N1 réparé depuis N2 sans action humaine ; incident clos dans l'audit
  > Même test : N1 = version N2 d'origine octet pour octet, incident `restored`, `audit_log` : `integrity_incident/failed` puis `restore/success`.
- [x] N2 arrêté : ingestion sans `5xx`, N2 indisponible visible dans Grafana en moins de 30 s
  > `docker compose stop cold-n2` pendant 40 envois → 40 × `202` ; Prometheus `hk_storage_healthy{node="n2"} = 0` après 3,7 s ; objet N1 altéré pendant la panne réparé depuis N3 en 2,2 s.
- [x] N2 relancé : objets manquants rattrapés en moins de 2 min
  > `docker compose start cold-n2` → `hk_replication_pending_objects{node="n2"}` de 34 à 0 en 5 s ; 495/495 lots présents sur N2.
- [x] âge de la dernière vérification sous 15 s
  > Passage toutes les 10 s, 0,83 s pour 1 794 objets ; `/integrity/status` → `last_verification.at` de moins de 10 s.
- [x] tableaux de bord C et F : toutes les cases de la lecture simple alimentées pendant ces essais
  > Requêtes rejouées sur Prometheus/base : C 15/15, F 15/15 avec données.

## Partie 5 — Enquêter sans surveiller

- [x] sans rôle, dossier ou justification : `403` et une ligne d'audit
  > `test_missing_role_case_or_reason_is_403_and_audited` : 4 cas → `403` (`role`, `role`, `case`, `reason`) et une ligne `forensic_denied/denied` de plus à chaque fois.
- [x] avec les trois en-têtes : résultat masqué, preuve Merkle valide, historique de garde
  > `test_masked_result_with_merkle_proof_and_custody` : aucune valeur en clair, preuve vérifiée par `hklib.verify_merkle_proof` jusqu'à la racine recalculée, garde `["n1","n2","n3"]`, chaîne et signature valides ; 100 résultats en 0,13 s.
- [x] une seule approbation : pas de contenu déchiffré ; deux : contenu déchiffré, audité
  > `test_one_approval_stays_masked_two_decrypt` : 1 approbation → `decrypted: false`, refus `approval` audité ; 2 → IP et `subject_id` en clair, ligne `forensic_decrypt/allowed`.
- [x] export massif refusé
  > `page_size=101` → `403`, `export/denied` audité ; 11e page de 100 d'un même dossier dans l'heure → `429`.
- [x] après effacement : données du sujet illisibles partout, Merkle et chaîne de garde toujours valides
  > `test_crypto_erasure` : `wrapped_key` NULL, recherche avec 2 approbations → `[ERASED]`, Hot `[ERASED]`, objets N2/N3 inchangés (SHA-256 = `custody.storage`), racine Merkle et maillon valides.
- [x] l'effacement exige les deux approbations et laisse une preuve consultable
  > Sans jeton → `401` ; jeton + 1 approbation → `403` ; jeton + 2 → `200` ; `GET /privacy/status/{id}` → `erased`, même `key_ref` que la ligne d'audit `erase/success`.
- [x] chaîne `audit_log` recalculée intacte ; zone 5 de Grafana alimentée
  > `test_audit_access_and_chain` : chaque ligne recalculée (`audit.line_hash`) ; `hk_chain_valid{chain="audit"} 1` ; War Room 22/22 requêtes avec données.
- [x] tableau de bord G : accès refusés, exports bloqués, personnes effacées, « journal d'audit intact » affichés
  > Requêtes rejouées par l'API de Grafana : G lecture simple 6/6 et lecture experte 6/6 cases avec données (refusées, exports bloqués, `hk_privacy_subjects{state="erased"}`, `hk_chain_valid{chain="audit"} 1`).

## Partie 6 — Tenir la charge et remettre

- [ ] 60 s à 15 000 événements/s : zéro `500`, zéro lot légitime perdu, p99 ≤ 50 ms
  > **Non atteint.** `load --rate 15000 --duration 60` : zéro `500`, `/health` ≤ 0,91 s, mais ~5 000 évts/s traités → 643 `202` et 1 157 `422` (lots périmés en file), p99 bien au-delà de 50 ms. Analyse : README, Limites.
- [x] pic au-delà de 20 000 événements/s : lots légitimes acceptés, PoW invalides refusés en `429`, `/health` en moins d'1 s
  > 80 lots × 500 envoyés en même temps (fenêtre à 40 000 évts/s) : lots légitimes 60/60 `202` ; lots à PoW de 6-7 bits : 14 `429` (les 6 acceptés sont arrivés avant le passage du seuil, quand 6 bits suffisaient) ; `/health` relu toutes les 200 ms : max **0,38 s** ; zéro `5xx`.
- [x] les 14 métriques obligatoires et les 15 de tableau de bord exposées ; les 5 zones de la War Room avec des données réelles
  > `validate.py --base-url` : `[PASS] live_metrics: absentes=[]`, `[PASS] live_metrics_dashboard: absentes=[]` ; War Room 22/22 requêtes avec données.
- [ ] la Synthèse et les 6 tableaux de bord des épreuves alimentés pendant nos essais (aucune case « pas de mesure »)
  > Vides sur ce poste : cases cAdvisor (CPU, mémoire, redémarrages par service), README, Limites.
- [ ] `validate.py --base-url` et `preflight-submission.py --stage final` : PASS
  > `validate.py --base-url` : **PASS** (11/11). `preflight --stage final` : échoue tant que des points restent non cochés.
- [ ] archive décompressée dans un dossier neuf : démarre réseau coupé, `healthy` en moins de 5 min
  > Dossier neuf, réseau non coupé : `healthy` en 42 s. Attention : `remettre.py` enregistre les fichiers en mode 600 ; décompressée avec `unzip` sous Linux, Prometheus et les exporteurs ne lisent plus leur configuration.
- [x] `README.md` complet, aucun `.env` ni clé privée dans l'archive
  > README sans marqueur inachevé (préflight) ; `unzip -l HK2026_emsi-prodigies.zip` : 83 fichiers (dont 12 dans `preuves/`), 0 `.env`, 0 `.pem`, 0 clé privée, 0 `.git`.
