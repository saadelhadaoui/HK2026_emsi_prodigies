# Équipe emsi-prodigies — Chronique de confiance

**Des logs de sécurité inaltérables — et pourtant effaçables.** Ingestion signée et protégée par preuve de travail, chaîne de garde Merkle, archives WORM répliquées sur trois nœuds qui se réparent seules, enquête sous double approbation et crypto-effacement. Hors ligne, dans 4 vCPU et 6 Gio.

![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![TimescaleDB](https://img.shields.io/badge/TimescaleDB-PostgreSQL_16-336791?logo=postgresql&logoColor=white)
![MinIO](https://img.shields.io/badge/MinIO-WORM_×_3-C72E49?logo=minio&logoColor=white)
![Prometheus](https://img.shields.io/badge/Prometheus-E6522C?logo=prometheus&logoColor=white)
![Grafana](https://img.shields.io/badge/Grafana-12-F46800?logo=grafana&logoColor=white)
![Docker](https://img.shields.io/badge/Docker_Compose-hors_ligne-2496ED?logo=docker&logoColor=white)

<p align="center">
  <a href="docs/grafana/01-war-room.png"><img src="docs/grafana/01-war-room.png" alt="War Room Grafana : performance, preuve de travail, intégrité, réplication, accès forensiques" width="100%"></a>
  <br><sub><b>War Room</b> — les 5 zones en direct : débit et latence, preuve de travail (6 → 8 bits pendant la rafale), intégrité et chaîne de garde, réplication N1/N2/N3, accès forensiques et audit.</sub>
</p>

## Démarrer, arrêter, repartir de zéro

```bash
docker compose build --pull=false
docker compose up -d --pull never      # API : http://localhost:19443  ·  Grafana : http://localhost:19300 (Synthèse du jury)
docker compose down                    # arrêter (les données restent)
docker compose down -v                 # tout effacer
```

Aucune autre commande : les migrations `db/migrations/00*.sql` s'appliquent seules au premier démarrage, `storage-init` prépare les trois MinIO, l'API lance ses tâches de fond. Les montages de fichiers portent l'option `z` : sur un hôte SELinux (Fedora, RHEL), Docker les rend lisibles par les conteneurs sans intervention.

Tests (dans l'image de l'API, avec la plateforme en marche) :

```bash
docker run --rm --network hk2026-emsi-prodigies_data --env-file .env -e HK_TEST_API_URL=http://api:8080 \
  -v "$PWD/api:/srv/api:ro,z" -w /srv/api hk2026-emsi-prodigies/api:local \
  python -m unittest discover -s tests -p "test_[aifs]*.py"
```

## Tableaux de bord Grafana

Captures du 14/12/2026, fenêtre 20:33 → 20:42 UTC, sur notre poste : lots fautifs du kit, inondation d'environ 32 000 évts/s, rafale de 80 lots (difficulté PoW 6 → 8 bits), suite de tests (octets altérés, accès forensiques, effacement), N2 arrêtée 25 s, puis charge régulière à 2 500 évts/s. Cliquer sur une image l'ouvre en taille réelle.

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/grafana/02-synthese.png"><img src="docs/grafana/02-synthese.png" alt="Synthèse du jury"></a>
      <br><b>Synthèse du jury</b> — API joignable, 3 archives sur 3, chaînes de preuve intactes, 0 incident non réparé, 0 secret en clair.
    </td>
    <td width="50%" valign="top">
      <a href="docs/grafana/03-epreuve-a-charge.png"><img src="docs/grafana/03-epreuve-a-charge.png" alt="Épreuve A — Charge normale"></a>
      <br><b>A · Charge normale</b> — débit soutenu, zéro erreur 5xx ; le p99 dépasse encore l'objectif de 50 ms (voir Limites connues).
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/grafana/04-epreuve-b-ddos.png"><img src="docs/grafana/04-epreuve-b-ddos.png" alt="Épreuve B — Mur DDoS"></a>
      <br><b>B · Mur DDoS</b> — l'API reste debout pendant l'inondation, 88 lots sans preuve de travail suffisante refusés en 429, difficulté relevée à 8 bits.
    </td>
    <td width="50%" valign="top">
      <a href="docs/grafana/05-epreuve-c-pirate.png"><img src="docs/grafana/05-epreuve-c-pirate.png" alt="Épreuve C — Pirate silencieux"></a>
      <br><b>C · Pirate silencieux</b> — 3 objets N1 altérés, 3 détectés et réparés depuis N2 sans intervention, chaîne de garde intacte.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/grafana/06-epreuve-d-rejeu.png"><img src="docs/grafana/06-epreuve-d-rejeu.png" alt="Épreuve D — Homme du milieu et rejeu"></a>
      <br><b>D · Homme du milieu et rejeu</b> — chaque faux lot refusé avec sa cause (hash, signature, rejeu 409, horloge 422), aucun maillon sans lot.
    </td>
    <td width="50%" valign="top">
      <a href="docs/grafana/07-epreuve-f-archive.png"><img src="docs/grafana/07-epreuve-f-archive.png" alt="Épreuve F — Perte d'une archive"></a>
      <br><b>F · Perte d'une archive</b> — N2 coupée 25 s : panne signalée, ~3 400 évts/s toujours acceptés pendant la panne, retard rattrapé seul, 0 objet en attente (la case rouge « a continué d'enregistrer » est le minimum sur toute la fenêtre, qui inclut des minutes sans envoi).
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/grafana/08-epreuve-g-ethique.png"><img src="docs/grafana/08-epreuve-g-ethique.png" alt="Épreuve G — Piège éthique"></a>
      <br><b>G · Piège éthique</b> — 15 459 secrets masqués avant stockage, 0 resté en clair, recherches illégitimes refusées, 2 personnes effacées, journal d'audit intact.
    </td>
    <td width="50%" valign="top">
      <a href="docs/grafana/01-war-room.png"><img src="docs/grafana/01-war-room.png" alt="War Room"></a>
      <br><b>War Room</b> — notre tableau de bord de travail, les 5 zones du sujet.
    </td>
  </tr>
</table>

Les cases CPU et mémoire par service restent vides sur ce poste : cAdvisor ne voit pas les conteneurs (voir Limites connues).

## Notre architecture

1. `POST /ingest/batch` (`api/app/ingest.py`) : le processus principal compte le lot dans la fenêtre PoW glissante d'1 s dès sa réception, puis le confie à l'un des 4 processus de calcul (`process_batch`).
2. Le processus de calcul applique les 7 contrôles dans l'ordre du sujet, nettoie le lot (`sanitize.py`), calcule Merkle sur les événements reçus, puis, dans **une** transaction : réservation du `batch_id` (clé primaire de `accepted_batches`, rejeu atomique), `COPY` dans `events`, objet archivé et manifeste dans la file `archive_outbox`, maillon `custody` (verrou consultatif : un lot à la fois prend la tête de chaîne). Un refus n'écrit qu'une ligne `rejections`.
3. Tâches de fond du processus principal (`storage.py`, `integrity.py`) : un travailleur de réplication par nœud vide la file vers N1 (versionné), N2 et N3 (WORM, avec manifeste) ; ETag vérifié à chaque copie ; un nœud en panne n'arrête ni l'ingestion ni les autres. Le vérificateur d'intégrité contrôle tous les objets N1 toutes les 10 s (ETag) et recalcule le SHA-256 des suspects et d'une rotation, répare depuis N2 (ou N3) par `version_id`, et recalcule les chaînes `custody` et `audit_log`.
4. Enquête et vie privée (`forensics.py`, `privacy.py`) : recherche sous en-têtes, déchiffrement sous double approbation, crypto-effacement ; journal d'audit chaîné commun (`audit.py`).

Aucun service ajouté ; base `hot` réglée dans `docker-compose.yml` (`shared_buffers`, WAL) ; migrations 002 à 005 ajoutées.
`monitoring/prometheus/prometheus.yml` : la série `hk_db_rows_rejections` est publiée sans label, pour que la case « Refus déclarés = refus enregistrés ? » du tableau D (`abs(sum(hk_rejections_total) - hk_db_rows_rejections)`) trouve sa correspondance ; avec la configuration d'origine, elle restait « pas de mesure ».

## Nos choix de vie privée

- **Champs** (`api/app/sanitize.py`) : `src_ip`, `dst_ip`, `subject_id`, `actor` ne sont jamais stockés en clair ; la base Hot et les index n'en gardent qu'un HMAC-SHA256 (`HK_HMAC_KEY`, 16 hex). Dans le texte libre, les IPv4, e-mails et valeurs personnelles de l'événement deviennent aussi des pseudonymes. Restent en clair : horodatage, type et nœud source, action, statut, type d'événement.
- **Secrets** : 12 motifs (mots de passe, jetons Bearer/JWT/GitHub/Slack, cookies et identifiants de session, clés d'API, clés AWS et Stripe, blocs de clé privée même tronqués, identifiants dans les URL), appliqués avant tout stockage ; marqueur `[REDACTED:<type>]` (et non `[SECRET:…]`, que le détecteur `hk_db_secret_scan` du jury prendrait lui-même pour un secret).
- **Chiffrement par sujet** : chaque sujet a une clé AES-256-GCM aléatoire, stockée dans `subject_keys` chiffrée par une clé dérivée de `HK_MASTER_KEY` (HKDF-SHA256, AES-GCM, le pseudonyme du sujet en données associées). L'objet archivé sur N1/N2/N3 ne contient les données personnelles que chiffrées par cette clé.
- **Effacement** (`POST /privacy/erase/{subject_id}`, jeton jury + deux approbations) : la clé du sujet est détruite (`wrapped_key` à NULL), son empreinte SHA-256 est gardée comme preuve (`destroyed_key_ref`, ligne d'audit `erase`) ; le texte masqué de ses événements dans la base Hot devient `[ERASED]`. WORM, hash, Merkle et chaîne de garde ne changent pas.
- **Limite d'export** (`GET /forensics/search`) : 100 résultats par page au plus (au-delà : `403`) et 1 000 résultats par dossier `X-HK-Case-ID` sur une heure glissante (au-delà : `429`). Chaque refus est audité (`export` / `denied`) et compté dans `hk_forensic_denials_total{reason="export"}`.

## Nos choix techniques

- **Calcul hors de la boucle asyncio.** Le traitement d'un lot de 500 événements coûte ~42 ms de CPU Python (contrôles, Merkle, nettoyage, chiffrement). Dans la boucle, il bloquait `/health` jusqu'à 2,3 s et affamait la réplication (318 objets en retard). Dans 4 processus de calcul qui portent aussi la transaction : `/health` reste sous 1 s pendant le pic, zéro `5xx`, réplication à jour en fin d'essai. Écarté : plusieurs workers uvicorn (fenêtre PoW, métriques et tâches de fond à partager entre processus).
- **File de réplication en base** (`archive_outbox` + `replication_queue`) plutôt qu'une écriture directe dans MinIO pendant la requête : un nœud arrêté ne coûte rien à l'ingestion (40 lots → 40 × `202` pendant l'arrêt de N2), rattrapage en 5 s au retour.
- **Vérification d'intégrité par ETag + SHA-256.** Relire et hacher tous les objets toutes les 10 s ne tient pas à grande échelle, et réécrire `last_verified_at` à chaque passage causait 56 mises à jour par maillon. Un listing N1 compare l'ETag de chaque objet à celui enregistré à l'écriture (base, jamais N1) ; le SHA-256 est recalculé pour les suspects et 100 objets en rotation. Mesuré : 1 794 objets contrôlés en 0,83 s ; octet modifié détecté et réparé en 9,8 s.

## Limites connues

- **Charge** (mesures sur notre poste : 8 cœurs, Docker sur btrfs) : débit soutenu d'environ 5 000 événements/s sans erreur ; à 15 000 événements/s pendant 60 s, la file grossit, des lots dépassent les 120 s de fraîcheur et sont refusés en `422` ; p99 de `hk_ingestion_seconds` bien au-delà de 50 ms (le calcul seul d'un lot dépasse 40 ms). Les deux limites : la base (1 vCPU, 9 index sur `events`, ~800 Ko de WAL par lot, `fdatasync` à 6,9 ms sur ce disque) et le CPU Python de l'API (1,5 vCPU).
- **cAdvisor** ne voit pas les conteneurs avec le magasin d'images containerd de Docker récent (`failed to identify the read-write layer ID`) : les cases CPU/mémoire par service de la Synthèse et des tableaux A et B restent vides sur un tel hôte.
- Recherche forensique sur la base Hot seulement (24 h) ; quota d'export compté par dossier, donc contournable en changeant de numéro de dossier.
- Une altération faite hors de l'API S3 (fichier modifié sur le disque de MinIO, ETag inchangé) n'est vue que par la rotation SHA-256 (100 objets par passage).
- Fenêtre PoW, cache des pseudonymes et `last_sync_at` sont propres au processus API (un seul worker uvicorn).
- L'écrasement d'un objet N2/N3 crée une nouvelle version (MinIO) ; la version d'origine reste verrouillée et c'est elle, désignée par `version_id`, qui sert aux réparations.

## Outils d'assistance et licences

- Code repris : `api/app/hklib.py`, socle et schéma `001_socle.sql` fournis par l'organisation.
- Aucune bibliothèque ajoutée : uniquement celles de `vendor/wheels/` fournies (FastAPI, psycopg, minio, cryptography, prometheus-client, pydantic…), sous leurs licences d'origine.
