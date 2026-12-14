"""Partie 2 : POST /ingest/batch.

Unitaires (contrôles 1 à 6, fenêtre PoW) : aucune dépendance externe.
Intégration (rejeu atomique, ligne `rejections`, rien dans events/custody/MinIO) : seulement si
HK_TEST_API_URL est défini, depuis un conteneur sur le réseau `data` avec le .env de l'équipe :

  docker run --rm --network hk2026-emsi-prodigies_data --env-file .env -e HK_TEST_API_URL=http://api:8080 \
    -v "$PWD/api:/srv/api:ro,z" -w /srv/api hk2026-emsi-prodigies/api:local \
    python -m unittest discover -s tests -p "test_ingest.py" -v
"""

import base64
import json
import os
import socket
import sys
import threading
import unittest
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import hklib  # noqa: E402
from app.ingest import PowWindow, Rejected, check_batch  # noqa: E402

KEY = ec.generate_private_key(ec.SECP256R1())
OTHER_KEY = ec.generate_private_key(ec.SECP256R1())
DEV_KEY = ec.derive_private_key(int("1f" * 32, 16), ec.SECP256R1())  # clé DEV publique du kit (generator-dev)


def public_b64(key: ec.EllipticCurvePrivateKey) -> str:
    der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(der).decode()


def iso(moment: datetime) -> str:
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def event(index: int) -> dict:
    return {
        "log_id": str(uuid.uuid4()), "timestamp": iso(datetime.now(timezone.utc)),
        "source_type": "http", "source_node": "generator-a", "src_ip": f"203.0.113.{index % 250}",
        "dst_ip": "10.0.0.8", "subject_id": str(uuid.uuid4()), "actor": "svc-web", "action": "GET /login",
        "status": 200, "free_text": "rien de sensible", "event_type": "normal",
    }


def nonce_with_bits(challenge: str, announced_hash: str, low: int, high: int) -> int:
    """Premier nonce dont le digest a entre `low` et `high - 1` bits de tête à zéro."""
    nonce = 0
    while not low <= hklib.leading_zero_bits(hklib.pow_digest(challenge, announced_hash, nonce)) < high:
        nonce += 1
    return nonce


def make_batch(key, count=2, created_at=None, pow_bits=(6, 257), sign_with=None, logs=None) -> dict:
    logs = logs or [event(i) for i in range(count)]
    announced = hklib.payload_hash(logs)
    challenge = uuid.uuid4().hex
    signature = (sign_with or key).sign(hklib.canonical_json(logs), ec.ECDSA(hashes.SHA256()))
    return {
        "batch_id": str(uuid.uuid4()), "created_at": created_at or iso(datetime.now(timezone.utc)),
        "source_module": "tests-emsi-prodigies", "public_key": public_b64(key), "payload_hash": announced,
        "signature": base64.b64encode(signature).decode(), "pow_challenge": challenge,
        "pow_nonce": nonce_with_bits(challenge, announced, *pow_bits), "pow_difficulty": 6, "logs": logs,
    }


def faulty(key) -> list[tuple[str, dict, str, int]]:
    """Un lot par cause de refus, avec un seul défaut ; `key` est la clé de confiance."""
    structure = make_batch(key)
    del structure["signature"]
    tampered = make_batch(key)
    tampered["logs"][0]["action"] = "modifié après signature"  # payload_hash annoncé inchangé : la PoW reste bonne
    five_min_ago = iso(datetime.now(timezone.utc) - timedelta(minutes=5))
    return [
        ("structure", structure, "structure", 422),
        ("pow", make_batch(key, pow_bits=(0, 6)), "pow", 429),
        ("hash", tampered, "hash", 422),
        ("key", make_batch(OTHER_KEY), "key", 403),  # bien signé, mais par une autre clé
        ("signature", make_batch(key, sign_with=OTHER_KEY), "signature", 403),
        ("clock", make_batch(key, created_at=five_min_ago), "clock", 422),
    ]


class CheckBatchTest(unittest.TestCase):
    fingerprint = hklib.key_fingerprint(public_b64(KEY))

    def check(self, body, window_total=0, now_utc=None):
        return check_batch(body, self.fingerprint, window_total, now_utc or datetime.now(timezone.utc))

    def assertRejected(self, body, cause, code, **kwargs):
        with self.assertRaises(Rejected) as ctx:
            self.check(body, **kwargs)
        self.assertEqual((ctx.exception.cause, ctx.exception.http_code), (cause, code))

    def test_valid_batch_passes(self):
        self.assertEqual(self.check(make_batch(KEY, count=3)), 3)  # nombre d'événements à compter dans la fenêtre

    def test_each_faulty_batch_gets_its_code(self):
        for name, batch, cause, code in faulty(KEY):
            with self.subTest(name):
                self.assertRejected(batch, cause, code)

    def test_structure_variants_422(self):
        def mutate(change):
            batch = make_batch(KEY)
            change(batch)
            return batch

        cases = {
            "pas un objet": [],
            "pas du JSON": None,
            "champ en trop": mutate(lambda b: b.update(extra=1)),
            "aucun événement": mutate(lambda b: b.update(logs=[])),
            "501 événements": mutate(lambda b: b.update(logs=[event(0)] * 501)),
            "status en texte": mutate(lambda b: b["logs"][0].update(status="200")),
            "status booléen": mutate(lambda b: b["logs"][0].update(status=True)),
            "champ d'événement en trop": mutate(lambda b: b["logs"][0].update(password="x")),
            "batch_id pas un uuid": mutate(lambda b: b.update(batch_id="pas-un-uuid")),
            "created_at sans fuseau": mutate(lambda b: b.update(created_at="2026-01-01T12:00:00")),
            "pow_difficulty 7": mutate(lambda b: b.update(pow_difficulty=7)),
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertRejected(body, "structure", 422)

    def test_first_failed_check_wins(self):
        pow_and_hash = make_batch(KEY, pow_bits=(0, 6))
        pow_and_hash["logs"][0]["action"] = "modifié"
        self.assertRejected(pow_and_hash, "pow", 429)
        hash_and_key = make_batch(OTHER_KEY)
        hash_and_key["logs"][0]["action"] = "modifié"
        self.assertRejected(hash_and_key, "hash", 422)
        self.assertRejected(make_batch(OTHER_KEY, created_at="2020-01-01T00:00:00Z"), "key", 403)

    def test_clock_tolerance_both_directions(self):
        now = datetime.now(timezone.utc)
        self.check(make_batch(KEY, created_at=iso(now - timedelta(seconds=100))), now_utc=now)
        self.check(make_batch(KEY, created_at=iso(now + timedelta(seconds=100))), now_utc=now)
        self.assertRejected(make_batch(KEY, created_at=iso(now + timedelta(minutes=5))), "clock", 422, now_utc=now)

    def test_server_difficulty_ignores_client_claim(self):
        six_bits = make_batch(KEY, pow_bits=(6, 8))
        six_bits["pow_difficulty"] = 8  # annoncé 8, seuls 6 ou 7 bits réels : accepté sous faible charge
        self.check(six_bits)
        busy = 20_000  # + 2 événements du lot courant > 20 000 → 8 bits exigés
        self.assertRejected(make_batch(KEY, pow_bits=(6, 8)), "pow", 429, window_total=busy)
        self.check(make_batch(KEY, pow_bits=(8, 257)), window_total=busy)
        self.check(make_batch(KEY, pow_bits=(6, 8)), window_total=19_998)  # 20 000 tout juste : encore 6 bits


class PowWindowTest(unittest.TestCase):
    def test_threshold_and_sliding(self):
        window = PowWindow()
        window.add(20_000, 10.0)
        self.assertEqual(window.required_bits(10.0), 6)  # ≤ 20 000 : 6 bits
        window.add(1, 10.5)
        self.assertEqual((window.total(10.5), window.required_bits(10.5)), (20_001, 8))
        self.assertEqual((window.total(11.0), window.required_bits(11.0)), (1, 6))  # le gros lot sort après 1 s
        self.assertEqual(window.total(11.6), 0)


@unittest.skipUnless(os.environ.get("HK_TEST_API_URL"), "HK_TEST_API_URL non défini : API en marche requise")
class LiveIngestTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        from minio import Minio

        if hklib.key_fingerprint(public_b64(DEV_KEY)) != os.environ.get("HK_GENERATOR_KEY_FINGERPRINT", "").lower():
            raise unittest.SkipTest("l'API n'est pas configurée avec la clé DEV du kit")
        cls.url = os.environ["HK_TEST_API_URL"].rstrip("/") + "/ingest/batch"
        cls.db = psycopg.connect(
            f"host=hot dbname={os.environ['HK_DB_NAME']} user={os.environ['HK_DB_USER']} "
            f"password={os.environ['HK_DB_PASSWORD']}", autocommit=True)
        cls.minio = [Minio(host, access_key=os.environ["HK_MINIO_ROOT_USER"],
                           secret_key=os.environ["HK_MINIO_ROOT_PASSWORD"], secure=False)
                     for host in ("warm-n1:9000", "cold-n2:9000", "cold-n3:9000")]

    @classmethod
    def tearDownClass(cls):
        cls.db.close()

    def post(self, batch) -> int:
        request = urllib.request.Request(self.url, json.dumps(batch).encode(), {"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status
        except urllib.error.HTTPError as error:
            return error.code

    def count(self, table, batch_id) -> int:
        return self.db.execute(f"SELECT count(*) FROM {table} WHERE batch_id::text = %s", (batch_id,)).fetchone()[0]

    def assertNothingStored(self, batch_id):
        self.assertEqual(self.count("events", batch_id), 0)
        self.assertEqual(self.count("custody", batch_id), 0)
        for client in self.minio:
            self.assertFalse([o.object_name for o in client.list_objects("logs", recursive=True)
                              if batch_id in o.object_name])

    def test_each_rejection_leaves_exactly_one_proof(self):
        my_ip = socket.gethostbyname(socket.gethostname())
        for name, batch, cause, code in faulty(DEV_KEY):
            with self.subTest(name):
                self.assertEqual(self.post(batch), code)
                rows = self.db.execute("SELECT cause, http_code, sender_pseudo FROM rejections WHERE batch_id = %s",
                                       (batch["batch_id"],)).fetchall()
                sender = hklib.pseudonym(os.environ["HK_HMAC_KEY"], f"{batch['source_module']}|{my_ip}")
                self.assertEqual(rows, [(cause, code, sender)])
                self.assertEqual(self.count("accepted_batches", batch["batch_id"]), 0)
                self.assertNothingStored(batch["batch_id"])

    def test_valid_then_replay_409(self):
        batch = make_batch(DEV_KEY)
        self.assertEqual(self.post(batch), 202)
        self.assertEqual(self.post(batch), 409)
        rows = self.db.execute("SELECT cause, http_code FROM rejections WHERE batch_id = %s",
                               (batch["batch_id"],)).fetchall()
        self.assertEqual(rows, [("replay", 409)])
        # Le rejeu n'ajoute rien : une seule copie du lot accepté.
        self.assertEqual((self.count("custody", batch["batch_id"]), self.count("events", batch["batch_id"])),
                         (1, len(batch["logs"])))

    def test_simultaneous_replay_accepts_once(self):
        for _ in range(5):
            batch, barrier, codes = make_batch(DEV_KEY), threading.Barrier(2), []

            def send():
                barrier.wait()
                codes.append(self.post(batch))

            threads = [threading.Thread(target=send) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertEqual(sorted(codes), [202, 409])
            self.assertEqual(self.count("accepted_batches", batch["batch_id"]), 1)


if __name__ == "__main__":
    unittest.main()
