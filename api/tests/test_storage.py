"""Partie 3 sur l'API en marche : stockage nettoyé, Merkle, chaîne de garde, WORM, /storage/status.

Même lancement que test_ingest.py (conteneur sur le réseau `data`, .env de l'équipe, HK_TEST_API_URL).
"""

import io
import json
import os
import time
import unittest
import urllib.error
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor

from minio.error import S3Error
from test_ingest import DEV_KEY, event, make_batch

from app import hklib, sanitize

SECRET_TEXTS = [
    "debug: Authorization: Bearer HKDEV-token-7001-eyJhbGciOiJIUzI1NiJ9",
    "login failed for admin password=HKDEV-pass-7002!",
    "upstream error, Cookie: session_id=HKDEV-cookie-7003; Path=/; HttpOnly",
    "config dump api_key=HKDEV-apikey-7004-sk_test_51Hx",
    "stack trace -----BEGIN PRIVATE KEY----- HKDEV-privkey-7005 -----END PRIVATE KEY-----",
    'retry {"pwd": "HKDEV-variant-7006"} from 198.51.100.77',
]


class LiveBase(unittest.TestCase):
    """Connexions et aides communes aux tests sur l'API en marche (aucun test ici)."""
    @classmethod
    def setUpClass(cls):
        import psycopg
        from minio import Minio

        cls.api = os.environ["HK_TEST_API_URL"].rstrip("/")
        cls.db = psycopg.connect(
            f"host=hot dbname={os.environ['HK_DB_NAME']} user={os.environ['HK_DB_USER']} "
            f"password={os.environ['HK_DB_PASSWORD']}", autocommit=True)
        cls.minio = {node: Minio(host, access_key=os.environ["HK_MINIO_ROOT_USER"],
                                 secret_key=os.environ["HK_MINIO_ROOT_PASSWORD"], secure=False)
                     for node, host in (("n1", "warm-n1:9000"), ("n2", "cold-n2:9000"), ("n3", "cold-n3:9000"))}

    @classmethod
    def tearDownClass(cls):
        cls.db.close()

    def post(self, batch) -> int:
        request = urllib.request.Request(self.api + "/ingest/batch", json.dumps(batch).encode(),
                                         {"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return response.status
        except urllib.error.HTTPError as error:
            return error.code

    def sql(self, query, *params):
        return self.db.execute(query, params).fetchall()

    def wait_replicated(self, batch_ids, timeout_s) -> float:
        started = time.monotonic()
        while time.monotonic() - started < timeout_s:
            done = self.sql("SELECT count(*) FROM custody WHERE batch_id::text = ANY(%s) AND storage ?& array['n1','n2','n3']",
                            list(batch_ids))[0][0]
            if done == len(batch_ids):
                return time.monotonic() - started
            time.sleep(0.1)
        self.fail(f"réplication incomplète après {timeout_s} s")


@unittest.skipUnless(os.environ.get("HK_TEST_API_URL"), "HK_TEST_API_URL non défini : API en marche requise")
class LiveStorageTest(LiveBase):
    def test_secret_batch_is_stored_clean_everywhere(self):
        logs = [{**event(i), "event_type": "secret_leak", "free_text": text, "subject_id": f"subject-7{i:02d}",
                 "actor": f"user-7{i:02d}", "src_ip": f"198.51.100.{70 + i}"} for i, text in enumerate(SECRET_TEXTS)]
        batch = make_batch(DEV_KEY, logs=logs)
        batch_id = batch["batch_id"]
        self.assertEqual(self.post(batch), 202)
        elapsed = self.wait_replicated([batch_id], 5)
        print(f"\n  N1+N2+N3 écrits en {elapsed:.2f} s")

        clear = ["HKDEV"] + [log[f] for log in logs for f in ("src_ip", "dst_ip", "subject_id", "actor")]
        stored = {
            "events": self.sql("SELECT e::text FROM events e WHERE batch_id = %s", batch_id),
            "custody": self.sql("SELECT c::text FROM custody c WHERE batch_id = %s", batch_id),
            "archive_outbox": self.sql("SELECT o::text FROM archive_outbox o"),
        }
        self.assertEqual(len(stored["events"]), len(logs))
        objects = {}
        for node, client in self.minio.items():
            keys = [f"batches/{batch_id}.json"] + ([f"manifests/{batch_id}.json"] if node != "n1" else [])
            for key in keys:
                objects[f"{node}/{key}"] = client.get_object("logs", key).read()
        surfaces = {name: json.dumps(rows) for name, rows in stored.items()}
        surfaces.update({name: data.decode() for name, data in objects.items()})
        for name, text in surfaces.items():
            for value in clear:
                self.assertNotIn(value, text, f"{value} en clair dans {name}")

        # Même octets sur les trois nœuds, et hash conforme à custody.storage.
        archives = {node: objects[f"{node}/batches/{batch_id}.json"] for node in self.minio}
        self.assertEqual(len(set(archives.values())), 1)
        storage = self.sql("SELECT storage FROM custody WHERE batch_id = %s", batch_id)[0][0]
        self.assertEqual({storage[n]["sha256"] for n in storage}, {hklib.sha256_hex(archives["n1"])})
        manifest = json.loads(objects[f"n2/manifests/{batch_id}.json"])
        self.assertEqual(manifest["object_sha256"], hklib.sha256_hex(archives["n1"]))

        # Les données personnelles archivées s'ouvrent seulement avec la clé du sujet (emballée par HK_MASTER_KEY).
        archived = json.loads(archives["n1"])["events"][0]
        wrapped = self.sql("SELECT wrapped_key FROM subject_keys WHERE subject_pseudo = %s", archived["subject_pseudo"])[0][0]
        data_key = sanitize.unwrap_key(os.environ["HK_MASTER_KEY"], archived["subject_pseudo"], bytes(wrapped))
        opened = json.loads(sanitize.unseal(data_key, archived["sealed"], archived["log_id"]))
        self.assertEqual((opened["subject_id"], opened["src_ip"]), (logs[0]["subject_id"], logs[0]["src_ip"]))
        self.assertNotIn("HKDEV", opened["free_text"])

    def test_merkle_and_custody_recomputed_by_hand(self):
        batch = make_batch(DEV_KEY, count=7)  # nombre impair : la dernière feuille est dupliquée
        self.assertEqual(self.post(batch), 202)
        row = self.sql("SELECT merkle_root, previous_hash, current_hash, created_at FROM custody WHERE batch_id = %s",
                       batch["batch_id"])[0]
        root = hklib.merkle_root(hklib.merkle_leaves(batch["logs"]))
        current = hklib.custody_hash(row[1], batch["batch_id"], batch["payload_hash"], root, batch["created_at"],
                                     batch["source_module"], batch["pow_nonce"], batch["pow_difficulty"])
        self.assertEqual((row[0], row[2], row[3]), (root, current, batch["created_at"]))
        leaves = self.sql("SELECT leaf_hash FROM events WHERE batch_id = %s ORDER BY leaf_index", batch["batch_id"])
        self.assertEqual([leaf for (leaf,) in leaves], [leaf.hex() for leaf in hklib.merkle_leaves(batch["logs"])])

    def test_100_parallel_batches_make_one_chain(self):
        batches = [make_batch(DEV_KEY, count=5) for _ in range(100)]
        with ThreadPoolExecutor(max_workers=100) as pool:
            codes = list(pool.map(self.post, batches))
        self.assertEqual(codes, [202] * 100)
        elapsed = self.wait_replicated([b["batch_id"] for b in batches], 30)
        print(f"\n  100 lots répliqués sur N1+N2+N3 {elapsed:.2f} s après la dernière réponse 202")

        chain = self.sql("SELECT previous_hash, current_hash, batch_id::text, payload_hash, merkle_root, created_at,"
                         " source_module, pow_nonce, pow_difficulty FROM custody ORDER BY seq")
        previous = hklib.GENESIS_HASH
        for link in chain:
            self.assertEqual(link[0], previous)  # aucune branche : chaque maillon pointe sur le précédent
            self.assertEqual(link[1], hklib.custody_hash(*link[0:1], *link[2:]))
            previous = link[1]

    def test_worm_nodes_refuse_delete_of_stored_version(self):
        batch = make_batch(DEV_KEY)
        self.assertEqual(self.post(batch), 202)
        self.wait_replicated([batch["batch_id"]], 5)
        key = f"batches/{batch['batch_id']}.json"
        for node in ("n2", "n3"):
            client = self.minio[node]
            version = client.stat_object("logs", key).version_id
            original = client.get_object("logs", key, version_id=version).read()
            with self.assertRaises(S3Error, msg=f"{node} a accepté la suppression"):
                client.remove_object("logs", key, version_id=version)
            client.put_object("logs", key, io.BytesIO(b"falsifie"), 8)  # écrasement tenté
            self.assertEqual(client.get_object("logs", key, version_id=version).read(), original)
            retention = client.get_object_retention("logs", key, version_id=version)
            print(f"\n  {node}: suppression refusée ; version d'origine intacte, verrou {retention.mode}"
                  f" jusqu'au {retention.retain_until_date:%Y-%m-%d}")

    def test_storage_status_follows_schema(self):
        with urllib.request.urlopen(self.api + "/storage/status", timeout=10) as response:
            body = json.load(response)
        self.assertEqual(set(body), {"timestamp", "nodes"})
        self.assertEqual(set(body["nodes"]), {"n1", "n2", "n3"})
        for node, info in body["nodes"].items():
            self.assertIsInstance(info["healthy"], bool)
            for name in ("object_count", "version_count", "size_bytes"):
                self.assertIsInstance(info[name], int)
                self.assertGreaterEqual(info[name], 0)
            self.assertIsInstance(info["replication_lag_seconds"], (int, float))
            self.assertIn(info["object_lock_mode"], ("COMPLIANCE", None))
            self.assertEqual(info["object_lock_mode"] is None, node == "n1")
        print("\n  " + json.dumps(body["nodes"]))


if __name__ == "__main__":
    unittest.main()
