"""Partie 4 sur l'API en marche : détection d'une altération de N1, réparation depuis N2, audit chaîné.

Même lancement que test_ingest.py (conteneur sur le réseau `data`, .env de l'équipe, HK_TEST_API_URL).
"""

import io
import json
import os
import time
import unittest
import urllib.error
import urllib.request

from test_ingest import DEV_KEY, make_batch
from test_storage import LiveBase

from app import audit, hklib


@unittest.skipUnless(os.environ.get("HK_TEST_API_URL"), "HK_TEST_API_URL non défini : API en marche requise")
class LiveIntegrityTest(LiveBase):
    def stored_batch(self) -> tuple[str, bytes]:
        batch = make_batch(DEV_KEY, count=3)
        self.assertEqual(self.post(batch), 202)
        self.wait_replicated([batch["batch_id"]], 5)
        return batch["batch_id"], self.minio["n1"].get_object("logs", f"batches/{batch['batch_id']}.json").read()

    def wait_restored(self, batch_id, timeout_s) -> tuple[float, tuple]:
        started = time.monotonic()
        while time.monotonic() - started < timeout_s:
            rows = self.sql("SELECT status, expected_sha256, found_sha256 FROM integrity_incidents WHERE batch_id = %s",
                            batch_id)
            if rows and rows[0][0] == "restored":
                return time.monotonic() - started, rows[0]
            time.sleep(0.2)
        self.fail(f"pas d'incident restauré après {timeout_s} s")

    def assertRepairedFromN2(self, batch_id, original):
        key = f"batches/{batch_id}.json"
        n1 = self.minio["n1"].get_object("logs", key).read()
        storage, status = self.sql("SELECT storage, integrity_status FROM custody WHERE batch_id = %s", batch_id)[0]
        n2 = self.minio["n2"].get_object("logs", key, version_id=storage["n2"]["version_id"]).read()
        self.assertEqual(n1, n2)  # octet pour octet
        self.assertEqual(n1, original)
        self.assertEqual(status, "restored")
        actions = self.sql("SELECT action, result FROM audit_log WHERE details->>'batch_id' = %s ORDER BY seq", batch_id)
        self.assertEqual(actions, [("integrity_incident", "failed"), ("restore", "success")])

    def jury_verify(self, token) -> tuple[int, dict]:
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        request = urllib.request.Request(self.api + "/integrity/verify", b"", headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as error:
            return error.code, {}

    def test_one_altered_byte_is_detected_within_15s_and_repaired(self):
        batch_id, original = self.stored_batch()
        altered = bytearray(original)
        altered[len(altered) // 2] ^= 0x01
        self.minio["n1"].put_object("logs", f"batches/{batch_id}.json", io.BytesIO(bytes(altered)), len(altered))
        elapsed, (_, expected, found) = self.wait_restored(batch_id, 15)
        print(f"\n  octet modifié sur N1 : incident détecté et réparé en {elapsed:.1f} s")
        self.assertEqual((expected, found), (hklib.sha256_hex(original), hklib.sha256_hex(bytes(altered))))
        self.assertRepairedFromN2(batch_id, original)

    def test_deleted_n1_object_is_restored(self):
        batch_id, original = self.stored_batch()
        self.minio["n1"].remove_object("logs", f"batches/{batch_id}.json")
        elapsed, (_, _, found) = self.wait_restored(batch_id, 15)
        print(f"\n  objet N1 supprimé : restauré en {elapsed:.1f} s")
        self.assertIsNone(found)
        self.assertRepairedFromN2(batch_id, original)

    def test_verify_route_needs_jury_token_and_repairs_at_once(self):
        self.assertEqual(self.jury_verify(None)[0], 401)
        self.assertEqual(self.jury_verify("mauvais-jeton")[0], 401)
        batch_id, original = self.stored_batch()
        self.minio["n1"].put_object("logs", f"batches/{batch_id}.json", io.BytesIO(b"{}"), 2)
        code, body = self.jury_verify(os.environ["HK_JURY_TOKEN"])
        self.assertEqual(code, 200)
        self.assertGreater(body["objects_verified"], 0)
        self.assertEqual(self.sql("SELECT status FROM integrity_incidents WHERE batch_id = %s", batch_id), [("restored",)])
        self.assertRepairedFromN2(batch_id, original)

    def test_status_route_and_both_chains(self):
        with urllib.request.urlopen(self.api + "/integrity/status", timeout=10) as response:
            body = json.load(response)
        self.assertLessEqual(body["interval_seconds"], 10)
        self.assertEqual(body["last_verification"]["chain_valid"], {"custody": True, "audit": True})
        self.assertEqual(set(body["incidents"]), {"open", "restored", "failed"})
        with urllib.request.urlopen(self.api + "/metrics", timeout=10) as response:
            metrics = response.read().decode()
        self.assertIn('hk_chain_valid{chain="custody"} 1.0', metrics)
        self.assertIn('hk_chain_valid{chain="audit"} 1.0', metrics)

        rows = self.sql("SELECT previous_hash, current_hash, action, at, role, case_id, reason, result, details"
                        " FROM audit_log ORDER BY seq")
        previous = hklib.GENESIS_HASH
        for prev, current, *content in rows:  # recalcul ligne à ligne
            self.assertEqual(prev, previous)
            self.assertEqual(current, audit.line_hash(prev, *content))
            previous = current


if __name__ == "__main__":
    unittest.main()
