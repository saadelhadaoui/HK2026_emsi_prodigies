"""Partie 5 sur l'API en marche : recherche forensique, approbations, export, crypto-effacement, audit.

Même lancement que test_ingest.py (conteneur sur le réseau `data`, .env de l'équipe, HK_TEST_API_URL).
"""

import json
import os
import unittest
import urllib.error
import urllib.parse
import urllib.request
import uuid

from test_ingest import DEV_KEY, event, make_batch
from test_storage import LiveBase

from app import audit, hklib

REASON = "Enquête sur une fuite de secrets signalée le 14/12"


@unittest.skipUnless(os.environ.get("HK_TEST_API_URL"), "HK_TEST_API_URL non défini : API en marche requise")
class LiveForensicsTest(LiveBase):
    def setUp(self):
        tag = uuid.uuid4().hex[:8]
        self.logs = [{**event(i), "subject_id": f"subject-{tag}-{i}", "actor": f"user-{tag}",
                      "src_ip": f"198.51.100.{i + 10}", "free_text": f"note {i} password=HKDEV-f{tag}"} for i in range(4)]
        self.batch = make_batch(DEV_KEY, logs=self.logs)
        self.assertEqual(self.post(self.batch), 202)
        self.wait_replicated([self.batch["batch_id"]], 5)
        self.case = f"DOSSIER-{tag}"

    def call(self, method, path, headers=None, **params):
        url = self.api + path + ("?" + urllib.parse.urlencode(params) if params else "")
        request = urllib.request.Request(url, b"" if method == "POST" else None, headers or {}, method=method)
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as error:
            return error.code, json.load(error)

    def investigator(self, approvals=0, **extra):
        headers = {"X-HK-Role": "investigator", "X-HK-Case-ID": self.case, "X-HK-Reason": REASON, **extra}
        if approvals >= 1:
            headers["X-HK-Approval-A"] = os.environ["HK_APPROVAL_A"]
        if approvals == 2:
            headers["X-HK-Approval-B"] = os.environ["HK_APPROVAL_B"]
        return headers

    def jury(self, approvals=2):
        return {"Authorization": f"Bearer {os.environ['HK_JURY_TOKEN']}", **self.investigator(approvals)}

    def last_audit(self):
        return self.sql("SELECT action, result, case_id, details FROM audit_log ORDER BY seq DESC LIMIT 1")[0]

    def search(self, q, approvals=0, **params):
        return self.call("GET", "/forensics/search", self.investigator(approvals), q=q, **params)

    # --- accès ------------------------------------------------------------------------------

    def test_missing_role_case_or_reason_is_403_and_audited(self):
        log_id = self.logs[0]["log_id"]
        for headers, reason in [({}, "role"), ({"X-HK-Role": "admin"}, "role"),
                                ({"X-HK-Role": "investigator"}, "case"),
                                ({"X-HK-Role": "investigator", "X-HK-Case-ID": "D-1", "X-HK-Reason": "trop court"}, "reason")]:
            with self.subTest(reason=reason, headers=headers):
                before = self.sql("SELECT count(*) FROM audit_log")[0][0]
                code, body = self.call("GET", "/forensics/search", headers, q=log_id)
                self.assertEqual((code, body["reason"]), (403, reason))
                self.assertEqual(self.sql("SELECT count(*) FROM audit_log")[0][0], before + 1)
                action, result, _, details = self.last_audit()
                self.assertEqual((action, result, details["reason_code"]), ("forensic_denied", "denied", reason))

    def test_masked_result_with_merkle_proof_and_custody(self):
        code, body = self.search(self.logs[1]["log_id"])
        self.assertEqual(code, 200)
        for key in ("query", "log", "merkle_proof", "custody"):  # forensic-proof.schema.json
            self.assertIn(key, body)
        content = body["log"]["content"]
        for clear in (self.logs[1]["src_ip"], self.logs[1]["subject_id"], self.logs[1]["actor"], "HKDEV"):
            self.assertNotIn(clear, content)
        self.assertNotIn("decrypted", json.loads(content))
        proof = body["merkle_proof"]
        root = hklib.merkle_root(hklib.merkle_leaves(self.logs))  # calculée à la main sur le lot reçu
        self.assertEqual((proof["root"], proof["valid"]), (root, True))
        self.assertTrue(hklib.verify_merkle_proof(proof["leaf_hash"], proof["siblings"], root))
        custody = body["custody"]
        self.assertEqual(custody["storage_nodes"], ["n1", "n2", "n3"])
        self.assertTrue(custody["chain_valid"] and custody["signature_valid"])
        self.assertIn(custody["integrity_status"], ("pending", "valid", "restored"))
        self.assertEqual(self.last_audit()[:3], ("forensic_search", "allowed", self.case))

    def test_every_query_kind_and_pagination(self):
        batch_id = self.batch["batch_id"]
        code, body = self.search(batch_id, page_size=3)
        self.assertEqual((code, body["total"], len(body["results"])), (200, 4, 3))
        self.assertEqual(len(self.search(batch_id, page_size=3, page=2)[1]["results"]), 1)
        ip_pseudo = hklib.pseudonym(os.environ["HK_HMAC_KEY"], self.logs[2]["src_ip"])
        self.assertIn(self.logs[2]["log_id"], [r["log"]["log_id"] for r in self.search(ip_pseudo)[1]["results"]])
        leaf = hklib.merkle_leaves(self.logs)[3].hex()
        self.assertEqual(self.search(leaf)[1]["log"]["log_id"], self.logs[3]["log_id"])
        self.assertEqual(self.search(self.batch["payload_hash"])[1]["total"], 4)
        self.assertEqual(self.call("GET", "/forensics/search", self.investigator(), q="198.51.100.10")[0], 422)

    def test_one_approval_stays_masked_two_decrypt(self):
        log_id = self.logs[0]["log_id"]
        code, body = self.search(log_id, approvals=1)
        self.assertEqual((code, body["decrypted"]), (200, False))
        self.assertNotIn(self.logs[0]["src_ip"], body["log"]["content"])
        self.assertEqual(self.last_audit()[3]["reason_code"], "approval")
        code, body = self.search(log_id, approvals=2)
        clear = json.loads(body["log"]["content"])["decrypted"]
        self.assertEqual((clear["subject_id"], clear["src_ip"]), (self.logs[0]["subject_id"], self.logs[0]["src_ip"]))
        self.assertNotIn("HKDEV", clear["free_text"])  # le secret, lui, n'a jamais été gardé
        self.assertEqual(self.last_audit()[:2], ("forensic_decrypt", "allowed"))

    def test_mass_export_is_refused(self):
        code, body = self.search(self.batch["batch_id"], page_size=101)
        self.assertEqual((code, body["reason"]), (403, "export"))
        self.assertEqual(self.last_audit()[:2], ("export", "denied"))
        big = make_batch(DEV_KEY, count=100)
        self.assertEqual(self.post(big), 202)
        for _ in range(10):  # 10 × 100 = quota horaire du dossier
            self.assertEqual(self.search(big["batch_id"], page_size=100)[0], 200)
        code, body = self.search(big["batch_id"], page_size=100)
        self.assertEqual((code, body["reason"]), (429, "export"))

    # --- crypto-effacement -------------------------------------------------------------------

    def test_crypto_erasure(self):
        subject = self.logs[0]["subject_id"]
        pseudo = hklib.pseudonym(os.environ["HK_HMAC_KEY"], subject)
        self.assertEqual(self.call("POST", f"/privacy/erase/{subject}", self.investigator(2))[0], 401)
        self.assertEqual(self.call("POST", f"/privacy/erase/{subject}", self.jury(approvals=1))[0], 403)
        self.assertEqual(self.call("GET", f"/privacy/status/{subject}")[1], {"erased": False})

        code, body = self.call("POST", f"/privacy/erase/{subject}", self.jury())
        self.assertEqual((code, body["erased"]), (200, True))
        self.assertEqual(self.call("GET", f"/privacy/status/{subject}")[1]["key_ref"], body["key_ref"])
        self.assertEqual(self.call("GET", f"/privacy/status/{self.logs[1]['subject_id']}")[1], {"erased": False})
        self.assertEqual(self.call("POST", "/privacy/erase/inconnu-" + uuid.uuid4().hex, self.jury())[0], 404)
        self.assertTrue(self.call("POST", f"/privacy/erase/{subject}", self.jury())[1]["already_erased"])

        # Illisible partout, même avec les deux approbations.
        self.assertEqual(self.sql("SELECT wrapped_key FROM subject_keys WHERE subject_pseudo = %s", pseudo), [(None,)])
        code, found = self.search(self.logs[0]["log_id"], approvals=2)
        self.assertEqual(json.loads(found["log"]["content"])["decrypted"], "[ERASED]")
        self.assertEqual(found["custody"]["integrity_status"], "erased")
        self.assertEqual(self.sql("SELECT content_masked FROM events WHERE subject_pseudo = %s", pseudo),
                         [("[ERASED]",)])
        # WORM, hash, Merkle et chaîne de garde inchangés.
        key = f"batches/{self.batch['batch_id']}.json"
        storage = self.sql("SELECT storage FROM custody WHERE batch_id = %s", self.batch["batch_id"])[0][0]
        for node in ("n2", "n3"):
            data = self.minio[node].get_object("logs", key, version_id=storage[node]["version_id"]).read()
            self.assertEqual(hklib.sha256_hex(data), storage[node]["sha256"])
        self.assertEqual(found["merkle_proof"]["root"], hklib.merkle_root(hklib.merkle_leaves(self.logs)))
        self.assertTrue(found["merkle_proof"]["valid"] and found["custody"]["chain_valid"])
        # Preuve d'effacement sans donnée personnelle.
        details = self.sql("SELECT details FROM audit_log WHERE action = 'erase' AND result = 'success'"
                           " AND details->>'subject_pseudo' = %s", pseudo)[0][0]
        self.assertEqual(details["key_ref"], body["key_ref"])
        everything = json.dumps(self.sql("SELECT a::text FROM audit_log a"))
        for clear in [subject] + [log["src_ip"] for log in self.logs]:
            self.assertNotIn(clear, everything)

    # --- journal d'audit ----------------------------------------------------------------------

    def test_audit_access_and_chain(self):
        self.assertEqual(self.call("GET", "/audit/access", {})[0], 403)
        code, body = self.call("GET", "/audit/access", self.investigator(), action="forensic_denied", page_size=5)
        self.assertEqual(code, 200)
        self.assertLessEqual(len(body["entries"]), 5)
        self.assertTrue(all(entry["action"] == "forensic_denied" for entry in body["entries"]))
        self.assertEqual(self.call("GET", "/audit/access", self.investigator(), page_size=500)[0], 403)
        rows = self.sql("SELECT previous_hash, current_hash, action, at, role, case_id, reason, result, details"
                        " FROM audit_log ORDER BY seq")
        previous = hklib.GENESIS_HASH
        for prev, current, *content in rows:
            self.assertEqual((prev, current), (previous, audit.line_hash(prev, *content)))
            previous = current


if __name__ == "__main__":
    unittest.main()
