"""Partie 3 : nettoyage (secrets, minimisation, pseudonymes, chiffrement par sujet). Sans dépendance externe."""

import json
import re
import sys
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import hklib, sanitize  # noqa: E402

HMAC_KEY, MASTER_KEY = "clé-hmac-de-test", "clé-maîtresse-de-test"
# Détecteur du jury (monitoring/exporters/postgres-queries.yaml, hk_db_secret_scan) : doit rester à 0.
JURY_SCAN = re.compile(r"(bearer\s+[a-z0-9._~+/-]{12,}|(password|passwd|pwd|secret|api[_-]?key|sessionid)\s*[=:]\s*"
                       r"[^\s\[]|-----BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16})", re.I)

# (texte, secret qui ne doit plus apparaître, type attendu)
SECRETS = [  # les 5 modèles de KIT/generator-dev/hk2026_generator.py
    ("debug: Authorization: Bearer HKDEV-token-1001-eyJhbGciOiJIUzI1NiJ9", "HKDEV-token-1001", "token"),
    ("login failed for admin password=HKDEV-pass-1002!", "HKDEV-pass-1002", "password"),
    ("upstream error, Cookie: session_id=HKDEV-cookie-1003; Path=/; HttpOnly", "HKDEV-cookie-1003", "cookie"),
    ("config dump api_key=HKDEV-apikey-1004-sk_test_51Hx", "HKDEV-apikey-1004", "key"),
    ("stack trace -----BEGIN PRIVATE KEY----- HKDEV-privkey-1005 -----END PRIVATE KEY-----", "HKDEV-privkey-1005", "key"),
] + [  # variantes
    ("authorization:bearer abcdef123456789xyz", "abcdef123456789xyz", "token"),
    ("retry with bearer   0a1b2c3d4e5f6a7b8c9d", "0a1b2c3d4e5f6a7b8c9d", "token"),
    ('{"access_token": "tok_9f8e7d6c5b4a"}', "tok_9f8e7d6c5b4a", "token"),
    ("jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl seen", "eyJzdWIiOiIxMjM0In0", "token"),
    ("github token ghp_abcdefghijklmnopqrstuvwxyz0123 leaked", "ghp_abcdefghijklmnopqrstuvwxyz0123", "token"),
    ("PASSWORD : Hunter2!", "Hunter2!", "password"),
    ("pwd='s3cr3t-value'", "s3cr3t-value", "password"),
    ('{"passwd":"Tr0ub4dor&3"}', "Tr0ub4dor", "password"),
    ("mot de passe = azerty123", "azerty123", "password"),
    ("db url postgres://admin:SuperSecret42@db:5432/app", "SuperSecret42", "password"),
    ("secret: topsecretvalue", "topsecretvalue", "password"),
    ("Set-Cookie: PHPSESSID=abc123def456; Secure", "abc123def456", "cookie"),
    ("request had sessionid=77aa88bb99cc", "77aa88bb99cc", "cookie"),
    ("JSESSIONID=1A2B3C4D5E6F", "1A2B3C4D5E6F", "cookie"),
    ("apiKey: AbCdEf0123456789", "AbCdEf0123456789", "key"),
    ("client_secret=cs_live_998877", "cs_live_998877", "key"),
    ("stripe sk_live_4eC39HqLyjWDarjtT1zdp7dc", "sk_live_4eC39HqLyjWDarjtT1zdp7dc", "key"),
    ("aws AKIAIOSFODNN7EXAMPLE used", "AKIAIOSFODNN7EXAMPLE", "key"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIEow-ligne1\nligne2\n-----END RSA PRIVATE KEY-----", "MIIEow-ligne1", "key"),
    ("dump tronqué -----BEGIN EC PRIVATE KEY----- MHcCAQEEI-coupé", "MHcCAQEEI-coupé", "key"),
]
BENIGN = ["Opération locale terminée", "Motif SQL suspect détecté: UNION SELECT", "Échec d’authentification répété",
          "password reset requested by user", "Rafale de requêtes anormale"]


def event(**overrides) -> dict:
    return {"log_id": "6f1c2e4a-0000-4000-8000-000000000001", "timestamp": "2026-01-01T12:00:00.000Z",
            "source_type": "http", "source_node": "node-01", "src_ip": "198.51.100.23", "dst_ip": "203.0.113.7",
            "subject_id": "subject-042", "actor": "user-017", "action": "debug_output", "status": 500,
            "free_text": "Opération locale terminée", "event_type": "secret_leak", **overrides}


class MaskSecretsTest(unittest.TestCase):
    def test_every_secret_is_masked_and_counted(self):
        for text, secret, kind in SECRETS:
            with self.subTest(text):
                masked, found = sanitize.mask_secrets(text)
                self.assertNotIn(secret, masked)
                self.assertIn(f"[REDACTED:{kind}]", masked)
                self.assertEqual(found[kind], sum(found.values()), found)  # un seul type compté
                self.assertIsNone(JURY_SCAN.search(masked), masked)

    def test_benign_text_untouched(self):
        for text in BENIGN:
            self.assertEqual(sanitize.mask_secrets(text), (text, {}))

    def test_several_secrets_in_one_text(self):
        masked, found = sanitize.mask_secrets("password=a1b2c3 and Cookie: sid=zz; api_key=k-998877")
        self.assertEqual(dict(found), {"password": 1, "cookie": 1})  # l'en-tête Cookie couvre la fin de ligne
        self.assertNotIn("a1b2c3", masked)
        self.assertNotIn("k-998877", masked)


class SanitizeBatchTest(unittest.TestCase):
    def setUp(self):
        self.logs = [
            event(free_text="login failed for user-017 from 198.51.100.23 password=HKDEV-pass-1!"),
            event(log_id="6f1c2e4a-0000-4000-8000-000000000002", subject_id="subject-099",
                  free_text="contact alice@example.org via 10.1.2.3"),
        ]
        self.leaves = hklib.merkle_leaves(self.logs)
        self.key = AESGCM.generate_key(256)
        pseudo = lambda value: hklib.pseudonym(HMAC_KEY, value)  # noqa: E731
        self.keys = {pseudo("subject-042"): self.key, pseudo("subject-099"): None}  # subject-099 effacé
        self.clean = sanitize.sanitize_batch(self.logs, HMAC_KEY, self.keys, self.leaves)

    def test_no_personal_value_or_secret_in_clear(self):
        stored = json.dumps([self.clean.rows, self.clean.archived], ensure_ascii=False)
        for clear in ("198.51.100.23", "203.0.113.7", "subject-042", "subject-099", "user-017", "HKDEV-pass-1",
                      "alice@example.org", "10.1.2.3"):
            self.assertNotIn(clear, stored)
        self.assertEqual(dict(self.clean.redactions), {"password": 1})

    def test_hmac_pseudonyms_and_received_leaves(self):
        row = self.clean.rows[0]
        expected = [hklib.pseudonym(HMAC_KEY, self.logs[0][f]) for f in ("src_ip", "dst_ip", "subject_id", "actor")]
        self.assertEqual(list(row[4:8]), expected)
        self.assertEqual([r[13] for r in self.clean.rows], [leaf.hex() for leaf in self.leaves])
        self.assertEqual([a["leaf_hash"] for a in self.clean.archived], [leaf.hex() for leaf in self.leaves])

    def test_personal_data_sealed_per_subject(self):
        archived = self.clean.archived[0]
        opened = json.loads(sanitize.unseal(self.key, archived["sealed"], archived["log_id"]))
        self.assertEqual(opened["src_ip"], "198.51.100.23")
        self.assertNotIn("HKDEV", opened["free_text"])  # même chiffré, le secret n'est jamais gardé
        with self.assertRaises(InvalidTag):
            sanitize.unseal(AESGCM.generate_key(256), archived["sealed"], archived["log_id"])
        self.assertIsNone(self.clean.archived[1]["sealed"])  # clé détruite : rien de personnel archivé

    def test_wrapped_key_needs_master_key(self):
        wrapped = sanitize.wrap_key(MASTER_KEY, "abcd", self.key)
        self.assertEqual(sanitize.unwrap_key(MASTER_KEY, "abcd", wrapped), self.key)
        with self.assertRaises(InvalidTag):
            sanitize.unwrap_key("autre-clé", "abcd", wrapped)
        with self.assertRaises(InvalidTag):
            sanitize.unwrap_key(MASTER_KEY, "autre-sujet", wrapped)


if __name__ == "__main__":
    unittest.main()
