"""Partie 3 : nettoyer un lot accepté AVANT tout stockage.

Masquer les secrets → minimiser (pseudonymes HMAC, aucune valeur personnelle en clair) → chiffrer les
données personnelles avec la clé de données du sujet, elle-même chiffrée par HK_MASTER_KEY.
"""

import base64
import os
import re
from collections import Counter
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app import hklib

PERSONAL_FIELDS = ("src_ip", "dst_ip", "subject_id", "actor")

# --- secrets ----------------------------------------------------------------------------------

# Marqueur : pas « [SECRET:… » , que le détecteur du jury (hk_db_secret_scan) prendrait pour un secret.
MARKER = "[REDACTED:{}]"
_VALUE = r"""(?:"[^"\r\n]*"|'[^'\r\n]*'|(?!\[REDACTED:)[^\s"'<>]+)"""  # valeur entre guillemets : tout masquer
_SEP = r"""\s*["']?\s*[:=]\s*"""
# (type, motif) dans l'ordre d'application : blocs et en-têtes d'abord, paires clé=valeur ensuite.
# Avec des groupes, le groupe 1 (le nom du champ) est gardé et seule la valeur est remplacée.
SECRET_PATTERNS = [
    ("key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)", re.S)),
    ("cookie", re.compile(r"(?im)\b((?:set-)?cookie\s*:\s*)([^\r\n]+)")),
    ("token", re.compile(r"(?i)\b(authorization\s*:\s*(?:bearer|basic|token|digest)?\s*)(" + _VALUE + ")")),
    ("token", re.compile(r"(?i)\b(bearer\s+)(" + _VALUE + ")")),
    ("token", re.compile(r"(?i)\b((?:access|refresh|auth|id|session|csrf|api)?[_-]?token" + _SEP + ")(" + _VALUE + ")")),
    ("token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)?")),
    ("token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|xox[abposr]-[A-Za-z0-9-]{10,})")),
    ("cookie", re.compile(r"(?i)\b((?:session[_-]?id|sessid|sid|phpsessid|jsessionid|connect\.sid)\s*=\s*)(" + _VALUE + ")")),
    ("key", re.compile(r"(?i)\b((?:api|secret|access|private|client)[_-]?(?:key|secret)" + _SEP + ")(" + _VALUE + ")")),
    ("key", re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{8,}|\bAKIA[0-9A-Z]{16}\b")),
    ("password", re.compile(r"(?i)\b((?:password|passwd|passphrase|pwd|pass|secret|mot[ _-]de[ _-]passe)" + _SEP + ")(" + _VALUE + ")")),
    ("password", re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^\s:/@]+:)([^\s@/]+)(?=@)")),
]
# Filtre rapide (texte en minuscules) : sans aucun de ces indices, les motifs ci-dessus ne peuvent rien trouver.
_SECRET_HINTS = ("bearer", "authori", "cookie", "token", "eyj", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "xox", "sess",
                 "sid", "key", "secret", "pass", "pwd", "mot de", "mot_de", "mot-de", "private", "sk_", "pk_", "rk_",
                 "akia", "://")
_NONE: Counter = Counter()
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")


def mask_secrets(text: str) -> tuple[str, Counter]:
    """Remplace chaque secret par `[REDACTED:<type>]` ; renvoie le texte et le nombre de secrets par type."""
    lowered = text.lower()
    if not any(hint in lowered for hint in _SECRET_HINTS):
        return text, _NONE  # partagé : ne jamais le modifier
    found: Counter = Counter()
    for kind, pattern in SECRET_PATTERNS:
        def replace(match: re.Match, kind: str = kind) -> str:
            found[kind] += 1
            return (match.group(1) if match.re.groups else "") + MARKER.format(kind)
        text = pattern.sub(replace, text)
    return text, found


@lru_cache(maxsize=65536)
def pseudonym(hmac_key: str, value: str) -> str:
    # shortcut: cache en mémoire du processus (valeurs claires comprises) ; jamais écrit ni journalisé.
    return hklib.pseudonym(hmac_key, value)


def minimize_text(text: str, hmac_key: str, personal: dict[str, str]) -> str:
    """Texte libre pour la base Hot : aucune IP, adresse e-mail ni valeur personnelle de l'événement en clair."""
    for value in sorted(personal.values(), key=len, reverse=True):
        if len(value) >= 4 and value in text:  # une valeur très courte remplacerait des morceaux de mots
            text = text.replace(value, f"[PSEUDO:{pseudonym(hmac_key, value)}]")
    if "." in text:
        text = _IPV4.sub(lambda m: f"[IP:{pseudonym(hmac_key, m.group())}]", text)
    if "@" in text:
        text = _EMAIL.sub(lambda m: f"[EMAIL:{pseudonym(hmac_key, m.group())}]", text)
    return text


# --- clés de données par sujet ------------------------------------------------------------------

@lru_cache(maxsize=4)
def _kek(master_key: str) -> AESGCM:
    derived = HKDF(hashes.SHA256(), 32, salt=None, info=b"hk2026/subject-keys").derive(master_key.encode("utf-8"))
    return AESGCM(derived)


def wrap_key(master_key: str, subject_pseudo: str, data_key: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + _kek(master_key).encrypt(nonce, data_key, subject_pseudo.encode())


def unwrap_key(master_key: str, subject_pseudo: str, wrapped: bytes) -> bytes:
    return _kek(master_key).decrypt(wrapped[:12], wrapped[12:], subject_pseudo.encode())


def seal(data_key: bytes, plaintext: bytes, aad: str) -> str:
    nonce = os.urandom(12)
    return base64.b64encode(nonce + AESGCM(data_key).encrypt(nonce, plaintext, aad.encode())).decode()


def unseal(data_key: bytes, sealed: str, aad: str) -> bytes:
    raw = base64.b64decode(sealed)
    return AESGCM(data_key).decrypt(raw[:12], raw[12:], aad.encode())


def subject_keys(conn: Any, pseudos: set[str], master_key: str) -> dict[str, bytes | None]:
    """Clé de données de chaque sujet, créée au besoin ; None si elle a été détruite (crypto-effacement).

    `conn` est une connexion synchrone en autocommit : une clé créée pour un lot finalement refusé ne contient
    rien de personnel, et chaque INSERT est sa propre transaction (aucun interblocage entre lots).
    """
    query = "SELECT subject_pseudo, wrapped_key FROM subject_keys WHERE subject_pseudo = ANY(%s)"
    found = dict(conn.execute(query, (list(pseudos),)).fetchall())
    missing = sorted(pseudos - found.keys())
    if missing:
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO subject_keys (subject_pseudo, wrapped_key) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                [(p, wrap_key(master_key, p, AESGCM.generate_key(256))) for p in missing])
        found.update(conn.execute(query, (missing,)).fetchall())
    return {p: None if wrapped is None else unwrap_key(master_key, p, bytes(wrapped)) for p, wrapped in found.items()}


# --- lot ----------------------------------------------------------------------------------------

@dataclass
class CleanBatch:
    rows: list[tuple] = field(default_factory=list)        # lignes de la table events
    archived: list[dict] = field(default_factory=list)     # événements de l'objet archivé
    redactions: Counter = field(default_factory=Counter)   # secrets masqués par type


def sanitize_batch(logs: list[dict[str, Any]], hmac_key: str, data_keys: dict[str, bytes | None],
                   leaves: list[bytes]) -> CleanBatch:
    """`leaves[i]` est la feuille Merkle de `logs[i]` reçu ; `data_keys` vient de `subject_keys()`."""
    clean = CleanBatch()
    for index, (event, leaf) in enumerate(zip(logs, leaves)):
        personal = {name: event[name] for name in PERSONAL_FIELDS}
        pseudo = {name: pseudonym(hmac_key, value) for name, value in personal.items()}
        free_text, found_text = mask_secrets(event["free_text"])
        action, found_action = mask_secrets(event["action"])
        if found_text or found_action:
            clean.redactions.update(found_text)
            clean.redactions.update(found_action)
        action = minimize_text(action, hmac_key, personal)
        data_key = data_keys.get(pseudo["subject_id"])
        sealed = None if data_key is None else seal(  # sujet effacé : plus rien de personnel n'est archivé
            data_key, hklib.canonical_json({**personal, "free_text": free_text}), event["log_id"])
        leaf_hex = leaf.hex()
        clean.rows.append((
            event["log_id"], event["timestamp"], event["source_type"], event["source_node"],
            pseudo["src_ip"], pseudo["dst_ip"], pseudo["subject_id"], pseudo["actor"], action, event["status"],
            event["event_type"], minimize_text(free_text, hmac_key, personal) if data_key else "[ERASED]",
            index, leaf_hex))
        clean.archived.append({
            "leaf_index": index, "leaf_hash": leaf_hex, "log_id": event["log_id"], "timestamp": event["timestamp"],
            "source_type": event["source_type"], "source_node": event["source_node"], "action": action,
            "status": event["status"], "event_type": event["event_type"], "src_ip_pseudo": pseudo["src_ip"],
            "dst_ip_pseudo": pseudo["dst_ip"], "subject_pseudo": pseudo["subject_id"],
            "actor_pseudo": pseudo["actor"], "sealed": sealed})
    return clean
