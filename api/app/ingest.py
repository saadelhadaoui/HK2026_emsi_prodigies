"""Partie 2 : POST /ingest/batch, les 7 contrôles dans l'ordre de SUJET.md.

Ordre : structure (422) → PoW (429) → hash (422) → clé (403) → signature (403) → fraîcheur (422) → rejeu (409).
Tout le traitement d'un lot (contrôles, nettoyage, transaction) tourne dans un processus de calcul
(`process_batch`), hors de la boucle asyncio. Un refus n'écrit qu'une ligne dans `rejections` ; un lot accepté
réserve son batch_id puis appelle `persist_batch()` (partie 3) dans la même transaction.
"""

import asyncio
import json
import logging
import time
from collections import deque
from datetime import datetime, timezone
from hmac import compare_digest
from typing import Annotated, Any, Literal

import psycopg
from cryptography.exceptions import UnsupportedAlgorithm
from fastapi import Request
from fastapi.responses import JSONResponse
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from app import hklib, sanitize, storage

log = logging.getLogger("hk2026.ingest")

CLOCK_TOLERANCE_S = 120
POW_THRESHOLD_EVENTS = 20_000
UUID_PATTERN = r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
BASE64_PATTERN = r"^[A-Za-z0-9+/]+={0,2}$"


# --- contrôle 1 : structure (KIT/contracts/batch.schema.json et event.schema.json) ------------

def _aware_datetime(value: str) -> str:
    if datetime.fromisoformat(value).tzinfo is None:
        raise ValueError("fuseau horaire requis")
    return value


def text(min_length: int | None = None, max_length: int | None = None, pattern: str | None = None) -> Any:
    return Annotated[str, StringConstraints(min_length=min_length, max_length=max_length, pattern=pattern)]


Uuid = text(pattern=UUID_PATTERN)
DateTime = Annotated[str, AfterValidator(_aware_datetime)]


class _Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)  # additionalProperties: false, aucun transtypage


class Event(_Contract):
    log_id: Uuid
    timestamp: DateTime
    source_type: Literal["http", "ssh", "db"]
    source_node: text(1, 64)
    src_ip: text(2, 45)
    dst_ip: text(2, 45)
    subject_id: text(1, 128)
    actor: text(1, 128)
    action: text(1, 512)
    status: Annotated[int, Field(ge=0, le=599)]
    free_text: text(max_length=4096)
    event_type: Literal["normal", "ddos", "brute_force", "sqli", "secret_leak"]


class Batch(_Contract):
    batch_id: Uuid
    created_at: DateTime
    source_module: text(1, 64)
    public_key: text(80, 1024, BASE64_PATTERN)
    payload_hash: text(pattern=r"^[0-9a-f]{64}$")
    signature: text(80, 256, BASE64_PATTERN)
    pow_challenge: text(8, 128)
    pow_nonce: Annotated[int, Field(ge=0)]
    pow_difficulty: Literal[6, 8]
    logs: Annotated[list[Event], Field(min_length=1, max_length=500)]


# --- fenêtre glissante de la preuve de travail -------------------------------------------------

class PowWindow:
    """Événements reçus pendant la dernière seconde glissante → difficulté exigée par le serveur."""

    def __init__(self, span_s: float = 1.0, threshold: int = POW_THRESHOLD_EVENTS):
        self.span_s, self.threshold = span_s, threshold
        self._entries: deque[tuple[float, int]] = deque()
        self._total = 0

    def _evict(self, now: float) -> None:
        while self._entries and self._entries[0][0] <= now - self.span_s:
            self._total -= self._entries.popleft()[1]

    def add(self, count: int, now: float) -> None:
        self._evict(now)
        self._entries.append((now, count))
        self._total += count

    def total(self, now: float) -> int:
        self._evict(now)
        return self._total

    def required_bits(self, now: float) -> int:
        return 8 if self.total(now) > self.threshold else 6


# Fenêtre tenue par le processus principal (un seul worker uvicorn), alimentée dès la réception d'un lot,
# avant la file des processus de calcul : sous inondation, elle voit les arrivées, pas seulement le débit traité.
window = PowWindow()


def publish_window(metrics: Any) -> None:
    now = time.monotonic()
    metrics.pow_window_events.set(window.total(now))
    metrics.pow_difficulty.set(window.required_bits(now))


# --- contrôles 1 à 6 (sans entrée/sortie) -------------------------------------------------------

class Rejected(Exception):
    def __init__(self, cause: str, http_code: int, detail: str):
        super().__init__(detail)
        self.cause, self.http_code, self.detail = cause, http_code, detail


def check_batch(body: Any, trusted_fingerprint: str, window_total: int, now_utc: datetime) -> int:
    """Contrôles 1 à 6 sur le JSON reçu ; renvoie le nombre d'événements ou lève `Rejected` au premier échec.

    `window_total` : événements reçus pendant la dernière seconde, hors lot courant. Le rejeu (7) demande la base.
    """
    try:
        Batch.model_validate(body)
    except ValidationError as exc:
        raise Rejected("structure", 422, f"structure invalide : {exc.error_count()} erreur(s)") from None

    logs = body["logs"]
    count = len(logs)
    required = 8 if window_total + count > POW_THRESHOLD_EVENTS else 6  # lot courant compris ; jamais pow_difficulty
    if not hklib.pow_ok(body["pow_challenge"], body["payload_hash"], body["pow_nonce"], required):
        raise Rejected("pow", 429, f"preuve de travail insuffisante ({required} bits exigés)")

    if hklib.payload_hash(logs) != body["payload_hash"]:
        raise Rejected("hash", 422, "payload_hash ne correspond pas au tableau logs canonique")

    try:
        fingerprint = hklib.key_fingerprint(body["public_key"])
    except ValueError:
        fingerprint = ""
    if not trusted_fingerprint or not compare_digest(fingerprint, trusted_fingerprint):
        raise Rejected("key", 403, "clé publique non reconnue")

    # L'empreinte vient d'être égale à celle de confiance : cette clé EST la clé du générateur.
    try:
        public_key = hklib.load_public_key(body["public_key"])
    except (ValueError, UnsupportedAlgorithm):
        raise Rejected("signature", 403, "clé publique inutilisable") from None
    if not hklib.verify_signature(public_key, logs, body["signature"]):
        raise Rejected("signature", 403, "signature invalide")

    skew = (now_utc - datetime.fromisoformat(body["created_at"])).total_seconds()
    if abs(skew) > CLOCK_TOLERANCE_S:
        raise Rejected("clock", 422, f"created_at décalé de {skew:.0f} s (tolérance {CLOCK_TOLERANCE_S} s)")
    return count


# --- processus de calcul : contrôles 1 à 6 et nettoyage, hors de la boucle asyncio ---------------

ENVELOPE = ("batch_id", "created_at", "source_module", "payload_hash", "pow_nonce", "pow_difficulty")
_worker: dict[str, Any] = {}


def worker_init(settings: dict[str, str]) -> None:
    """Réglages d'un processus de calcul : empreinte de confiance, clés HMAC et maîtresse, base."""
    _worker.update(settings)


def _worker_db() -> psycopg.Connection:
    conn = _worker.get("db")
    if conn is None or conn.closed or conn.broken:
        conn = _worker["db"] = psycopg.connect(_worker["db_dsn"], autocommit=True)
    return conn


def _retry_once(operation: Any) -> Any:
    """Opération sans effet partiel (lecture, ou INSERT d'une seule ligne) : une connexion coupée par un
    redémarrage de la base n'apparaît qu'à l'usage ; on se reconnecte et on rejoue une fois."""
    try:
        return operation(_worker_db())
    except psycopg.OperationalError:
        _worker["db"] = None
        return operation(_worker_db())


def process_batch(raw: bytes, window_total: int, now_iso: str, client_ip: str) -> dict[str, Any]:
    """Dans un processus de calcul : les 7 contrôles, le nettoyage et la transaction d'enregistrement.

    Un refus n'écrit qu'une ligne dans `rejections`. Renvoie le verdict et de quoi tenir les métriques.
    """
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError):
        body = None
    fields = body if isinstance(body, dict) else {}
    logs, source, batch_id = fields.get("logs"), fields.get("source_module"), fields.get("batch_id")
    source = source if isinstance(source, str) else ""
    batch_id = batch_id if isinstance(batch_id, str) and len(batch_id) <= 64 else None
    result = {"received": len(logs) if isinstance(logs, list) else 0}
    hmac_key = _worker["hmac_key"]
    try:
        check_batch(body, _worker["fingerprint"], window_total, datetime.fromisoformat(now_iso))
        if _retry_once(lambda c: c.execute("SELECT 1 FROM accepted_batches WHERE batch_id = %s", (batch_id,)).fetchone()):
            # Évite de nettoyer un lot déjà accepté ; l'INSERT ci-dessous reste l'arbitre du rejeu.
            raise Rejected("replay", 409, "batch_id déjà accepté")
        conn = _worker_db()
        data_keys = sanitize.subject_keys(conn, {sanitize.pseudonym(hmac_key, e["subject_id"]) for e in logs},
                                          _worker["master_key"])
        prepared = _prepare(body, hmac_key, data_keys)
        with conn.transaction():
            # Contrôle 7 : la clé primaire rend la réservation atomique ; un second envoi simultané
            # attend la fin de cette transaction puis ne réserve rien.
            if conn.execute("INSERT INTO accepted_batches (batch_id) VALUES (%s) ON CONFLICT DO NOTHING"
                            " RETURNING batch_id", (batch_id,)).fetchone() is None:
                raise Rejected("replay", 409, "batch_id déjà accepté")
            persist_batch(conn, prepared)
    except Rejected as rejected:
        record_rejection(source, batch_id, client_ip, hmac_key, rejected)
        return {**result, "rejected": (rejected.cause, rejected.http_code, rejected.detail)}
    return {**result, "batch_id": batch_id, "events": len(logs), "redactions": prepared["redactions"]}


def _prepare(body: dict[str, Any], hmac_key: str, data_keys: dict[str, bytes | None]) -> dict[str, Any]:
    """Partie 3, sans écriture : Merkle sur les événements reçus, nettoyage, objet archivé et manifeste."""
    logs, batch_id = body["logs"], body["batch_id"]
    leaves = hklib.merkle_leaves(logs)
    root = hklib.merkle_root(leaves)
    clean = sanitize.sanitize_batch(logs, hmac_key, data_keys, leaves)
    fingerprint = hklib.key_fingerprint(body["public_key"])
    archive = hklib.canonical_json({
        "batch_id": batch_id, "created_at": body["created_at"], "source_module": body["source_module"],
        "key_fingerprint": fingerprint, "payload_hash": body["payload_hash"], "merkle_root": root,
        "events": clean.archived})
    manifest = hklib.canonical_json({
        "batch_id": batch_id, "object_key": storage.object_key(batch_id), "object_sha256": hklib.sha256_hex(archive),
        "payload_hash": body["payload_hash"], "merkle_root": root, "leaves": [leaf.hex() for leaf in leaves]})
    return {"batch": {name: body[name] for name in ENVELOPE}, "events": len(logs), "rows": clean.rows,
            "archive": archive, "manifest": manifest, "merkle_root": root, "fingerprint": fingerprint,
            "redactions": dict(clean.redactions)}


def persist_batch(conn: psycopg.Connection, prepared: dict[str, Any]) -> None:
    """Partie 3 : ranger (Hot + file vers N1/N2/N3) et chaîner un lot nettoyé par `_prepare`.

    Appelée dans la transaction qui réserve `batch_id` : une exception annule tout et libère le batch_id.
    """
    batch = prepared["batch"]
    storage.insert_events(conn, batch["batch_id"], prepared["rows"])
    storage.enqueue(conn, batch["batch_id"], prepared["archive"], prepared["manifest"])
    storage.append_custody(conn, batch, prepared["events"], prepared["merkle_root"],  # en dernier : verrou court
                           prepared["fingerprint"])


def record_rejection(source_module: str, batch_id: str | None, client_ip: str, hmac_key: str,
                     rejected: Rejected) -> None:
    """Preuve minimale : date, batch_id, cause, code, expéditeur pseudonymisé. Jamais le contenu du lot."""
    sender = hklib.pseudonym(hmac_key, f"{source_module}|{client_ip}")
    try:
        _retry_once(lambda conn: conn.execute(
            "INSERT INTO rejections (batch_id, sender_pseudo, cause, http_code) VALUES (%s, %s, %s, %s)",
            (batch_id, sender, rejected.cause, rejected.http_code)))
    except psycopg.Error:  # le refus reste renvoyé au client ; la perte de preuve est journalisée
        log.exception("rejet non enregistré dans rejections (cause=%s)", rejected.cause)


# --- route (processus principal) ------------------------------------------------------------

async def ingest(request: Request, metrics: Any) -> JSONResponse:
    raw = await request.body()
    started = time.perf_counter()  # réception complète du lot
    client_ip = request.client.host if request.client else ""
    arriving = raw.count(b'"log_id"')  # estimation immédiate des événements du lot, avant toute analyse
    now = time.monotonic()
    window.add(arriving, now)
    publish_window(metrics)
    result = await asyncio.get_running_loop().run_in_executor(
        request.app.state.cpu, process_batch, raw, window.total(now) - arriving,
        datetime.now(timezone.utc).isoformat(), client_ip)
    metrics.logs_received.inc(result["received"])
    if "rejected" in result:
        cause, code, detail = result["rejected"]
        if cause != "structure":
            metrics.pow_validations.labels(result="rejected" if cause == "pow" else "accepted").inc()
        metrics.rejections.labels(cause=cause).inc()
        metrics.batches.labels(result="rejected").inc()
        return JSONResponse({"detail": detail, "cause": cause}, status_code=code)

    metrics.ingestion_seconds.observe(time.perf_counter() - started)
    storage.notify()
    for kind, count in result["redactions"].items():
        metrics.secret_redactions.labels(kind=kind).inc(count)
    metrics.pow_validations.labels(result="accepted").inc()
    metrics.batches.labels(result="accepted").inc()
    metrics.logs_accepted.inc(result["events"])
    return JSONResponse({"status": "accepted", "batch_id": result["batch_id"], "events": result["events"]},
                        status_code=202)
