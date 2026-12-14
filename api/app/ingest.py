"""Partie 2 : POST /ingest/batch, les 7 contrôles dans l'ordre de SUJET.md.

Ordre : structure (422) → PoW (429) → hash (422) → clé (403) → signature (403) → fraîcheur (422) → rejeu (409).
Un refus n'écrit qu'une ligne dans `rejections` ; un lot accepté réserve son batch_id puis appelle
`persist_batch()` dans la même transaction.
"""

import json
import logging
import time
from collections import deque
from datetime import datetime, timezone
from hmac import compare_digest
from typing import Annotated, Any, Literal

from cryptography.exceptions import UnsupportedAlgorithm
from fastapi import Request
from fastapi.responses import JSONResponse
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from app import hklib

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


# shortcut: fenêtre propre au processus ; à partager (base, Redis...) si l'API passe à plusieurs workers.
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


def check_batch(body: Any, trusted_fingerprint: str, pow_window: PowWindow,
                now_mono: float, now_utc: datetime) -> dict[str, Any]:
    """Contrôles 1 à 6 sur le JSON reçu ; lève `Rejected` au premier échec. Le rejeu (7) demande la base."""
    try:
        Batch.model_validate(body)
    except ValidationError as exc:
        raise Rejected("structure", 422, f"structure invalide : {exc.error_count()} erreur(s)") from None

    logs = body["logs"]
    pow_window.add(len(logs), now_mono)  # lot courant compris
    required = pow_window.required_bits(now_mono)  # jamais body["pow_difficulty"]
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
    return body


# --- contrôle 7, enregistrement, route --------------------------------------------------------

async def persist_batch(conn: Any, batch: dict[str, Any]) -> None:
    """Partie 3 : nettoyer, ranger (Hot, N1, N2, N3) et chaîner le lot accepté.

    Appelée dans la transaction qui réserve `batch_id` : lever une exception annule l'acceptation
    et libère le batch_id. Ne rien écrire tant que les événements ne sont pas minimisés,
    pseudonymisés et masqués (SUJET.md, partie 3).
    """


async def record_rejection(pool: Any, body: Any, client_ip: str, hmac_key: str, rejected: Rejected) -> None:
    """Preuve minimale : date, batch_id, cause, code, expéditeur pseudonymisé. Jamais le contenu du lot."""
    fields = body if isinstance(body, dict) else {}
    source = fields.get("source_module")
    batch_id = fields.get("batch_id")
    sender = hklib.pseudonym(hmac_key, f"{source if isinstance(source, str) else ''}|{client_ip}")
    batch_id = batch_id if isinstance(batch_id, str) and len(batch_id) <= 64 else None
    try:
        async with pool.connection() as conn:
            await conn.execute(
                "INSERT INTO rejections (batch_id, sender_pseudo, cause, http_code) VALUES (%s, %s, %s, %s)",
                (batch_id, sender, rejected.cause, rejected.http_code))
    except Exception:  # noqa: BLE001 - le refus reste renvoyé au client ; la perte de preuve est journalisée
        log.exception("rejet non enregistré dans rejections (cause=%s)", rejected.cause)


async def ingest(request: Request, metrics: Any) -> JSONResponse:
    raw = await request.body()
    started = time.perf_counter()  # réception complète du lot
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError):
        body = None
    logs = body.get("logs") if isinstance(body, dict) else None
    if isinstance(logs, list):
        metrics.logs_received.inc(len(logs))

    app = request.app
    try:
        try:
            check_batch(body, app.state.settings.generator_key_fingerprint, window,
                        time.monotonic(), datetime.now(timezone.utc))
        finally:
            publish_window(metrics)
        async with app.state.db.connection() as conn, conn.transaction():
            # Contrôle 7 : la clé primaire rend la réservation atomique ; un second envoi simultané
            # attend la fin de cette transaction puis ne réserve rien.
            cur = await conn.execute(
                "INSERT INTO accepted_batches (batch_id) VALUES (%s) ON CONFLICT DO NOTHING RETURNING batch_id",
                (body["batch_id"],))
            if await cur.fetchone() is None:
                raise Rejected("replay", 409, "batch_id déjà accepté")
            await persist_batch(conn, body)
    except Rejected as rejected:
        if rejected.cause != "structure":
            metrics.pow_validations.labels(result="rejected" if rejected.cause == "pow" else "accepted").inc()
        metrics.rejections.labels(cause=rejected.cause).inc()
        metrics.batches.labels(result="rejected").inc()
        client_ip = request.client.host if request.client else ""
        await record_rejection(app.state.db, body, client_ip, app.state.settings.hmac_key, rejected)
        return JSONResponse({"detail": rejected.detail, "cause": rejected.cause}, status_code=rejected.http_code)

    metrics.ingestion_seconds.observe(time.perf_counter() - started)
    metrics.pow_validations.labels(result="accepted").inc()
    metrics.batches.labels(result="accepted").inc()
    metrics.logs_accepted.inc(len(logs))
    return JSONResponse({"status": "accepted", "batch_id": body["batch_id"], "events": len(logs)}, status_code=202)
