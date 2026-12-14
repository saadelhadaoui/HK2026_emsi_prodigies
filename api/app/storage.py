"""Partie 3 : chaîne de garde, file de réplication persistante vers N1/N2/N3, GET /storage/status.

La transaction d'ingestion écrit `events`, l'objet archivé (table `archive_outbox`), une ligne de
`replication_queue` par nœud et le maillon `custody`. Un travailleur par nœud vide ensuite sa file :
un nœud en panne n'arrête ni l'ingestion ni les deux autres.
"""

import asyncio
import hashlib
import io
import logging
import time
from datetime import datetime, timezone
from typing import Any

import urllib3
from minio import Minio

from app import hklib

log = logging.getLogger("hk2026.storage")

BUCKET = "logs"
NODES = ("n1", "n2", "n3")
WORM_NODES = ("n2", "n3")
HOSTS = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}
CHAIN_LOCK = 20260003  # pg_advisory_xact_lock : un seul lot à la fois prend la tête de la chaîne
RETRY_DELAY_S = 2
BATCH_SIZE = 20

wake = {node: asyncio.Event() for node in NODES}
last_sync: dict[str, datetime | None] = {node: None for node in NODES}


def object_key(batch_id: str) -> str:
    return f"batches/{batch_id}.json"


def manifest_key(batch_id: str) -> str:
    return f"manifests/{batch_id}.json"


# --- dans la transaction d'ingestion (processus de calcul, connexion synchrone) ------------------

def insert_events(conn: Any, batch_id: str, rows: list[tuple]) -> None:
    with conn.cursor() as cur:
        with cur.copy(
                "COPY events (log_id, event_ts, source_type, source_node, src_ip_pseudo, dst_ip_pseudo,"
                " subject_pseudo, actor_pseudo, action, status, event_type, content_masked, leaf_index, leaf_hash,"
                " batch_id) FROM STDIN") as copy:
            for row in rows:
                copy.write_row((*row, batch_id))


def enqueue(conn: Any, batch_id: str, archive: bytes, manifest: bytes) -> str:
    sha = hklib.sha256_hex(archive)
    conn.execute("INSERT INTO archive_outbox (batch_id, object, object_sha256, manifest) VALUES (%s, %s, %s, %s)",
                       (batch_id, archive, sha, manifest))
    with conn.cursor() as cur:
        cur.executemany("INSERT INTO replication_queue (batch_id, node) VALUES (%s, %s)",
                              [(batch_id, node) for node in NODES])
    return sha


def append_custody(conn: Any, batch: dict[str, Any], event_count: int, merkle_root: str,
                   fingerprint: str) -> str:
    """Maillon suivant ; le verrou est gardé jusqu'au COMMIT, donc deux lots n'ont jamais le même parent."""
    conn.execute("SELECT pg_advisory_xact_lock(%s)", (CHAIN_LOCK,))
    head = conn.execute("SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1").fetchone()
    previous = head[0] if head else hklib.GENESIS_HASH
    current = hklib.custody_hash(previous, batch["batch_id"], batch["payload_hash"], merkle_root, batch["created_at"],
                                 batch["source_module"], batch["pow_nonce"], batch["pow_difficulty"])
    conn.execute(
        "INSERT INTO custody (batch_id, source_module, key_fingerprint, created_at, event_count, payload_hash,"
        " merkle_root, previous_hash, current_hash, signature_valid, pow_nonce, pow_difficulty)"
        " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, true, %s, %s)",
        (batch["batch_id"], batch["source_module"], fingerprint, batch["created_at"], event_count,
         batch["payload_hash"], merkle_root, previous, current, batch["pow_nonce"], batch["pow_difficulty"]))
    return current


def notify() -> None:
    for event in wake.values():
        event.set()


# --- réplication -----------------------------------------------------------------------------

def clients(user: str, password: str) -> dict[str, Minio]:
    # Délais courts et aucune relance cachée : la file gère elle-même les nouvelles tentatives.
    http = urllib3.PoolManager(timeout=urllib3.Timeout(connect=2, read=10), retries=False, maxsize=8)
    return {node: Minio(HOSTS[node], access_key=user, secret_key=password, secure=False, http_client=http)
            for node in NODES}


def _put(client: Minio, node: str, batch_id: str, archive: bytes, manifest: bytes) -> tuple[str | None, str]:
    result = client.put_object(BUCKET, object_key(batch_id), io.BytesIO(archive), len(archive),
                               content_type="application/json")
    if result.etag != hashlib.md5(archive, usedforsecurity=False).hexdigest():  # copie vérifiée par le nœud
        raise OSError(f"{node} : ETag inattendu pour {object_key(batch_id)}")
    if node in WORM_NODES:
        client.put_object(BUCKET, manifest_key(batch_id), io.BytesIO(manifest), len(manifest),
                          content_type="application/json")
    return result.version_id, result.etag


async def _replicate_due(pool: Any, client: Minio, metrics: Any, node: str) -> bool:
    """Copie les objets dus vers `node` ; vrai s'il en reste probablement d'autres."""
    async with pool.connection() as conn:
        due = await (await conn.execute(
            "SELECT q.batch_id::text, o.object, o.manifest, o.object_sha256 FROM replication_queue q"
            " JOIN archive_outbox o USING (batch_id) WHERE q.node = %s AND q.next_attempt_at <= now()"
            " ORDER BY q.enqueued_at LIMIT %s", (node, BATCH_SIZE))).fetchall()
    for batch_id, archive, manifest, sha in due:
        try:
            version_id, etag = await asyncio.to_thread(_put, client, node, batch_id, bytes(archive), bytes(manifest))
        except Exception as exc:  # noqa: BLE001 - nœud indisponible : on réessaiera, sans bloquer les autres
            metrics.replication_writes.labels(node=node, result="failed").inc()
            log.warning("réplication %s du lot %s : %s", node, batch_id, type(exc).__name__)
            async with pool.connection() as conn:
                await conn.execute(
                    "UPDATE replication_queue SET attempts = attempts + 1, last_error = %s,"
                    " next_attempt_at = now() + make_interval(secs => %s) WHERE batch_id = %s AND node = %s",
                    (type(exc).__name__, RETRY_DELAY_S, batch_id, node))
            return False
        metrics.replication_writes.labels(node=node, result="ok").inc()
        async with pool.connection() as conn, conn.transaction():
            # Verrou sur l'objet en attente : le dernier nœud servi voit les autres terminés et le supprime.
            await conn.execute("SELECT 1 FROM archive_outbox WHERE batch_id = %s FOR UPDATE", (batch_id,))
            await conn.execute(
                "UPDATE custody SET storage = storage || jsonb_build_object(%s::text,"
                " jsonb_build_object('key', %s::text, 'version_id', %s::text, 'sha256', %s::text, 'etag', %s::text))"
                " WHERE batch_id = %s", (node, object_key(batch_id), version_id, sha, etag, batch_id))
            await conn.execute("DELETE FROM replication_queue WHERE batch_id = %s AND node = %s", (batch_id, node))
            await conn.execute("DELETE FROM archive_outbox o WHERE batch_id = %s AND NOT EXISTS"
                               " (SELECT 1 FROM replication_queue q WHERE q.batch_id = o.batch_id)", (batch_id,))
        last_sync[node] = datetime.now(timezone.utc)
    return len(due) == BATCH_SIZE


async def queue_state(pool: Any) -> dict[str, tuple[int, float]]:
    """Par nœud : (objets en attente, âge en secondes du plus ancien)."""
    async with pool.connection() as conn:
        rows = await (await conn.execute(
            "SELECT node, count(*), EXTRACT(EPOCH FROM now() - min(enqueued_at))::float8"
            " FROM replication_queue GROUP BY node")).fetchall()
    state = {node: (0, 0.0) for node in NODES}
    state.update({node: (count, max(age, 0.0)) for node, count, age in rows})
    return state


async def replicate_forever(app: Any, metrics: Any, node: str) -> None:
    pool, client = app.state.db, app.state.replicas[node]
    while True:
        wake[node].clear()
        more = False
        try:
            more = await _replicate_due(pool, client, metrics, node)
            pending, lag = (await queue_state(pool))[node]
            metrics.replication_pending.labels(node=node).set(pending)
            metrics.replication_lag.labels(node=node).set(lag)
        except Exception:  # noqa: BLE001 - base indisponible : on réessaie au tour suivant
            log.exception("réplication %s : tour interrompu", node)
        if not more:
            try:
                await asyncio.wait_for(wake[node].wait(), timeout=1.0)
            except TimeoutError:
                pass


# --- GET /storage/status -----------------------------------------------------------------------

def _scan(client: Minio, node: str) -> dict[str, Any]:
    # shortcut: listing complet à chaque appel ; à mettre en cache si les nœuds dépassent ~100 000 objets.
    objects = versions = size = 0
    for item in client.list_objects(BUCKET, recursive=True, include_version=True):
        if item.is_delete_marker:
            continue
        versions += 1
        if item.is_latest == "true":
            objects += 1
            size += item.size or 0
    mode = client.get_object_lock_config(BUCKET).mode if node in WORM_NODES else None
    return {"healthy": True, "object_count": objects, "version_count": versions, "size_bytes": size,
            "object_lock_mode": mode}


async def status(app: Any) -> dict[str, Any]:
    async def node_status(node: str) -> dict[str, Any]:
        started = time.perf_counter()
        try:
            return await asyncio.wait_for(asyncio.to_thread(_scan, app.state.replicas[node], node), timeout=5)
        except Exception as exc:  # noqa: BLE001
            log.warning("statut %s indisponible (%s, %.1f s)", node, type(exc).__name__, time.perf_counter() - started)
            return {"healthy": False, "object_count": 0, "version_count": 0, "size_bytes": 0,
                    "object_lock_mode": "COMPLIANCE" if node in WORM_NODES else None}

    scans = await asyncio.gather(*(node_status(node) for node in NODES))
    queue = await queue_state(app.state.db)
    nodes = {}
    for node, scan in zip(NODES, scans):
        synced = last_sync[node]
        nodes[node] = {**scan, "replication_lag_seconds": queue[node][1],
                       "last_sync_at": synced.isoformat().replace("+00:00", "Z") if synced else None}
    return {"timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"), "nodes": nodes}
