"""Partie 4 : vérificateur d'intégrité de N1 et réparation automatique depuis N2 (ou N3).

À chaque passage, tous les objets N1 sont contrôlés par leur ETag (MD5 calculé par MinIO, comparé à celui
enregistré à l'écriture) ; le SHA-256 est recalculé pour les suspects et pour une rotation des moins
récemment relus, ce qui couvre aussi une altération faite hors de l'API S3.

Le hash attendu vient de `custody.storage` (écrit par la réplication à partir de l'objet en base),
jamais de N1. La copie saine est lue par son `version_id` enregistré : une nouvelle version posée
par-dessus sur N2/N3 ne peut pas servir de source.
"""

import asyncio
import hashlib
import io
import logging
import time
from datetime import datetime, timezone
from typing import Any

from minio import Minio
from minio.error import S3Error

from app import audit
from app.storage import BUCKET, object_key

log = logging.getLogger("hk2026.integrity")

ROTATION_LINKS = 100  # SHA-256 recalculé à chaque passage pour les moins récemment relus, en plus des suspects
MISSING = ("NoSuchKey", "NoSuchVersion")

lock = asyncio.Lock()
last_pass: dict[str, Any] = {"at": None, "objects_verified": 0, "corrupt": 0, "restored": 0, "duration_seconds": None,
                             "chain_valid": {"custody": None, "audit": None}}

CUSTODY_CHAIN_BREAKS = """
SELECT count(*) FROM (
  SELECT previous_hash, current_hash, lag(current_hash) OVER (ORDER BY seq) AS before,
         encode(sha256(convert_to(concat_ws(':', previous_hash, batch_id::text, payload_hash, merkle_root, created_at,
                source_module, pow_nonce::text, pow_difficulty::text), 'UTF8')), 'hex') AS recomputed
  FROM custody) AS link
WHERE current_hash <> recomputed OR previous_hash <> coalesce(before, repeat('0', 64))
"""


def read(client: Minio, key: str, version_id: str | None = None) -> bytes:
    response = client.get_object(BUCKET, key, version_id=version_id)
    try:
        return response.read()
    finally:
        response.close()
        response.release_conn()


def write(client: Minio, key: str, data: bytes) -> str | None:
    return client.put_object(BUCKET, key, io.BytesIO(data), len(data), content_type="application/json").version_id


def _list_n1(client: Minio) -> dict[str, str]:
    """ETag de la version courante de chaque lot sur N1 ; un objet supprimé n'y figure pas."""
    return {item.object_name: item.etag for item in client.list_objects(BUCKET, prefix="batches/", recursive=True)}


def _hash_n1(client: Minio, keys: list[str]) -> dict[str, str | None]:
    """SHA-256 de la version courante de chaque objet ; None s'il a disparu. Une panne de N1 lève une exception."""
    found: dict[str, str | None] = {}
    for key in keys:
        try:
            found[key] = hashlib.sha256(read(client, key)).hexdigest()
        except S3Error as exc:
            if exc.code not in MISSING:
                raise
            found[key] = None
    return found


async def _restore(app: Any, metrics: Any, batch_id: str, storage: dict, found: str | None) -> bool:
    pool, replicas = app.state.db, app.state.replicas
    key, expected = object_key(batch_id), storage["n1"]["sha256"]
    async with pool.connection() as conn, conn.transaction():
        incident = await (await conn.execute(
            "SELECT id FROM integrity_incidents WHERE batch_id = %s AND node = 'n1' AND status = 'open'",
            (batch_id,))).fetchone()
        if incident is None:  # première détection ; sinon on retente seulement la réparation
            incident = await (await conn.execute(
                "INSERT INTO integrity_incidents (batch_id, node, object_key, expected_sha256, found_sha256)"
                " VALUES (%s, 'n1', %s, %s, %s) RETURNING id", (batch_id, key, expected, found))).fetchone()
            await conn.execute("UPDATE custody SET integrity_status = 'corrupt' WHERE batch_id = %s", (batch_id,))
            await audit.append(conn, metrics, "integrity_incident", "failed", role="system", details={
                "incident_id": incident[0], "batch_id": batch_id, "node": "n1", "object_key": key,
                "expected_sha256": expected, "found_sha256": found})
            metrics.integrity_incidents.inc()
            log.warning("intégrité : objet N1 %s altéré (incident %s)", key, incident[0])
    incident_id = incident[0]

    for source in ("n2", "n3"):
        if source not in storage:
            continue
        try:
            data = await asyncio.to_thread(read, replicas[source], key, storage[source]["version_id"])
            if hashlib.sha256(data).hexdigest() != expected:
                continue
            version_id = await asyncio.to_thread(write, replicas["n1"], key, data)
            restored = await asyncio.to_thread(read, replicas["n1"], key, version_id)
        except Exception as exc:  # noqa: BLE001 - source ou N1 indisponible : essayer la suivante / au prochain passage
            log.warning("intégrité : restauration de %s depuis %s impossible (%s)", key, source, type(exc).__name__)
            continue
        if restored != data:
            continue
        async with pool.connection() as conn, conn.transaction():
            await conn.execute("UPDATE integrity_incidents SET status = 'restored', resolved_at = now() WHERE id = %s",
                               (incident_id,))
            await conn.execute(
                "UPDATE custody SET integrity_status = 'restored', last_verified_at = now(),"
                " storage = jsonb_set(storage, '{n1,version_id}', to_jsonb(%s::text)) WHERE batch_id = %s",
                (version_id, batch_id))
            await audit.append(conn, metrics, "restore", "success", role="system", details={
                "incident_id": incident_id, "batch_id": batch_id, "source": source, "target": "n1",
                "object_key": key, "version_id": version_id, "sha256": expected})
        metrics.restorations.labels(source=source, target="n1").inc()
        log.warning("intégrité : %s restauré depuis %s (incident %s clos)", key, source, incident_id)
        return True
    return False


async def verify(app: Any, metrics: Any) -> dict[str, Any]:
    """Un passage : contrôler tous les objets N1, recalculer le SHA-256 des suspects et d'une rotation,
    réparer ceux qui diffèrent, recalculer les deux chaînes."""
    async with lock:
        started = time.perf_counter()
        pool = app.state.db
        async with pool.connection() as conn:
            # shortcut: toute la chaîne est relue à chaque passage ; paginer au-delà de ~100 000 lots.
            links = await (await conn.execute(
                "SELECT batch_id::text, storage, last_verified_at IS NULL"
                " OR last_verified_at < now() - interval '60 seconds' FROM custody WHERE storage ? 'n1'")).fetchall()
            rotation = {b for (b,) in await (await conn.execute(
                "SELECT batch_id::text FROM custody WHERE storage ? 'n1' ORDER BY last_verified_at NULLS FIRST"
                " LIMIT %s", (ROTATION_LINKS,))).fetchall()}
        listed = await asyncio.to_thread(_list_n1, app.state.replicas["n1"])

        def suspect(batch_id: str, n1: dict) -> bool:  # absent de N1, ou ETag différent de celui écrit
            etag = listed.get(object_key(batch_id))
            return etag is None or ("etag" in n1 and etag != n1["etag"])

        to_hash = [(b, storage) for b, storage, _ in links if b in rotation or suspect(b, storage["n1"])]
        found = await asyncio.to_thread(_hash_n1, app.state.replicas["n1"], [object_key(b) for b, _ in to_hash])
        altered = [(b, storage) for b, storage in to_hash if found[object_key(b)] != storage["n1"]["sha256"]]
        altered_ids = {b for b, _ in altered}
        stamp = [b for b, _, stale in links if b not in altered_ids and (stale or b in rotation)]
        async with pool.connection() as conn:
            await conn.execute(
                "UPDATE custody SET last_verified_at = now(), integrity_status ="
                " CASE WHEN integrity_status = 'restored' THEN 'restored' ELSE 'valid' END"
                " WHERE batch_id = ANY(%s::uuid[])", (stamp,))
        restored = 0
        for batch_id, storage in altered:
            restored += await _restore(app, metrics, batch_id, storage, found[object_key(batch_id)])
        async with pool.connection() as conn:
            custody_ok = (await (await conn.execute(CUSTODY_CHAIN_BREAKS)).fetchone())[0] == 0
            audit_ok = await audit.chain_valid(conn)

        duration = time.perf_counter() - started
        metrics.integrity_objects_verified.inc(len(links))
        metrics.integrity_verification_seconds.observe(duration)
        metrics.integrity_last_verification.set(time.time())
        metrics.chain_valid.labels(chain="custody").set(int(custody_ok))
        metrics.chain_valid.labels(chain="audit").set(int(audit_ok))
        last_pass.update(at=datetime.now(timezone.utc), objects_verified=len(links), sha256_recomputed=len(to_hash),
                         corrupt=len(altered), restored=restored, duration_seconds=round(duration, 3),
                         chain_valid={"custody": custody_ok, "audit": audit_ok})
        return dict(last_pass)


async def run_forever(app: Any, metrics: Any) -> None:
    interval = min(app.state.settings.integrity_interval_s, 10)
    while True:
        started = time.monotonic()
        try:
            await verify(app, metrics)
        except Exception:  # noqa: BLE001 - N1 ou base indisponible : l'âge de la vérification grandit, visible
            log.exception("intégrité : passage interrompu")
        await asyncio.sleep(max(0.0, interval - (time.monotonic() - started)))


async def status(app: Any) -> dict[str, Any]:
    async with app.state.db.connection() as conn:
        counts = dict(await (await conn.execute(
            "SELECT status, count(*) FROM integrity_incidents GROUP BY status")).fetchall())
        recent = await (await conn.execute(
            "SELECT id, detected_at, batch_id::text, node, object_key, status, resolved_at FROM integrity_incidents"
            " ORDER BY id DESC LIMIT 20")).fetchall()
    iso = lambda value: value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if value else None  # noqa: E731
    return {
        "timestamp": iso(datetime.now(timezone.utc)),
        "interval_seconds": min(app.state.settings.integrity_interval_s, 10),
        "last_verification": {**last_pass, "at": iso(last_pass["at"])},
        "incidents": {state: counts.get(state, 0) for state in ("open", "restored", "failed")},
        "restorations": counts.get("restored", 0),
        "recent_incidents": [
            {"id": i, "detected_at": iso(d), "batch_id": b, "node": n, "object_key": k, "status": s, "resolved_at": iso(r)}
            for i, d, b, n, k, s, r in recent],
    }
