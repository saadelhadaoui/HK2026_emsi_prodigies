"""Journal d'audit chaîné (parties 4 et 5).

current_hash = SHA256(previous_hash + canonical_json(contenu)), avec
contenu = {"action", "at" (ISO 8601 UTC), "case_id", "details", "reason", "result", "role"}.
La première ligne a 64 « 0 » comme previous_hash. Jamais de donnée personnelle en clair dans une ligne.
"""

from datetime import datetime, timezone
from typing import Any

from psycopg.types.json import Jsonb

from app import hklib

AUDIT_LOCK = 20260005  # pg_advisory_xact_lock : une ligne à la fois prend la tête du journal


def line_hash(previous_hash: str, action: str, at: datetime, role: str | None, case_id: str | None,
              reason: str | None, result: str, details: dict[str, Any]) -> str:
    content = {"action": action, "at": at.astimezone(timezone.utc).isoformat(), "case_id": case_id,
               "details": details, "reason": reason, "result": result, "role": role}
    return hklib.sha256_hex(previous_hash.encode() + hklib.canonical_json(content))


async def append(conn: Any, metrics: Any, action: str, result: str, *, role: str | None = None,
                 case_id: str | None = None, reason: str | None = None, details: dict[str, Any] | None = None) -> None:
    """À appeler dans une transaction : le verrou est gardé jusqu'au COMMIT."""
    details = details or {}
    await conn.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_LOCK,))
    head = await (await conn.execute("SELECT current_hash FROM audit_log ORDER BY seq DESC LIMIT 1")).fetchone()
    previous = head[0] if head else hklib.GENESIS_HASH
    at = datetime.now(timezone.utc)
    current = line_hash(previous, action, at, role, case_id, reason, result, details)
    await conn.execute(
        "INSERT INTO audit_log (at, action, role, case_id, reason, result, details, previous_hash, current_hash)"
        " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
        (at, action, role, case_id, reason, result, Jsonb(details), previous, current))
    metrics.audit_entries.labels(action=action, result=result).inc()


async def chain_valid(conn: Any) -> bool:
    rows = await (await conn.execute(
        "SELECT previous_hash, current_hash, action, at, role, case_id, reason, result, details"
        " FROM audit_log ORDER BY seq")).fetchall()
    previous = hklib.GENESIS_HASH
    for prev, current, *content in rows:
        if prev != previous or current != line_hash(prev, *content):
            return False
        previous = current
    return True
