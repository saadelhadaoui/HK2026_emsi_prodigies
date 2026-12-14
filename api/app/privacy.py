"""Partie 5 : crypto-effacement d'un sujet et statut d'effacement.

Effacer = détruire la clé de données du sujet. Les objets WORM, leurs hash, Merkle et la chaîne de garde
ne changent pas ; seul le texte masqué de la base Hot (non WORM, 24 h) est vidé pour ce sujet.
"""

from datetime import timezone
from typing import Any

from fastapi import Request
from fastapi.responses import JSONResponse

from app import audit, hklib
from app.forensics import ERASED, approvals, jury_ok


async def _refuse(request: Request, metrics: Any, pseudo: str, status: int, detail: str, result: str) -> JSONResponse:
    metrics.privacy_erasure.labels(result="failed").inc()
    async with request.app.state.db.connection() as conn, conn.transaction():
        await audit.append(conn, metrics, "erase", result, role="jury",
                           details={"subject_pseudo": pseudo, "cause": detail})
    return JSONResponse({"detail": detail}, status_code=status)


async def erase(request: Request, subject_id: str, metrics: Any) -> JSONResponse:
    pseudo = hklib.pseudonym(request.app.state.settings.hmac_key, subject_id)
    if not jury_ok(request):
        return await _refuse(request, metrics, pseudo, 401, "Authorization: Bearer <HK_JURY_TOKEN> requis", "denied")
    if approvals(request) is not True:
        return await _refuse(request, metrics, pseudo, 403, "X-HK-Approval-A et X-HK-Approval-B requis", "denied")

    async with request.app.state.db.connection() as conn, conn.transaction():
        row = await (await conn.execute(
            "SELECT wrapped_key, destroyed_at, destroyed_key_ref FROM subject_keys WHERE subject_pseudo = %s FOR UPDATE",
            (pseudo,))).fetchone()
        if row is not None and row[1] is None:
            key_ref = hklib.sha256_hex(bytes(row[0]))
            destroyed_at = (await (await conn.execute(
                "UPDATE subject_keys SET wrapped_key = NULL, destroyed_at = now(), destroyed_key_ref = %s"
                " WHERE subject_pseudo = %s RETURNING destroyed_at", (key_ref, pseudo))).fetchone())[0]
            masked = (await conn.execute("UPDATE events SET content_masked = %s WHERE subject_pseudo = %s",
                                         (ERASED, pseudo))).rowcount
            await audit.append(conn, metrics, "erase", "success", role="jury", details={
                "subject_pseudo": pseudo, "key_ref": key_ref, "hot_events_masked": masked})
    if row is None:
        return await _refuse(request, metrics, pseudo, 404, "aucune donnée pour ce sujet", "failed")
    if row[1] is not None:  # déjà effacé : rien à détruire, la preuve existe déjà
        return JSONResponse({"erased": True, "already_erased": True, "erased_at": row[1].astimezone(timezone.utc)
                             .isoformat(), "key_ref": row[2]})
    metrics.privacy_erasure.labels(result="success").inc()
    return JSONResponse({"erased": True, "erased_at": destroyed_at.astimezone(timezone.utc).isoformat(),
                         "key_ref": key_ref})


async def status(request: Request, subject_id: str) -> JSONResponse:
    """Effacé ou non, sans révéler si le sujet est connu ni son pseudonyme."""
    pseudo = hklib.pseudonym(request.app.state.settings.hmac_key, subject_id)
    async with request.app.state.db.connection() as conn:
        row = await (await conn.execute(
            "SELECT destroyed_at, destroyed_key_ref FROM subject_keys WHERE subject_pseudo = %s"
            " AND destroyed_at IS NOT NULL", (pseudo,))).fetchone()
    if row is None:
        return JSONResponse({"erased": False})
    return JSONResponse({"erased": True, "erased_at": row[0].astimezone(timezone.utc).isoformat(), "key_ref": row[1]})
