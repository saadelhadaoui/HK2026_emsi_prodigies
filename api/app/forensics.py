"""Partie 5 : recherche forensique sous contrôle d'accès, et lecture du journal d'audit.

Accès : X-HK-Role = investigator, X-HK-Case-ID non vide, X-HK-Reason de 20 à 300 caractères ; sinon 403 audité.
Contenu déchiffré seulement avec X-HK-Approval-A = HK_APPROVAL_A et X-HK-Approval-B = HK_APPROVAL_B.
Anti-export : 100 résultats par page au plus (au-delà : 403) ; 1 000 résultats par dossier sur une heure
glissante (au-delà : 429). Chaque recherche, refus, déchiffrement et export bloqué ajoute une ligne d'audit.
"""

import asyncio
import json
import re
from datetime import datetime, timezone
from hmac import compare_digest
from typing import Any

from fastapi import Request
from fastapi.responses import JSONResponse

from app import audit, hklib, sanitize
from app.integrity import read
from app.storage import object_key

PAGE_MAX = 100
CASE_QUOTA_PER_HOUR = 1000
ERASED = "[ERASED]"
QUERY_KINDS = (
    ("uuid", re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")),  # log_id ou batch_id
    ("ip_pseudo", re.compile(r"^[0-9a-f]{16}$")),
    ("hash", re.compile(r"^[0-9a-f]{64}$")),  # feuille, payload_hash, racine Merkle ou maillon de garde
)
WHERE = {
    "uuid": "e.log_id = %(q)s::uuid OR e.batch_id = %(q)s::uuid",
    "ip_pseudo": "e.src_ip_pseudo = %(q)s OR e.dst_ip_pseudo = %(q)s",
    "hash": "e.leaf_hash = %(q)s OR e.batch_id IN (SELECT batch_id FROM custody"
            " WHERE payload_hash = %(q)s OR merkle_root = %(q)s OR current_hash = %(q)s)",
}


# --- contrôle d'accès ---------------------------------------------------------------------------

def _same(given: str | None, expected: str) -> bool:
    return bool(given and expected) and compare_digest(given.encode(), expected.encode())


def jury_ok(request: Request) -> bool:
    token = request.app.state.settings.jury_token
    return bool(token) and _same(request.headers.get("authorization"), f"Bearer {token}")


def approvals(request: Request) -> bool | None:
    """None : aucune approbation fournie ; True : les deux sont valides ; False : absente ou fausse."""
    a, b = request.headers.get("x-hk-approval-a"), request.headers.get("x-hk-approval-b")
    if a is None and b is None:
        return None
    settings = request.app.state.settings
    return _same(a, settings.approval_a) and _same(b, settings.approval_b)


def _who(request: Request) -> dict[str, str | None]:
    h = request.headers
    return {"role": (h.get("x-hk-role") or "")[:64] or None,
            "case_id": (h.get("x-hk-case-id") or "").strip()[:128] or None,
            "reason": (h.get("x-hk-reason") or "").strip()[:300] or None}


def investigator_denial(request: Request) -> str | None:
    h = request.headers
    if h.get("x-hk-role") != "investigator":
        return "role"
    if not (h.get("x-hk-case-id") or "").strip():
        return "case"
    if not 20 <= len((h.get("x-hk-reason") or "").strip()) <= 300:
        return "reason"
    return None


async def _audit(request: Request, metrics: Any, action: str, result: str, details: dict) -> None:
    async with request.app.state.db.connection() as conn, conn.transaction():
        await audit.append(conn, metrics, action, result, **_who(request), details=details)


async def deny(request: Request, metrics: Any, reason: str, status: int = 403, action: str = "forensic_denied",
               detail: str = "accès refusé") -> JSONResponse:
    metrics.forensic_access.labels(result="denied").inc()
    metrics.forensic_denials.labels(reason=reason).inc()
    await _audit(request, metrics, action, "denied", {"reason_code": reason, "route": request.url.path})
    return JSONResponse({"detail": detail, "reason": reason}, status_code=status)


def _page(request: Request) -> tuple[int, int]:
    """(page, taille) ; ValueError si invalides. Une taille > PAGE_MAX est traitée comme un export."""
    page, size = int(request.query_params.get("page", 1)), int(request.query_params.get("page_size", 20))
    if page < 1 or size < 1:
        raise ValueError
    return page, size


# --- preuve -----------------------------------------------------------------------------------

def _iso(value: datetime | None) -> str | None:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if value else None


def _link_valid(link: dict) -> bool:
    recomputed = hklib.custody_hash(link["previous_hash"], link["batch_id"], link["payload_hash"], link["merkle_root"],
                                    link["created_at"], link["source_module"], link["pow_nonce"], link["pow_difficulty"])
    return recomputed == link["current_hash"] and link["previous_hash"] == (link["before"] or hklib.GENESIS_HASH)


def _decrypt(archive: dict | None, keys: dict[str, bytes], index: int) -> dict | None:
    """Données personnelles d'un événement archivé ; None si sa clé a été détruite."""
    archived = archive["events"][index] if archive else None
    key = keys.get(archived["subject_pseudo"]) if archived else None
    if key is None or not archived["sealed"]:
        return None
    return json.loads(sanitize.unseal(key, archived["sealed"], archived["log_id"]))


async def search(request: Request, metrics: Any) -> JSONResponse:
    app = request.app
    if (denial := investigator_denial(request)) is not None:
        return await deny(request, metrics, denial)
    q = (request.query_params.get("q") or "").strip().lower()
    kind = next((name for name, pattern in QUERY_KINDS if pattern.match(q)), None)
    try:
        page, size = _page(request)
    except ValueError:
        kind = None
    if kind is None:
        return JSONResponse({"detail": "q = log_id, batch_id, IP pseudonymisée (16 hex) ou hash (64 hex) ;"
                                       " page et page_size entiers positifs"}, status_code=422)
    if size > PAGE_MAX:
        return await deny(request, metrics, "export", 403, "export", f"au plus {PAGE_MAX} résultats par page")
    async with app.state.db.connection() as conn:
        used = (await (await conn.execute(
            "SELECT coalesce(sum((details->>'results')::int), 0) FROM audit_log WHERE action = 'forensic_search'"
            " AND case_id = %s AND at > now() - interval '1 hour'", (_who(request)["case_id"],))).fetchone())[0]
        if used >= CASE_QUOTA_PER_HOUR:
            return await deny(request, metrics, "export", 429, "export",
                              f"quota du dossier atteint ({CASE_QUOTA_PER_HOUR} résultats par heure)")
        cur = await conn.execute(
            "SELECT e.log_id::text, e.batch_id::text, e.event_ts, e.source_type, e.source_node, e.src_ip_pseudo,"
            " e.dst_ip_pseudo, e.subject_pseudo, e.actor_pseudo, e.action, e.status, e.event_type, e.content_masked,"
            f" e.leaf_index, e.leaf_hash, count(*) OVER () AS total FROM events e WHERE {WHERE[kind]}"
            " ORDER BY e.received_at DESC, e.batch_id, e.leaf_index LIMIT %(size)s OFFSET %(offset)s",
            {"q": q, "size": size, "offset": (page - 1) * size})
        rows = [dict(zip([c.name for c in cur.description], row)) for row in await cur.fetchall()]
        batch_ids = sorted({r["batch_id"] for r in rows})
        cur = await conn.execute(
            "SELECT c.batch_id::text, c.source_module, c.received_at, c.storage, c.signature_valid, c.integrity_status,"
            " c.merkle_root, c.previous_hash, c.current_hash, c.payload_hash, c.created_at, c.pow_nonce,"
            " c.pow_difficulty, c.event_count, (SELECT p.current_hash FROM custody p WHERE p.seq < c.seq"
            " ORDER BY p.seq DESC LIMIT 1) AS before FROM custody c WHERE c.batch_id = ANY(%s::uuid[])", (batch_ids,))
        links = {row[0]: dict(zip([c.name for c in cur.description], row)) for row in await cur.fetchall()}
        leaves = dict(await (await conn.execute(
            "SELECT batch_id::text, array_agg(leaf_hash ORDER BY leaf_index) FROM events"
            " WHERE batch_id = ANY(%s::uuid[]) GROUP BY batch_id", (batch_ids,))).fetchall())
        wrapped = dict(await (await conn.execute(
            "SELECT subject_pseudo, wrapped_key FROM subject_keys WHERE subject_pseudo = ANY(%s)",
            (sorted({r["subject_pseudo"] for r in rows}),))).fetchall())

    approved = approvals(request)
    decrypted: dict[tuple[str, int], dict | None] = {}
    if approved and rows:
        master, replicas = app.state.settings.master_key, app.state.replicas
        keys = {p: sanitize.unwrap_key(master, p, bytes(w)) for p, w in wrapped.items() if w is not None}

        async def archive(batch_id: str) -> tuple[str, dict | None]:
            n1 = links[batch_id]["storage"].get("n1")  # version vérifiée par la partie 4
            if not n1:
                return batch_id, None
            return batch_id, json.loads(await asyncio.to_thread(read, replicas["n1"], object_key(batch_id),
                                                                n1["version_id"]))

        archives = dict(await asyncio.gather(*(archive(b) for b in batch_ids)))
        for r in rows:
            decrypted[(r["batch_id"], r["leaf_index"])] = _decrypt(archives[r["batch_id"]], keys, r["leaf_index"])

    results = []
    for r in rows:
        link, batch_leaves = links[r["batch_id"]], leaves[r["batch_id"]]
        siblings = hklib.merkle_proof([bytes.fromhex(h) for h in batch_leaves], r["leaf_index"])
        erased = r["subject_pseudo"] in wrapped and wrapped[r["subject_pseudo"]] is None
        view = {"timestamp": _iso(r["event_ts"]), "source_type": r["source_type"], "source_node": r["source_node"],
                "action": r["action"], "status": r["status"], "event_type": r["event_type"],
                "src_ip_pseudo": r["src_ip_pseudo"], "dst_ip_pseudo": r["dst_ip_pseudo"],
                "subject_pseudo": r["subject_pseudo"], "actor_pseudo": r["actor_pseudo"], "text": r["content_masked"]}
        if approved:
            view["decrypted"] = ERASED if erased else decrypted.get((r["batch_id"], r["leaf_index"]))
        results.append({
            "query": q,
            "log": {"log_id": r["log_id"], "content": json.dumps(view, ensure_ascii=False)},
            "merkle_proof": {"leaf_hash": r["leaf_hash"], "siblings": siblings, "root": link["merkle_root"],
                             "valid": len(batch_leaves) == link["event_count"]
                             and hklib.verify_merkle_proof(r["leaf_hash"], siblings, link["merkle_root"])},
            "custody": {"batch_id": r["batch_id"], "source_module": link["source_module"],
                        "received_at": _iso(link["received_at"]), "storage_nodes": sorted(link["storage"]),
                        "chain_valid": _link_valid(link), "signature_valid": link["signature_valid"],
                        "integrity_status": "erased" if erased else link["integrity_status"]},
        })

    metrics.forensic_access.labels(result="allowed").inc()
    await _audit(request, metrics, "forensic_search", "allowed",
                 {"q": q, "kind": kind, "page": page, "results": len(results), "decrypted": bool(approved)})
    if approved:
        await _audit(request, metrics, "forensic_decrypt", "allowed", {"q": q, "results": len(results)})
    elif approved is False:  # une seule approbation, ou une fausse : le contenu reste masqué
        metrics.forensic_denials.labels(reason="approval").inc()
        await _audit(request, metrics, "forensic_denied", "denied", {"reason_code": "approval", "route": request.url.path})
    if not results:
        return JSONResponse({"detail": "aucun résultat", "query": q, "page": page}, status_code=404)
    # La racine reprend le premier résultat pour être conforme à forensic-proof.schema.json.
    return JSONResponse({**results[0], "page": page, "page_size": size, "total": rows[0]["total"],
                         "decrypted": bool(approved), "results": results})


# --- GET /audit/access ------------------------------------------------------------------------

AUDIT_FILTERS = {"action": "action = %s", "result": "result = %s", "case_id": "case_id = %s",
                 "since": "at >= %s::timestamptz", "until": "at < %s::timestamptz"}


async def audit_access(request: Request, metrics: Any) -> JSONResponse:
    if request.headers.get("x-hk-role") != "investigator":
        return await deny(request, metrics, "role")
    try:
        page, size = _page(request)
        for name in ("since", "until"):
            if request.query_params.get(name):
                datetime.fromisoformat(request.query_params[name])
    except ValueError:
        return JSONResponse({"detail": "page, page_size entiers positifs ; since/until en ISO 8601"}, status_code=422)
    if size > PAGE_MAX:
        return await deny(request, metrics, "export", 403, "export", f"au plus {PAGE_MAX} lignes par page")
    used = {name: value for name, value in request.query_params.items() if name in AUDIT_FILTERS and value}
    where = " AND ".join(AUDIT_FILTERS[name] for name in used) or "true"
    async with request.app.state.db.connection() as conn:
        rows = await (await conn.execute(
            "SELECT seq, at, action, role, case_id, reason, result, details, previous_hash, current_hash,"
            f" count(*) OVER () FROM audit_log WHERE {where} ORDER BY seq DESC LIMIT %s OFFSET %s",
            (*used.values(), size, (page - 1) * size))).fetchall()
    names = ("seq", "at", "action", "role", "case_id", "reason", "result", "details", "previous_hash", "current_hash")
    entries = [{**dict(zip(names, row)), "at": _iso(row[1])} for row in rows]
    await _audit(request, metrics, "audit_access", "allowed", {"filters": used, "page": page, "results": len(entries)})
    return JSONResponse({"page": page, "page_size": size, "total": rows[0][-1] if rows else 0, "entries": entries})
