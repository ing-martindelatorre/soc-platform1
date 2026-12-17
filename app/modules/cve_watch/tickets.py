"""
app/modules/cve_watch/tickets.py

Acceso a BD del módulo: productos vigilados (con sus activos del inventario),
tickets, historial y agregados para el panel. Lo usan el pipeline
(service.py) y la API del dashboard (api.py).
"""
from __future__ import annotations

from typing import Any

from psycopg2.extras import Json

from app.modules.cve_watch.config import (
    ALL_STATUSES, CATEGORIES, CLOSED_STATUSES, MIN_RESOLUTION_NOTE, OPEN_STATUSES,
)
from app.modules.cve_watch.matcher import is_escalation

# =============================================================================
# Productos vigilados
# =============================================================================

PRODUCT_FIELDS = ("name", "category", "cpes", "keywords", "exclude_keywords",
                  "inventory_patterns", "manual_versions", "min_cvss", "only_kev", "enabled", "notes")


def split_patterns(patterns: list[str] | None) -> tuple[list[str], list[str]]:
    """Patrones de inventario: "%SQL Server%" incluye, "!%Native Client%" excluye."""
    include = [p for p in patterns or [] if not p.startswith("!")]
    exclude = [p[1:] for p in patterns or [] if p.startswith("!") and len(p) > 1]
    return include, exclude


def load_products(cur, only_enabled: bool = True) -> list[dict[str, Any]]:
    """Productos vigilados, cada uno con sus activos del inventario en 'assets'."""
    cur.execute("SELECT * FROM cve_watch_products" + (" WHERE enabled" if only_enabled else "") + " ORDER BY name")
    products = [dict(r) for r in cur.fetchall()]
    for p in products:
        p["min_cvss"] = float(p["min_cvss"]) if p["min_cvss"] is not None else None
        p["assets"] = []
        include, exclude = split_patterns(p["inventory_patterns"])
        if include:
            cur.execute(
                """
                SELECT source, asset, product, version, detail
                FROM tech_inventory
                WHERE product ILIKE ANY(%s) AND NOT product ILIKE ANY(%s)
                ORDER BY asset
                """,
                (include, exclude),
            )
            p["assets"] = [dict(r) for r in cur.fetchall()]
    return products


def _clean_list(value: Any, max_items: int = 50, max_len: int = 120) -> list[str]:
    if isinstance(value, str):
        value = value.replace(",", "\n").splitlines()
    out = [str(v).strip()[:max_len] for v in (value or []) if str(v).strip()]
    return list(dict.fromkeys(out))[:max_items]


def validate_product(body: dict[str, Any], partial: bool = False) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if "name" in body or not partial:
        name = str(body.get("name") or "").strip()
        if not name:
            raise ValueError("El nombre es obligatorio")
        out["name"] = name[:120]
    if "category" in body or not partial:
        cat = body.get("category") or "aplicaciones"
        if cat not in CATEGORIES:
            raise ValueError("Categoría inválida")
        out["category"] = cat
    if "cpes" in body:
        cpes = [c.lower() for c in _clean_list(body["cpes"])]
        for c in cpes:
            if c.count(":") != 1 or not all(c.split(":")):
                raise ValueError(f"CPE inválido «{c}»: usa el formato proveedor:producto (ej. sap:business_one)")
        out["cpes"] = cpes
    for key in ("keywords", "exclude_keywords", "inventory_patterns", "manual_versions"):
        if key in body:
            out[key] = _clean_list(body[key])
    if "min_cvss" in body:
        v = body["min_cvss"]
        if v in (None, ""):
            out["min_cvss"] = None
        else:
            try:
                v = float(v)
            except (TypeError, ValueError):
                raise ValueError("El CVSS mínimo debe ser un número")
            if not 0 <= v <= 10:
                raise ValueError("El CVSS mínimo debe estar entre 0 y 10")
            out["min_cvss"] = v
    if "only_kev" in body:
        out["only_kev"] = bool(body["only_kev"])
    if "enabled" in body:
        out["enabled"] = bool(body["enabled"])
    if "notes" in body:
        out["notes"] = (str(body["notes"] or "").strip()[:500]) or None
    if not partial and not (out.get("cpes") or out.get("keywords")):
        raise ValueError("Indica al menos un CPE o una palabra clave para reconocer el producto en NVD")
    return out


def create_product(cur, body: dict[str, Any]) -> dict[str, Any]:
    data = validate_product(body)
    cols = list(data)
    cur.execute(
        f"INSERT INTO cve_watch_products ({', '.join(cols)}) VALUES ({', '.join(['%s'] * len(cols))}) RETURNING *",
        [data[c] for c in cols],
    )
    return dict(cur.fetchone())


def update_product(cur, product_id: int, body: dict[str, Any]) -> dict[str, Any] | None:
    data = validate_product(body, partial=True)
    if not data:
        raise ValueError("Nada que actualizar")
    cols = ", ".join(f"{k} = %s" for k in data)
    cur.execute(f"UPDATE cve_watch_products SET {cols}, updated_at = NOW() WHERE id = %s RETURNING *",
                [*data.values(), product_id])
    row = cur.fetchone()
    if row and not (row["cpes"] or row["keywords"]):
        raise ValueError("El producto debe conservar al menos un CPE o una palabra clave")
    return dict(row) if row else None


def delete_product(cur, product_id: int) -> bool:
    cur.execute("DELETE FROM cve_watch_products WHERE id = %s", (product_id,))
    return cur.rowcount > 0


def products_with_counts(cur) -> list[dict[str, Any]]:
    products = load_products(cur, only_enabled=False)
    cur.execute(
        """
        SELECT (p->>'id')::bigint AS product_id, COUNT(*) FILTER (WHERE t.status IN %s) AS open_tickets
        FROM cve_tickets t, jsonb_array_elements(t.matched_products) p
        GROUP BY 1
        """,
        (OPEN_STATUSES,),
    )
    open_by_product = {r["product_id"]: r["open_tickets"] for r in cur.fetchall()}
    out = []
    for p in products:
        assets = p.pop("assets")
        versions = sorted({a["version"] for a in assets if a["version"]})
        p["asset_count"] = len({a["asset"] for a in assets})
        p["versions"] = versions[:30]
        p["sources"] = sorted({a["source"] for a in assets})
        p["open_tickets"] = open_by_product.get(p["id"], 0)
        out.append(p)
    return out


# =============================================================================
# Inventario (vista agregada para el panel)
# =============================================================================

def inventory_summary(cur, q: str = "", only_unwatched: bool = False,
                      excluded_vendors: list[str] | None = None, limit: int = 300) -> list[dict[str, Any]]:
    cur.execute(
        """
        WITH inv AS (
            SELECT product,
                   MIN(vendor) FILTER (WHERE COALESCE(vendor, '') <> '') AS vendor,
                   array_agg(DISTINCT source) AS sources,
                   COUNT(DISTINCT asset) AS assets,
                   (array_agg(DISTINCT version) FILTER (WHERE version <> ''))[1:12] AS versions
            FROM tech_inventory
            WHERE (%(q)s = '' OR product ILIKE %(like)s OR vendor ILIKE %(like)s OR asset ILIKE %(like)s)
            GROUP BY product
        )
        SELECT inv.*,
               (SELECT array_agg(p.name ORDER BY p.name) FROM cve_watch_products p
                WHERE inv.product ILIKE ANY(ARRAY(SELECT x FROM unnest(p.inventory_patterns) x WHERE x NOT LIKE '!%%'))
                  AND NOT inv.product ILIKE ANY(ARRAY(SELECT substr(x, 2) FROM unnest(p.inventory_patterns) x
                                                      WHERE x LIKE '!%%'))) AS watched_by
        FROM inv
        ORDER BY assets DESC, product
        """,
        {"q": q, "like": f"%{q}%"},
    )
    excluded = [v.lower() for v in excluded_vendors or []]
    out = []
    for r in cur.fetchall():
        r = dict(r)
        r["excluded"] = any(v in f"{r['vendor'] or ''} {r['product']}".lower() for v in excluded)
        if only_unwatched and (r["watched_by"] or r["excluded"]):
            continue
        out.append(r)
        if len(out) >= limit:
            break
    return out


def inventory_assets(cur, product: str) -> list[dict[str, Any]]:
    cur.execute(
        "SELECT source, asset, version, detail, last_seen FROM tech_inventory WHERE product = %s ORDER BY asset",
        (product,),
    )
    return [dict(r) for r in cur.fetchall()]


# =============================================================================
# Tickets
# =============================================================================

def add_event(cur, ticket_id: int, event_type: str, note: str | None = None, actor: str | None = None,
              from_status: str | None = None, to_status: str | None = None) -> None:
    cur.execute(
        """
        INSERT INTO cve_ticket_events (ticket_id, event_type, actor, from_status, to_status, note)
        VALUES (%s, %s, %s, %s, %s, %s)
        """,
        (ticket_id, event_type, actor, from_status, to_status, note),
    )


_TICKET_COLS = ("title", "description", "cvss_score", "cvss_version", "cvss_vector", "severity", "priority",
                "in_kev", "kev_ransomware", "kev_date_added", "kev_due_date", "kev_required_action",
                "published_at", "nvd_last_modified", "nvd_status", "category", "categories",
                "matched_products", "affected_assets", "match_method", "refs")
_JSON_COLS = {"matched_products", "affected_assets", "refs"}


def _values(match: dict[str, Any]) -> list[Any]:
    return [Json(match.get(c) or []) if c in _JSON_COLS else match.get(c) for c in _TICKET_COLS]


def upsert_ticket(cur, match: dict[str, Any]) -> tuple[int | None, str]:
    """
    Crea o actualiza el ticket del CVE. Devuelve (id, acción):
      created      → ticket nuevo (avisar)
      escalated    → ticket abierto que subió de prioridad (avisar)
      kev_closed   → ticket cerrado cuyo CVE entró a KEV (avisar una vez)
      updated      → datos actualizados sin cambio relevante
      skipped      → no existía y no es elegible (umbral/antigüedad)
    """
    cur.execute("SELECT id, status, priority, in_kev, cvss_score, affected_assets FROM cve_tickets "
                "WHERE cve_id = %s FOR UPDATE", (match["cve_id"],))
    row = cur.fetchone()

    if not row:
        if not match.get("eligible"):
            return None, "skipped"
        cols = ("cve_id",) + _TICKET_COLS
        cur.execute(
            f"INSERT INTO cve_tickets ({', '.join(cols)}) VALUES ({', '.join(['%s'] * len(cols))}) RETURNING id",
            [match["cve_id"], *_values(match)],
        )
        ticket_id = cur.fetchone()["id"]
        products = ", ".join(p["name"] for p in match["matched_products"])
        how = "CPE de NVD" if match["match_method"] == "cpe" else "palabra clave (NVD aún sin CPEs)"
        add_event(cur, ticket_id, "creado", f"Coincide con: {products} — por {how}", actor="sistema")
        return ticket_id, "created"

    ticket_id = row["id"]
    cur.execute(
        f"UPDATE cve_tickets SET {', '.join(f'{c} = %s' for c in _TICKET_COLS)}, updated_at = NOW() WHERE id = %s",
        [*_values(match), ticket_id],
    )

    is_open = row["status"] in OPEN_STATUSES
    new_kev = match["in_kev"] and not row["in_kev"]
    if new_kev and not is_open:
        add_event(cur, ticket_id, "escalado",
                  "CISA agregó este CVE al catálogo KEV (explotación activa) después del cierre. "
                  "Verificar que la mitigación siga vigente.", actor="sistema")
        return ticket_id, "kev_closed"
    if is_open and is_escalation(row["priority"], match["priority"]):
        note = "Entró al catálogo CISA KEV (explotación activa)" if new_kev else \
            f"Prioridad {row['priority']} → {match['priority']} (CVSS {match.get('cvss_score')})"
        add_event(cur, ticket_id, "escalado", note, actor="sistema")
        return ticket_id, "escalated"

    old_score = float(row["cvss_score"]) if row["cvss_score"] is not None else None
    old_assets = len(row["affected_assets"] or [])
    if old_score != match.get("cvss_score") or old_assets != len(match["affected_assets"]):
        add_event(cur, ticket_id, "actualizado",
                  f"NVD actualizó el CVE: CVSS {old_score} → {match.get('cvss_score')}, "
                  f"activos {old_assets} → {len(match['affected_assets'])}", actor="sistema")
    return ticket_id, "updated"


def note_match_lost(cur, cve_id: str) -> bool:
    """El CVE ya no coincide con nada vigilado: se anota una vez en tickets abiertos."""
    cur.execute("SELECT id FROM cve_tickets WHERE cve_id = %s AND status IN %s", (cve_id, OPEN_STATUSES))
    row = cur.fetchone()
    if not row:
        return False
    cur.execute("SELECT event_type FROM cve_ticket_events WHERE ticket_id = %s ORDER BY created_at DESC LIMIT 1",
                (row["id"],))
    last = cur.fetchone()
    if last and last["event_type"] == "sin_coincidencia":
        return False
    add_event(cur, row["id"], "sin_coincidencia",
              "Con la información actual de NVD ya no coincide con productos vigilados o versiones "
              "del inventario. Verificar y, si procede, cerrar como «No aplica».", actor="sistema")
    return True


def update_epss(cur, values: dict[str, tuple[float, float]]) -> None:
    for cve_id, (epss, pct) in values.items():
        cur.execute("UPDATE cve_tickets SET epss = %s, epss_percentile = %s WHERE cve_id = %s",
                    (epss, pct, cve_id))


def change_status(cur, ids: list[int], status: str, note: str, actor: str,
                  assigned_to: str | None = None) -> int:
    """Cambia el estado de uno o varios tickets. Cerrar exige explicar la mitigación."""
    if status not in ALL_STATUSES:
        raise ValueError("Estado inválido")
    actor = (actor or "").strip()[:120]
    note = (note or "").strip()[:4000]
    if not actor:
        raise ValueError("Indica quién hace el cambio")
    if status in CLOSED_STATUSES and len(note) < MIN_RESOLUTION_NOTE:
        raise ValueError(f"Para cerrar un ticket explica cómo se mitigó (mínimo {MIN_RESOLUTION_NOTE} caracteres)")
    if not ids:
        raise ValueError("No se seleccionó ningún ticket")

    cur.execute("SELECT id, status FROM cve_tickets WHERE id = ANY(%s) FOR UPDATE", (list(ids),))
    rows = cur.fetchall()
    for r in rows:
        closing = status in CLOSED_STATUSES
        reopening = r["status"] in CLOSED_STATUSES and status in OPEN_STATUSES
        cur.execute(
            """
            UPDATE cve_tickets SET
                status = %s,
                assigned_to = COALESCE(%s, assigned_to),
                resolution_note = CASE WHEN %s THEN %s WHEN %s THEN NULL ELSE resolution_note END,
                resolved_by     = CASE WHEN %s THEN %s WHEN %s THEN NULL ELSE resolved_by END,
                resolved_at     = CASE WHEN %s THEN NOW() WHEN %s THEN NULL ELSE resolved_at END,
                -- Al reabrir, el siguiente recordatorio cuenta desde ahora
                last_notified_at = CASE WHEN %s THEN NOW() ELSE last_notified_at END,
                updated_at = NOW()
            WHERE id = %s
            """,
            (status, (assigned_to or "").strip()[:120] or None,
             closing, note, reopening,
             closing, actor, reopening,
             closing, reopening,
             reopening, r["id"]),
        )
        if r["status"] != status:
            add_event(cur, r["id"], "estado", note or None, actor=actor, from_status=r["status"], to_status=status)
        elif note:
            add_event(cur, r["id"], "comentario", note, actor=actor)
    return len(rows)


def add_comment(cur, ticket_id: int, note: str, actor: str) -> None:
    note, actor = (note or "").strip()[:4000], (actor or "").strip()[:120]
    if not note or not actor:
        raise ValueError("El comentario y el nombre son obligatorios")
    cur.execute("SELECT 1 FROM cve_tickets WHERE id = %s", (ticket_id,))
    if not cur.fetchone():
        raise LookupError("Ticket no encontrado")
    add_event(cur, ticket_id, "comentario", note, actor=actor)
    cur.execute("UPDATE cve_tickets SET updated_at = NOW() WHERE id = %s", (ticket_id,))


_LIST_COLS = """
    id, cve_id, title, cvss_score, severity, priority, in_kev, kev_ransomware, kev_due_date,
    epss, epss_percentile, published_at, category, categories, match_method, status, assigned_to,
    resolved_by, resolved_at, last_notified_at, notify_count, created_at, updated_at,
    jsonb_array_length(affected_assets) AS asset_count,
    (SELECT array_agg(p->>'name') FROM jsonb_array_elements(matched_products) p) AS products
"""


def list_tickets(cur, status: str = "open", q: str = "", category: str = "", priority: str = "",
                 limit: int = 500) -> list[dict[str, Any]]:
    where, params = [], []
    if status == "open":
        where.append("status IN %s")
        params.append(OPEN_STATUSES)
    elif status == "closed":
        where.append("status IN %s")
        params.append(CLOSED_STATUSES)
    elif status in ALL_STATUSES:
        where.append("status = %s")
        params.append(status)
    if q:
        where.append("(cve_id ILIKE %s OR title ILIKE %s OR description ILIKE %s OR matched_products::text ILIKE %s "
                      "OR affected_assets::text ILIKE %s)")
        params.extend([f"%{q}%"] * 5)
    if category in CATEGORIES:
        where.append("%s = ANY(categories)")
        params.append(category)
    if priority in ("kev", "critical", "high", "other"):
        where.append("priority = %s")
        params.append(priority)
    sql = f"SELECT {_LIST_COLS} FROM cve_tickets"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += """ ORDER BY CASE WHEN status IN ('abierto','en_proceso') THEN 0 ELSE 1 END,
               CASE priority WHEN 'kev' THEN 0 WHEN 'critical' THEN 1 WHEN 'high' THEN 2 ELSE 3 END,
               cvss_score DESC NULLS LAST, created_at DESC LIMIT %s"""
    params.append(limit)
    cur.execute(sql, params)
    return [dict(r) for r in cur.fetchall()]


def get_ticket(cur, ticket_id: int) -> dict[str, Any] | None:
    cur.execute("SELECT * FROM cve_tickets WHERE id = %s", (ticket_id,))
    row = cur.fetchone()
    if not row:
        return None
    t = dict(row)
    cur.execute("SELECT * FROM cve_ticket_events WHERE ticket_id = %s ORDER BY created_at DESC, id DESC",
                (ticket_id,))
    t["events"] = [dict(r) for r in cur.fetchall()]
    return t


def summary(cur) -> dict[str, Any]:
    cur.execute(
        """
        SELECT
            COUNT(*) FILTER (WHERE status IN %(open)s)                                   AS open,
            COUNT(*) FILTER (WHERE status IN %(open)s AND priority = 'kev')              AS open_kev,
            COUNT(*) FILTER (WHERE status IN %(open)s AND priority = 'critical')         AS open_critical,
            COUNT(*) FILTER (WHERE status IN %(open)s AND priority = 'high')             AS open_high,
            COUNT(*) FILTER (WHERE status IN %(open)s AND kev_due_date < CURRENT_DATE)   AS overdue_kev,
            COUNT(*) FILTER (WHERE status IN %(closed)s AND resolved_at > NOW() - INTERVAL '30 days') AS closed_30d,
            COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '7 days')               AS new_7d
        FROM cve_tickets
        """,
        {"open": OPEN_STATUSES, "closed": CLOSED_STATUSES},
    )
    s = dict(cur.fetchone())
    cur.execute("SELECT last_poll_end FROM cve_watch_config WHERE id = 1")
    row = cur.fetchone()
    s["last_poll_end"] = row["last_poll_end"] if row else None
    cur.execute("SELECT MAX(last_seen) AS t, COUNT(*) AS n FROM tech_inventory")
    row = cur.fetchone()
    s["inventory_updated"], s["inventory_rows"] = row["t"], row["n"]
    cur.execute("SELECT COUNT(*) AS n FROM cve_watch_products WHERE enabled")
    s["watched_products"] = cur.fetchone()["n"]
    return s
