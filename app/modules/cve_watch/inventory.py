"""
app/modules/cve_watch/inventory.py

Arma el inventario de tecnología (tabla tech_inventory) con lo que ya sabemos
de cada fuente:

  s1_os    → SentinelOne /agents: sistema operativo de cada equipo
  s1_app   → SentinelOne /installed-applications: programas instalados
  nmap     → nmap_services: servicios expuestos con producto/versión
  fortinet → fortinet_raw_snapshots: firmware FortiOS de cada FortiGate
  cpanel   → cpanel_server_stats: versión de cPanel & WHM

Cada corrida hace upsert de lo visto y borra lo que ya no aparece, pero solo
de las fuentes que se leyeron bien (si S1 falla, se conserva lo anterior).
"""
from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Any

import requests

from app.core.config import settings
from app.core.db import bulk_upsert, db_connection

logger = logging.getLogger("soc-platform")

S1_PAGE_SIZE = 1000
S1_MAX_PAGES = 200
NMAP_MAX_AGE_DAYS = 30
FORTINET_MAX_AGE_DAYS = 7

_UPSERT_SQL = """
    INSERT INTO tech_inventory (source, asset, product, vendor, version, detail, first_seen, last_seen)
    VALUES %s
    ON CONFLICT (source, asset, product, version) DO UPDATE
    SET vendor = EXCLUDED.vendor, detail = EXCLUDED.detail, last_seen = EXCLUDED.last_seen
"""


def _s1_get_all(path: str, params: dict[str, Any]) -> list[dict]:
    """Pagina por cursor un endpoint de la API v2.1 de SentinelOne."""
    if not settings.S1_BASE_URL or not settings.S1_API_TOKEN:
        raise ValueError("Falta S1_BASE_URL / S1_API_TOKEN")
    url = f"{settings.S1_BASE_URL.rstrip('/')}/web/api/v2.1/{path}"
    headers = {"Authorization": f"ApiToken {settings.S1_API_TOKEN}", "Accept": "application/json"}
    rows: list[dict] = []
    cursor = None
    for _ in range(S1_MAX_PAGES):
        p = {**params, "limit": S1_PAGE_SIZE}
        if cursor:
            p["cursor"] = cursor
        for attempt in range(3):
            resp = requests.get(url, headers=headers, params=p, timeout=90)
            if resp.status_code not in (429, 500, 502, 503, 504):
                break
            time.sleep(10 * (attempt + 1))
        if resp.status_code >= 400:
            raise RuntimeError(f"SentinelOne {path}: HTTP {resp.status_code} {resp.text[:200]}")
        payload = resp.json()
        rows.extend(payload.get("data") or [])
        cursor = (payload.get("pagination") or {}).get("nextCursor")
        if not cursor:
            break
    return rows


def _clean(value: Any, max_len: int = 300) -> str:
    return str(value or "").strip()[:max_len]


def collect_sentinel() -> tuple[list[tuple], list[tuple]]:
    """(filas s1_os, filas s1_app) sin el timestamp."""
    agents = _s1_get_all("agents", {"isDecommissioned": "false"})
    os_rows = []
    for a in agents:
        name = _clean(a.get("computerName"))
        os_name = _clean(a.get("osName"))
        if not name or not os_name:
            continue
        # La versión del SO queda vacía a propósito: S1 da solo el build
        # (p. ej. 20348) y NVD compara contra 10.0.20348.xxxx, así que
        # compararlos descartaría CVEs que sí aplican.
        detail = f"build {_clean(a.get('osRevision'))} · {_clean(a.get('machineType'))}"
        vendor = "Microsoft" if (a.get("osType") or "").lower() == "windows" else ""
        os_rows.append(("s1_os", name, os_name, vendor, "", detail))

    apps = _s1_get_all("installed-applications", {"agentIsDecommissioned": "false"})
    app_rows = []
    for ap in apps:
        name = _clean(ap.get("agentComputerName"))
        product = _clean(ap.get("name"))
        if not name or not product:
            continue
        app_rows.append(("s1_app", name, product, _clean(ap.get("publisher")),
                         _clean(ap.get("version"), 100), _clean(ap.get("agentMachineType"))))
    return os_rows, app_rows


def collect_db_sources(cur) -> dict[str, list[tuple]]:
    out: dict[str, list[tuple]] = {"nmap": [], "fortinet": [], "cpanel": []}

    cur.execute(
        """
        SELECT a.ip, a.hostname, s.port, s.protocol, s.product, s.version
        FROM nmap_services s
        JOIN nmap_assets a ON a.id = s.asset_id
        WHERE COALESCE(s.product, '') <> ''
          AND s.last_seen > NOW() - make_interval(days => %s)
        """,
        (NMAP_MAX_AGE_DAYS,),
    )
    for r in cur.fetchall():
        asset = f"{r['ip']} ({r['hostname']})" if r.get("hostname") else str(r["ip"])
        out["nmap"].append(("nmap", asset, _clean(r["product"]), "", _clean(r["version"], 100),
                            f"{r['port']}/{r['protocol']}"))

    cur.execute(
        """
        SELECT DISTINCT ON (device_name) device_name, version, build
        FROM fortinet_raw_snapshots
        WHERE collected_at > NOW() - make_interval(days => %s)
        ORDER BY device_name, collected_at DESC
        """,
        (FORTINET_MAX_AGE_DAYS,),
    )
    for r in cur.fetchall():
        version = _clean(r.get("version")).lstrip("vV")
        build = f"build {r['build']}" if r.get("build") else ""
        out["fortinet"].append(("fortinet", _clean(r["device_name"]), "FortiOS", "Fortinet", version, build))

    cur.execute(
        """
        SELECT DISTINCT ON (hostname) hostname, version
        FROM cpanel_server_stats
        WHERE collected_at > NOW() - INTERVAL '7 days'
        ORDER BY hostname, collected_at DESC
        """
    )
    for r in cur.fetchall():
        out["cpanel"].append(("cpanel", _clean(r["hostname"]), "cPanel & WHM", "cPanel",
                              _clean(r.get("version"), 100), ""))
    return out


def _dedup(rows: list[tuple]) -> list[tuple]:
    seen: dict[tuple, tuple] = {}
    for r in rows:
        seen[(r[0], r[1], r[2], r[4])] = r
    return list(seen.values())


def run_inventory() -> dict[str, Any]:
    started = datetime.now(timezone.utc)
    by_source: dict[str, list[tuple]] = {}
    errors: list[str] = []

    try:
        os_rows, app_rows = collect_sentinel()
        by_source["s1_os"] = os_rows
        by_source["s1_app"] = app_rows
    except Exception as exc:
        logger.warning(f"[cve_watch] inventario SentinelOne falló: {exc}")
        errors.append(f"sentinelone: {exc}")

    with db_connection() as conn:
        with conn.cursor() as cur:
            try:
                cur.execute("SAVEPOINT inv_db")
                by_source.update(collect_db_sources(cur))
                cur.execute("RELEASE SAVEPOINT inv_db")
            except Exception as exc:
                cur.execute("ROLLBACK TO SAVEPOINT inv_db")
                logger.warning(f"[cve_watch] inventario desde BD falló: {exc}")
                errors.append(f"bd: {exc}")

        counts = {}
        for source, rows in by_source.items():
            rows = _dedup(rows)
            values = [(*r, started, started) for r in rows]
            bulk_upsert(conn, _UPSERT_SQL, values)
            with conn.cursor() as cur:
                # Lo que no se vio en esta corrida ya no existe en la fuente
                cur.execute("DELETE FROM tech_inventory WHERE source = %s AND last_seen < %s",
                            (source, started))
            counts[source] = len(rows)

    msg = "Inventario: " + ", ".join(f"{k}={v}" for k, v in counts.items())
    if errors:
        msg += " | errores: " + "; ".join(errors)
    return {"ok": not errors, "module": "cve_watch", "mode": "inventory",
            "message": msg, "counts": counts, "errors": errors}
