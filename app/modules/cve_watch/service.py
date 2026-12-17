"""
app/modules/cve_watch/service.py

Orquesta la vigilancia de CVEs. Modos (kwarg mode):

  inventory  → reconstruye tech_inventory (S1, Nmap, FortiGate, cPanel)
  poll       → busca en NVD los CVEs modificados desde la última corrida,
               los cruza con los productos vigilados, abre/actualiza tickets
               y avisa por correo de los nuevos y escalados
  reminders  → reenvía los tickets abiertos cuyo recordatorio venció

Opciones de poll: dry_run=True (no escribe ni envía nada; devuelve qué
tickets abriría), lookback_days=N (ignora last_poll_end y revisa N días).
"""
from __future__ import annotations

import logging
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from app.core.db import db_connection, get_connection
from app.modules.cve_watch import nvd
from app.modules.cve_watch.config import load_config
from app.modules.cve_watch.inventory import run_inventory
from app.modules.cve_watch.matcher import match_cve
from app.modules.cve_watch.notify import due_reminders, notify_tickets, send_grouped
from app.modules.cve_watch.seeds import seed_products
from app.modules.cve_watch.tickets import load_products, note_match_lost, update_epss, upsert_ticket
from app.modules.nmap.kev import load_kev

logger = logging.getLogger("soc-platform")

# Evita que el scheduler y el botón «Buscar ahora» del panel corran a la vez
_LOCK_KEY = 7_310_031
POLL_OVERLAP = timedelta(minutes=15)
KEV_SWEEP_LIMIT = 40
# KEV ya revisados por el respaldo en este proceso (el scheduler vive días):
# evita volver a consultar NVD cada hora por los mismos CVEs
_kev_swept: set[str] = set()


class _AdvisoryLock:
    def __enter__(self):
        self.conn = get_connection()
        self.conn.autocommit = True
        with self.conn.cursor() as cur:
            cur.execute("SELECT pg_try_advisory_lock(%s) AS ok", (_LOCK_KEY,))
            self.acquired = bool(cur.fetchone()["ok"])
        return self

    def __exit__(self, *exc):
        try:
            if self.acquired:
                with self.conn.cursor() as cur:
                    cur.execute("SELECT pg_advisory_unlock(%s)", (_LOCK_KEY,))
        finally:
            self.conn.close()


def kev_is_relevant(entry: dict[str, Any], products: list[dict[str, Any]]) -> bool:
    """¿El proveedor/producto de una entrada KEV se parece a algo vigilado?"""
    text = f"{entry.get('vendor', '')} {entry.get('product', '')}".lower()
    words = set(re.split(r"[^a-z0-9]+", text)) - {""}
    for p in products:
        names = [k.lower() for k in p.get("keywords") or []]
        names += [part.rstrip("*").replace("_", " ") for c in p.get("cpes") or [] for part in c.lower().split(":")]
        for n in names:
            n_words = set(re.split(r"[^a-z0-9]+", n)) - {""}
            if n_words and n_words <= words:
                return True
    return False


def run_cve_watch_pipeline(**kwargs) -> dict[str, Any]:
    mode = kwargs.get("mode") or "poll"
    if mode == "inventory":
        return run_inventory()
    if mode == "poll":
        return poll(dry_run=bool(kwargs.get("dry_run")), lookback_days=kwargs.get("lookback_days"))
    if mode == "reminders":
        return send_reminders()
    return {"ok": False, "module": "cve_watch", "error": f"modo desconocido: {mode}"}


def poll(dry_run: bool = False, lookback_days: int | None = None) -> dict[str, Any]:
    with _AdvisoryLock() as lock:
        if not lock.acquired:
            return {"ok": True, "module": "cve_watch", "mode": "poll",
                    "message": "Otra búsqueda de CVEs está en curso; se omite esta corrida"}
        return _poll(dry_run, lookback_days)


def _poll(dry_run: bool, lookback_days: int | None) -> dict[str, Any]:
    now = datetime.now(timezone.utc)

    with db_connection() as conn:
        with conn.cursor() as cur:
            seeded = seed_products(cur)
            cur.execute("SELECT EXISTS (SELECT 1 FROM tech_inventory) AS has")
            has_inventory = cur.fetchone()["has"]
    if not has_inventory and not dry_run:
        logger.info("[cve_watch] inventario vacío: se construye antes de buscar")
        run_inventory()

    with db_connection() as conn:
        with conn.cursor() as cur:
            cfg = load_config(cur)
            products = load_products(cur)
            cur.execute("SELECT cve_id FROM cve_tickets")
            existing = {r["cve_id"] for r in cur.fetchall()}

    if lookback_days:
        start = now - timedelta(days=int(lookback_days))
    elif cfg.get("last_poll_end"):
        start = cfg["last_poll_end"] - POLL_OVERLAP
    else:
        start = now - timedelta(days=int(cfg["initial_lookback_days"]))

    kev = load_kev()
    stats: Counter = Counter()
    proposals: list[dict[str, Any]] = []
    seen: set[str] = set()

    def candidates():
        for raw in nvd.iter_modified(start, now):
            yield raw
        # Respaldo: KEV agregados en la ventana que NVD no marcó como modificados.
        # Solo los que mencionan algo vigilado y aún no tienen ticket: cada
        # consulta a NVD cuesta ~6.5 s sin API key.
        since = (start - timedelta(days=1)).strftime("%Y-%m-%d")
        swept = 0
        for cve_id, entry in kev.items():
            if (entry.get("date_added") or "") < since or cve_id in seen or cve_id in existing \
                    or cve_id in _kev_swept:
                continue
            if not kev_is_relevant(entry, products):
                continue
            if swept >= KEV_SWEEP_LIMIT:
                break
            swept += 1
            stats["kev_respaldo"] += 1
            if not dry_run:
                _kev_swept.add(cve_id)
            raw = nvd.fetch_cve(cve_id)
            if raw:
                yield raw

    touched: set[str] = set()
    to_notify: dict[int, str] = {}

    conn = None if dry_run else get_connection()
    try:
        for raw in candidates():
            cve = nvd.normalize(raw)
            if not cve["cve_id"] or cve["cve_id"] in seen:
                continue
            seen.add(cve["cve_id"])
            stats["revisados"] += 1

            match = match_cve(cve, products, cfg, kev, now)
            # Coincidencia por palabra clave sin CPEs: confirmar con el CNA en CVE.org
            # (solo si abriría/actualizaría un ticket, para no consultar de más)
            if match and match.get("needs_cna") and (match["eligible"] or cve["cve_id"] in existing):
                stats["consultas_cve_org"] += 1
                affected = nvd.fetch_cna_affected(cve["cve_id"])
                # None = CVE.org no responde o no identifica el producto: se queda
                # como coincidencia por palabra clave "sin_verificar"
                if affected is not None:
                    match = match_cve(cve, products, cfg, kev, now, cna_affected=affected)
            if match is None or match.get("reason") == "no_afectado_por_version":
                if match:
                    stats["descartado_por_version"] += 1
                if conn and cve["cve_id"] in existing:
                    with conn.cursor() as cur:
                        if note_match_lost(cur, cve["cve_id"]):
                            stats["sin_coincidencia"] += 1
                    conn.commit()
                continue

            stats["coinciden"] += 1
            if not match["eligible"] and cve["cve_id"] not in existing:
                stats[f"omitido_{match['reason']}"] += 1

            if dry_run:
                proposals.append({
                    "cve_id": match["cve_id"], "eligible": match["eligible"], "reason": match["reason"],
                    "priority": match["priority"], "cvss": match["cvss_score"], "kev": match["in_kev"],
                    "products": [p["name"] for p in match["matched_products"]],
                    "method": match["match_method"], "assets": len(match["affected_assets"]),
                    "published": match["published_at"].strftime("%Y-%m-%d") if match["published_at"] else None,
                    "title": match["title"][:120],
                })
                continue

            with conn.cursor() as cur:
                ticket_id, action = upsert_ticket(cur, match)
            conn.commit()
            stats[action] += 1
            if ticket_id:
                touched.add(match["cve_id"])
                kind = {"created": "nuevo", "escalated": "escalado", "kev_closed": "kev_cerrado"}.get(action)
                if kind:
                    to_notify[ticket_id] = kind

        if dry_run:
            eligible = [p for p in proposals if p["eligible"]]
            return {
                "ok": True, "module": "cve_watch", "mode": "poll", "dry_run": True,
                "window": [start.isoformat(), now.isoformat()],
                "message": f"Simulación: {stats['revisados']} CVEs revisados, {stats['coinciden']} coinciden, "
                           f"{len(eligible)} abrirían ticket",
                "stats": dict(stats), "proposals": proposals,
            }

        with conn.cursor() as cur:
            if touched:
                update_epss(cur, nvd.fetch_epss(sorted(touched)))
            cur.execute("UPDATE cve_watch_config SET last_poll_end = %s WHERE id = 1", (now,))
        conn.commit()

        with conn.cursor() as cur:
            mail = notify_tickets(cur, to_notify, cfg)
        conn.commit()
    finally:
        if conn:
            conn.close()

    msg = (f"CVEs revisados {stats['revisados']} · coinciden {stats['coinciden']} · "
           f"nuevos {stats['created']} · escalados {stats['escalated']} · actualizados {stats['updated']}")
    if seeded:
        msg += f" · productos sembrados {seeded}"
    if mail["emails"]:
        msg += f" · correos {mail['emails']}"
    if mail["failed"]:
        msg += f" · {mail['failed']} avisos fallaron (se reintentan en recordatorios)"
    if mail["no_recipients"]:
        msg += f" · {mail['no_recipients']} tickets sin destinatarios"
    return {"ok": True, "module": "cve_watch", "mode": "poll", "message": msg,
            "stats": dict(stats), "mail": mail}


def send_reminders() -> dict[str, Any]:
    with db_connection() as conn:
        with conn.cursor() as cur:
            cfg = load_config(cur)
            if not cfg.get("notifications_enabled"):
                return {"ok": True, "module": "cve_watch", "mode": "reminders",
                        "message": "Notificaciones desactivadas en el panel"}
            items = due_reminders(cur, cfg)
            mail = send_grouped(cur, items, cfg)
    msg = f"Recordatorios: {mail['tickets']} tickets en {mail['emails']} correos"
    if mail["failed"]:
        msg += f" · {mail['failed']} fallaron"
    if mail["no_recipients"]:
        msg += f" · {mail['no_recipients']} sin destinatarios"
    # Un fallo de SMTP no debe marcar el job como fallido si no hubo nada que enviar
    return {"ok": not mail["failed"], "module": "cve_watch", "mode": "reminders", "message": msg, "mail": mail}
