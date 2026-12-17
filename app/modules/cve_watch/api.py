"""
app/modules/cve_watch/api.py

API REST de la vigilancia de CVEs para dashboard/server.py (todas las rutas
requieren sesión; server.py la valida antes de llamar a handle()).

  GET    /api/cve/summary                  KPIs del panel
  GET    /api/cve/tickets?status=&q=&category=&priority=
  GET    /api/cve/tickets/<id>             detalle + historial
  POST   /api/cve/tickets/status           {ids, status, note, actor, assigned_to}
  POST   /api/cve/tickets/<id>/comment     {note, actor}
  GET    /api/cve/products                 productos vigilados
  POST   /api/cve/products                 crear
  PUT    /api/cve/products/<id>            editar
  DELETE /api/cve/products/<id>            borrar
  GET    /api/cve/inventory?q=&unwatched=1 inventario agregado por producto
  GET    /api/cve/inventory/assets?product=
  GET    /api/cve/cpe-search?q=            busca vendor:product en el diccionario CPE de NVD
  GET    /api/cve/config                   configuración + categorías
  PUT    /api/cve/config
  POST   /api/cve/run                      {mode: poll|inventory|reminders} en segundo plano
  GET    /api/cve/run                      estado de la última ejecución manual
"""
from __future__ import annotations

import logging
import re
import threading
from datetime import datetime, timezone
from typing import Any

from app.core.db import db_connection
from app.modules.cve_watch import config as cfgmod
from app.modules.cve_watch import tickets as tk

logger = logging.getLogger("soc-platform")

_run_lock = threading.Lock()
_run_state: dict[str, Any] = {"running": False, "mode": None, "started_at": None,
                              "finished_at": None, "result": None}

_ID_RE = re.compile(r"^/api/cve/(tickets|products)/(\d+)(/comment)?$")


def _arg(query: dict[str, list[str]], key: str, default: str = "") -> str:
    return ((query.get(key) or [default])[0] or default).strip()[:200]


def _run_background(mode: str) -> None:
    from app.modules.cve_watch.service import run_cve_watch_pipeline
    try:
        result = run_cve_watch_pipeline(mode=mode)
    except Exception as exc:
        logger.exception("[cve_watch] ejecución manual falló")
        result = {"ok": False, "error": str(exc)[:500]}
    with _run_lock:
        _run_state.update(running=False, finished_at=datetime.now(timezone.utc), result=result)


def handle(method: str, path: str, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    try:
        return _dispatch(method, path, query, body)
    except ValueError as exc:
        return 400, {"ok": False, "error": str(exc)}
    except LookupError as exc:
        return 404, {"ok": False, "error": str(exc)}
    except Exception as exc:
        # Una restricción UNIQUE (nombre repetido) es un error del usuario, no del servidor
        if getattr(exc, "pgcode", None) == "23505":
            return 400, {"ok": False, "error": "Ya existe un producto con ese nombre"}
        logger.exception(f"[cve_watch] API {method} {path}")
        return 500, {"ok": False, "error": "Error interno al procesar la solicitud"}


def _dispatch(method: str, path: str, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    # ── Ejecución manual ─────────────────────────────────────────────────────
    if path == "/api/cve/run":
        if method == "GET":
            with _run_lock:
                return 200, {"ok": True, **_run_state}
        if method == "POST":
            mode = body.get("mode") or "poll"
            if mode not in ("poll", "inventory", "reminders"):
                raise ValueError("Modo inválido")
            with _run_lock:
                if _run_state["running"]:
                    return 409, {"ok": False, "error": "Ya hay una ejecución en curso"}
                _run_state.update(running=True, mode=mode, started_at=datetime.now(timezone.utc),
                                  finished_at=None, result=None)
            threading.Thread(target=_run_background, args=(mode,), daemon=True, name=f"cve-watch-{mode}").start()
            return 202, {"ok": True, "message": "Ejecución iniciada"}

    if path == "/api/cve/cpe-search" and method == "GET":
        q = _arg(query, "q")
        if len(q) < 3:
            raise ValueError("Escribe al menos 3 caracteres")
        from app.modules.cve_watch.nvd import search_cpe_products
        try:
            return 200, {"ok": True, "results": search_cpe_products(q)}
        except Exception as exc:
            logger.warning(f"[cve_watch] búsqueda CPE falló: {exc}")
            return 502, {"ok": False, "error": "NVD no respondió; intenta de nuevo en un minuto"}

    with db_connection() as conn:
        with conn.cursor() as cur:
            # ── KPIs / config ────────────────────────────────────────────────
            if path == "/api/cve/summary" and method == "GET":
                return 200, {"ok": True, **tk.summary(cur)}

            if path == "/api/cve/config":
                if method == "GET":
                    cfg = cfgmod.load_config(cur)
                    return 200, {"ok": True, "config": cfg, "categories": cfgmod.CATEGORIES,
                                 "statuses": cfgmod.STATUS_LABELS}
                if method == "PUT":
                    cfgmod.save_config(cur, cfgmod.validate_config_update(body))
                    return 200, {"ok": True, "config": cfgmod.load_config(cur)}

            # ── Tickets ──────────────────────────────────────────────────────
            if path == "/api/cve/tickets" and method == "GET":
                rows = tk.list_tickets(cur, status=_arg(query, "status", "open"), q=_arg(query, "q"),
                                       category=_arg(query, "category"), priority=_arg(query, "priority"))
                return 200, {"ok": True, "tickets": rows}

            if path == "/api/cve/tickets/status" and method == "POST":
                ids = body.get("ids") or []
                if not isinstance(ids, list) or not all(isinstance(i, int) for i in ids) or len(ids) > 500:
                    raise ValueError("Lista de tickets inválida")
                n = tk.change_status(cur, ids, str(body.get("status") or ""), str(body.get("note") or ""),
                                     str(body.get("actor") or ""), body.get("assigned_to"))
                return 200, {"ok": True, "updated": n}

            # ── Productos ────────────────────────────────────────────────────
            if path == "/api/cve/products":
                if method == "GET":
                    return 200, {"ok": True, "products": tk.products_with_counts(cur)}
                if method == "POST":
                    return 201, {"ok": True, "product": tk.create_product(cur, body)}

            # ── Inventario ───────────────────────────────────────────────────
            if path == "/api/cve/inventory" and method == "GET":
                cfg = cfgmod.load_config(cur)
                rows = tk.inventory_summary(cur, q=_arg(query, "q"), only_unwatched=_arg(query, "unwatched") == "1",
                                            excluded_vendors=cfg["excluded_vendors"])
                return 200, {"ok": True, "inventory": rows}

            if path == "/api/cve/inventory/assets" and method == "GET":
                product = _arg(query, "product")
                if not product:
                    raise ValueError("Falta el producto")
                return 200, {"ok": True, "assets": tk.inventory_assets(cur, product)}

            # ── Rutas con id ─────────────────────────────────────────────────
            m = _ID_RE.match(path)
            if m:
                kind, obj_id, comment = m.group(1), int(m.group(2)), m.group(3)
                if kind == "tickets" and comment and method == "POST":
                    tk.add_comment(cur, obj_id, str(body.get("note") or ""), str(body.get("actor") or ""))
                    return 200, {"ok": True}
                if kind == "tickets" and not comment and method == "GET":
                    t = tk.get_ticket(cur, obj_id)
                    if not t:
                        raise LookupError("Ticket no encontrado")
                    return 200, {"ok": True, "ticket": t}
                if kind == "products" and not comment and method == "PUT":
                    p = tk.update_product(cur, obj_id, body)
                    if not p:
                        raise LookupError("Producto no encontrado")
                    return 200, {"ok": True, "product": p}
                if kind == "products" and not comment and method == "DELETE":
                    if not tk.delete_product(cur, obj_id):
                        raise LookupError("Producto no encontrado")
                    return 200, {"ok": True}

    return 404, {"ok": False, "error": "Endpoint no encontrado"}
