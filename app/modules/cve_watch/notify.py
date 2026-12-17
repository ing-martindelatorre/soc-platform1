"""
app/modules/cve_watch/notify.py

Correos de la vigilancia de CVEs. Para no mandar un correo por CVE (un Patch
Tuesday puede abrir 15 tickets), los avisos se agrupan por conjunto de
destinatarios: cada persona recibe un solo correo por corrida con todos sus
tickets nuevos/escalados, o con todos los recordatorios vencidos.

Si el envío falla no se marca last_notified_at, así que la siguiente corrida
de recordatorios lo reintenta.
"""
from __future__ import annotations

import html
import logging
import os
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from app.alerts.engine import send_email
from app.modules.cve_watch.config import (
    CATEGORIES, OPEN_STATUSES, PRIORITY_LABELS, STATUS_LABELS, recipients_for,
)
from app.modules.cve_watch.tickets import add_event

logger = logging.getLogger("soc-platform")

KIND_LABELS = {
    "nuevo":        "Nueva vulnerabilidad que nos afecta",
    "escalado":     "Subió de prioridad",
    "kev_cerrado":  "Ticket cerrado, pero el CVE ahora se explota activamente (KEV)",
    "recordatorio": "Sigue abierto",
}
_PRIORITY_COLORS = {"kev": "#b00020", "critical": "#c0392b", "high": "#d35400", "other": "#7f8c8d"}
MAX_ASSETS_IN_EMAIL = 8


def soc_base_url() -> str:
    url = os.getenv("SOC_URL", "").strip() or f"localhost:{os.getenv('DASHBOARD_PORT', '8888')}"
    if url.startswith(("http://", "https://")):
        return url.rstrip("/")
    scheme = "https" if (os.getenv("SSL_CERT_FILE") and os.getenv("SSL_KEY_FILE")) else "http"
    return f"{scheme}://{url.rstrip('/')}"


def _e(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _age_days(ts: datetime | None) -> int:
    if not ts:
        return 0
    return max(0, (datetime.now(timezone.utc) - ts).days)


def _ticket_block(t: dict[str, Any], kind: str, base: str) -> str:
    color = _PRIORITY_COLORS.get(t["priority"], "#7f8c8d")
    score = f"CVSS {float(t['cvss_score']):.1f}" if t.get("cvss_score") is not None else "CVSS pendiente"
    epss = f" · EPSS {float(t['epss']) * 100:.1f}%" if t.get("epss") is not None else ""
    kev = ""
    if t.get("in_kev"):
        kev = " · <b style='color:#b00020'>EXPLOTADA ACTIVAMENTE (CISA KEV)</b>"
        if t.get("kev_ransomware"):
            kev += " · usada en ransomware"
        if t.get("kev_due_date"):
            kev += f" · fecha límite CISA {_e(t['kev_due_date'])}"
    products = ", ".join(_e(p.get("name")) for p in t.get("matched_products") or [])

    assets = t.get("affected_assets") or []
    status_txt = {"afectado": "versión afectada", "version_desconocida": "verificar versión",
                  "sin_verificar": "verificar (sin rangos de versión aún)"}
    rows = "".join(
        f"<tr><td style='padding:2px 8px 2px 0'>{_e(a.get('asset'))}</td>"
        f"<td style='padding:2px 8px;color:#555'>{_e(a.get('inventory_product') or a.get('product'))} {_e(a.get('version'))}</td>"
        f"<td style='padding:2px 0;color:#555'>{_e(status_txt.get(a.get('status'), a.get('status')))}</td></tr>"
        for a in assets[:MAX_ASSETS_IN_EMAIL]
    )
    more = f"<div style='color:#777;font-size:12px'>…y {len(assets) - MAX_ASSETS_IN_EMAIL} activos más</div>" \
        if len(assets) > MAX_ASSETS_IN_EMAIL else ""
    if not assets:
        rows = "<tr><td style='color:#777'>Producto vigilado sin activos en el inventario: verificar manualmente.</td></tr>"

    extra = ""
    if kind == "recordatorio":
        extra = (f"<div style='font-size:12px;color:#555;margin-top:6px'>Abierto hace {_age_days(t.get('created_at'))} días · "
                 f"estado: {_e(STATUS_LABELS.get(t['status'], t['status']))}"
                 + (f" · responsable: {_e(t['assigned_to'])}" if t.get("assigned_to") else "")
                 + f" · aviso #{(t.get('notify_count') or 0) + 1}</div>")
    if t.get("kev_required_action"):
        extra += f"<div style='font-size:12px;color:#555;margin-top:6px'><b>Acción requerida por CISA:</b> {_e(t['kev_required_action'])}</div>"

    desc = (t.get("description") or "")[:600]
    return f"""
    <table width="100%" cellpadding="0" cellspacing="0" style="border:1px solid #ddd;border-left:5px solid {color};margin:0 0 14px 0">
      <tr><td style="padding:12px 14px;font-family:Arial,sans-serif;font-size:14px;color:#222">
        <div style="font-size:11px;color:{color};font-weight:bold;text-transform:uppercase">
          {_e(PRIORITY_LABELS.get(t['priority'], t['priority']))} · {_e(KIND_LABELS.get(kind, kind))}</div>
        <div style="font-size:17px;font-weight:bold;margin:4px 0">
          <a href="https://nvd.nist.gov/vuln/detail/{_e(t['cve_id'])}" style="color:#1a56db;text-decoration:none">{_e(t['cve_id'])}</a>
          — {_e(t.get('title'))}</div>
        <div style="font-size:12px;color:#555">{score}{epss}{kev}</div>
        <div style="font-size:13px;margin-top:6px"><b>Producto:</b> {products}
          · <b>Categoría:</b> {_e(CATEGORIES.get(t.get('category'), t.get('category')))}</div>
        <div style="font-size:13px;color:#444;margin-top:6px">{_e(desc)}{'…' if len(t.get('description') or '') > 600 else ''}</div>
        <div style="margin-top:8px;font-size:12px"><b>Activos ({len(assets)}):</b>
          <table cellpadding="0" cellspacing="0" style="font-size:12px;margin-top:4px">{rows}</table>{more}</div>
        {extra}
        <div style="margin-top:10px"><a href="{_e(base)}/cve_watch.html?ticket={int(t['id'])}"
          style="background:#1a56db;color:#fff;padding:7px 14px;text-decoration:none;font-size:13px;border-radius:4px">
          Abrir ticket y documentar mitigación</a></div>
      </td></tr>
    </table>"""


def build_email(items: list[tuple[dict[str, Any], str]], cfg: dict[str, Any]) -> tuple[str, str]:
    """items = [(ticket, kind)] → (asunto, html)."""
    base = soc_base_url()
    counts = defaultdict(int)
    for _, kind in items:
        counts[kind] += 1
    n_kev = sum(1 for t, _ in items if t.get("in_kev"))
    kev_txt = f" ({n_kev} explotada{'s' if n_kev != 1 else ''} activamente)" if n_kev else ""

    if set(counts) == {"recordatorio"}:
        n = counts["recordatorio"]
        subject = f"[SOC] Recordatorio: {n} vulnerabilidad{'es' if n != 1 else ''} sin cerrar{kev_txt}"
        intro = ("Estos tickets siguen abiertos. Se volverán a recordar hasta que se cierren en el SOC "
                 "documentando cómo se mitigaron (por ejemplo: «se actualizó FortiOS a 7.6.9»).")
    else:
        parts = []
        if counts["nuevo"]:
            parts.append(f"{counts['nuevo']} nueva{'s' if counts['nuevo'] != 1 else ''}")
        if counts["escalado"]:
            parts.append(f"{counts['escalado']} escalada{'s' if counts['escalado'] != 1 else ''}")
        if counts["kev_cerrado"]:
            parts.append(f"{counts['kev_cerrado']} cerrada{'s' if counts['kev_cerrado'] != 1 else ''} ahora en KEV")
        if counts["recordatorio"]:
            parts.append(f"{counts['recordatorio']} pendiente{'s' if counts['recordatorio'] != 1 else ''}")
        subject = f"[SOC] Vulnerabilidades que nos afectan: {', '.join(parts)}{kev_txt}"
        intro = ("La vigilancia de CVEs encontró vulnerabilidades publicadas que coinciden con tecnología "
                 "que usamos. Cada una tiene un ticket en el SOC; se enviarán recordatorios hasta que se "
                 "cierre documentando la mitigación.")

    order = {"kev": 0, "critical": 1, "high": 2, "other": 3}
    items = sorted(items, key=lambda it: (order.get(it[0]["priority"], 9), -(float(it[0].get("cvss_score") or 0))))
    blocks = "".join(_ticket_block(t, kind, base) for t, kind in items)
    rh = cfg.get("reminder_hours") or {}
    html_body = f"""<!DOCTYPE html><html><body style="margin:0;padding:0;background:#f4f5f7">
    <table width="100%" cellpadding="0" cellspacing="0" style="background:#f4f5f7"><tr><td align="center" style="padding:20px">
    <table width="680" cellpadding="0" cellspacing="0" style="background:#fff;max-width:680px">
      <tr><td style="background:#0c1320;padding:16px 20px;font-family:Arial,sans-serif">
        <div style="color:#00d4ff;font-size:12px;letter-spacing:1px">LEVIATHAN SOC · VIGILANCIA DE CVEs</div>
        <div style="color:#fff;font-size:18px;font-weight:bold;margin-top:4px">{_e(subject.replace('[SOC] ', ''))}</div>
      </td></tr>
      <tr><td style="padding:18px 20px;font-family:Arial,sans-serif;font-size:14px;color:#333">
        <p style="margin:0 0 16px 0">{_e(intro)}</p>
        {blocks}
        <p style="font-size:12px;color:#777;margin:16px 0 0 0">
          Frecuencia de recordatorio: KEV {_e(rh.get('kev'))} h · crítica {_e(rh.get('critical'))} h ·
          alta {_e(rh.get('high'))} h · resto {_e(rh.get('other'))} h.
          Panel: <a href="{_e(base)}/cve_watch.html">{_e(base)}/cve_watch.html</a></p>
      </td></tr>
    </table></td></tr></table></body></html>"""
    return subject, html_body


def send_grouped(cur, items: list[tuple[dict[str, Any], str]], cfg: dict[str, Any]) -> dict[str, int]:
    """Agrupa por destinatarios, envía y marca los tickets notificados. Devuelve contadores."""
    stats = {"emails": 0, "tickets": 0, "failed": 0, "no_recipients": 0}
    if not items:
        return stats
    groups: dict[tuple[str, ...], list[tuple[dict[str, Any], str]]] = defaultdict(list)
    for t, kind in items:
        rcpt = tuple(sorted(recipients_for(t.get("categories") or [t.get("category")], cfg)))
        if not rcpt:
            stats["no_recipients"] += 1
            continue
        groups[rcpt].append((t, kind))
    if stats["no_recipients"]:
        logger.warning(f"[cve_watch] {stats['no_recipients']} tickets sin destinatarios: configura correos en el panel")

    for rcpt, group in groups.items():
        subject, body = build_email(group, cfg)
        if not send_email(list(rcpt), subject, body):
            stats["failed"] += len(group)
            continue
        stats["emails"] += 1
        for t, kind in group:
            cur.execute(
                "UPDATE cve_tickets SET last_notified_at = NOW(), notify_count = notify_count + 1 WHERE id = %s",
                (t["id"],),
            )
            add_event(cur, t["id"], "recordatorio" if kind == "recordatorio" else "notificado",
                      f"Correo a {', '.join(rcpt)}", actor="sistema")
            stats["tickets"] += 1
    return stats


def notify_tickets(cur, ticket_kinds: dict[int, str], cfg: dict[str, Any]) -> dict[str, int]:
    """Avisa de tickets nuevos/escalados recién procesados por el pipeline."""
    if not ticket_kinds or not cfg.get("notifications_enabled"):
        return {"emails": 0, "tickets": 0, "failed": 0, "no_recipients": 0}
    cur.execute("SELECT * FROM cve_tickets WHERE id = ANY(%s)", (list(ticket_kinds),))
    items = [(dict(r), ticket_kinds[r["id"]]) for r in cur.fetchall()]
    return send_grouped(cur, items, cfg)


def due_reminders(cur, cfg: dict[str, Any]) -> list[tuple[dict[str, Any], str]]:
    """Tickets abiertos cuyo último aviso venció (o que nunca se pudieron avisar)."""
    rh = cfg["reminder_hours"]
    cur.execute(
        """
        SELECT * FROM cve_tickets
        WHERE status IN %s
          AND (last_notified_at IS NULL
               OR last_notified_at <= NOW() - make_interval(hours =>
                    CASE priority WHEN 'kev' THEN %s WHEN 'critical' THEN %s WHEN 'high' THEN %s ELSE %s END))
        """,
        (OPEN_STATUSES, int(rh["kev"]), int(rh["critical"]), int(rh["high"]), int(rh["other"])),
    )
    return [(dict(r), "nuevo" if r["last_notified_at"] is None else "recordatorio") for r in cur.fetchall()]
