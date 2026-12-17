"""
app/modules/cve_watch/config.py

Constantes y acceso a la configuración del módulo (tabla cve_watch_config,
una sola fila). La editan el panel (/cve_watch.html → Configuración) y el
pipeline (last_poll_end).
"""
from __future__ import annotations

import json
import re
from typing import Any

# Categorías de activo: deciden a quién se avisa (recipients_by_category)
CATEGORIES: dict[str, str] = {
    "red":          "Red / FortiGate",
    "servidores":   "Servidores Windows (IIS, SQL Server, AD)",
    "erp":          "ERP (SAP Business One)",
    "hosting":      "Hosting / cPanel",
    "endpoints":    "Equipos de usuario",
    "aplicaciones": "Otras aplicaciones",
}

OPEN_STATUSES = ("abierto", "en_proceso")
CLOSED_STATUSES = ("mitigado", "no_aplica", "riesgo_aceptado")
ALL_STATUSES = OPEN_STATUSES + CLOSED_STATUSES

STATUS_LABELS = {
    "abierto":         "Abierto",
    "en_proceso":      "En proceso",
    "mitigado":        "Mitigado",
    "no_aplica":       "No aplica",
    "riesgo_aceptado": "Riesgo aceptado",
}

# Orden de prioridad de ticket (mayor = más urgente)
PRIORITY_RANK = {"other": 0, "high": 1, "critical": 2, "kev": 3}
PRIORITY_LABELS = {"kev": "KEV (explotada)", "critical": "Crítica", "high": "Alta", "other": "Media/baja"}

DEFAULT_REMINDER_HOURS = {"kev": 24, "critical": 24, "high": 72, "other": 168}

MIN_RESOLUTION_NOTE = 10

_EMAIL_RE = re.compile(r"^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$")


def parse_emails(value: Any) -> list[str] | None:
    """Lista o texto separado por comas/;/espacios → correos únicos. None si alguno es inválido."""
    if isinstance(value, str):
        value = re.split(r"[,;\s]+", value)
    emails = [str(v).strip() for v in (value or []) if str(v).strip()]
    if any(not _EMAIL_RE.match(e) for e in emails):
        return None
    return list(dict.fromkeys(emails))


def load_config(cur) -> dict[str, Any]:
    cur.execute("SELECT * FROM cve_watch_config WHERE id = 1")
    row = cur.fetchone()
    if not row:
        cur.execute("INSERT INTO cve_watch_config (id) VALUES (1) ON CONFLICT (id) DO NOTHING")
        cur.execute("SELECT * FROM cve_watch_config WHERE id = 1")
        row = cur.fetchone()
    cfg = dict(row)
    cfg["min_cvss"] = float(cfg["min_cvss"])
    cfg["reminder_hours"] = {**DEFAULT_REMINDER_HOURS, **(cfg.get("reminder_hours") or {})}
    cfg["recipients_by_category"] = cfg.get("recipients_by_category") or {}
    cfg["excluded_vendors"] = [v.lower() for v in (cfg.get("excluded_vendors") or [])]
    return cfg


def validate_config_update(body: dict[str, Any]) -> dict[str, Any]:
    """Valida lo que manda el panel. Lanza ValueError con mensaje en español."""
    out: dict[str, Any] = {}

    if "min_cvss" in body:
        try:
            v = float(body["min_cvss"])
        except (TypeError, ValueError):
            raise ValueError("El CVSS mínimo debe ser un número")
        if not 0 <= v <= 10:
            raise ValueError("El CVSS mínimo debe estar entre 0 y 10")
        out["min_cvss"] = v

    for key, lo, hi, label in (
        ("max_cve_age_days", 1, 3650, "La antigüedad máxima"),
        ("initial_lookback_days", 1, 30, "La búsqueda inicial"),
    ):
        if key in body:
            try:
                v = int(body[key])
            except (TypeError, ValueError):
                raise ValueError(f"{label} debe ser un número entero de días")
            if not lo <= v <= hi:
                raise ValueError(f"{label} debe estar entre {lo} y {hi} días")
            out[key] = v

    if "reminder_hours" in body:
        rh = body["reminder_hours"] or {}
        clean = {}
        for k in DEFAULT_REMINDER_HOURS:
            try:
                h = int(rh.get(k, DEFAULT_REMINDER_HOURS[k]))
            except (TypeError, ValueError):
                raise ValueError("Las horas de recordatorio deben ser números enteros")
            if not 1 <= h <= 24 * 30:
                raise ValueError("Las horas de recordatorio deben estar entre 1 y 720")
            clean[k] = h
        out["reminder_hours"] = json.dumps(clean)

    if "recipients_default" in body:
        emails = parse_emails(body["recipients_default"])
        if emails is None:
            raise ValueError("Hay un correo inválido en los destinatarios generales")
        out["recipients_default"] = emails

    if "recipients_by_category" in body:
        clean = {}
        for cat, value in (body["recipients_by_category"] or {}).items():
            if cat not in CATEGORIES:
                raise ValueError(f"Categoría desconocida: {cat}")
            emails = parse_emails(value)
            if emails is None:
                raise ValueError(f"Hay un correo inválido en la categoría {CATEGORIES[cat]}")
            if emails:
                clean[cat] = emails
        out["recipients_by_category"] = json.dumps(clean)

    if "excluded_vendors" in body:
        value = body["excluded_vendors"]
        if isinstance(value, str):
            value = re.split(r"[,;\n]+", value)
        out["excluded_vendors"] = sorted({str(v).strip().lower() for v in value or [] if str(v).strip()})

    if "notifications_enabled" in body:
        out["notifications_enabled"] = bool(body["notifications_enabled"])

    return out


def save_config(cur, changes: dict[str, Any]) -> None:
    if not changes:
        return
    cols = ", ".join(f"{k} = %s" for k in changes)
    cur.execute(
        f"UPDATE cve_watch_config SET {cols}, updated_at = NOW() WHERE id = 1",
        list(changes.values()),
    )


def recipients_for(categories: list[str], cfg: dict[str, Any]) -> list[str]:
    """Destinatarios de un ticket: unión de sus categorías; si ninguna tiene, la lista general."""
    by_cat = cfg.get("recipients_by_category") or {}
    emails: list[str] = []
    for cat in categories or []:
        emails.extend(by_cat.get(cat) or [])
    if not emails:
        emails = list(cfg.get("recipients_default") or [])
    return list(dict.fromkeys(emails))
