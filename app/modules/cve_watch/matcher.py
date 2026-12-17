"""
app/modules/cve_watch/matcher.py

Decide si un CVE (ya normalizado por nvd.normalize) nos afecta. Funciones
puras: no tocan la BD ni la red, para poder probarlas.

Cómo se cruza un CVE con un producto vigilado:
  1. Por CPE: NVD lista "vendor:product" vulnerables y alguno coincide con
     los CPE del producto (admite comodín final, p. ej. microsoft:windows_11*).
  2. Por palabra clave en la descripción, en dos casos:
     a) NVD aún no analizó el CVE (sin CPEs). Se confirma con el registro del
        CNA en CVE.org (proveedor/producto/rangos de versión): así "PostgreSQL
        Anonymizer" no cuenta como PostgreSQL. Si CVE.org no identifica el
        producto, queda como coincidencia por palabra clave "sin_verificar".
     b) El CVE ya tiene CPEs del mismo proveedor que el producto: los CVEs de
        IIS (HTTP.sys) llegan con CPEs de Windows, no de IIS.
     Si tiene CPEs de otros proveedores, NVD dice que no es nuestro producto.

Luego se revisa cada activo del inventario de ese producto:
  afectado            → su versión cae en un rango vulnerable
  no_afectado         → su versión está fuera de rango, o es otra edición
                        (Windows Server 2019 vs. un CVE sólo de 2022)
  version_desconocida → sin versión en el inventario (hay que verificar)
  sin_verificar       → coincidencia por palabra clave, sin rangos de versión
Si todos los activos están "no_afectado", el CVE se descarta.
"""
from __future__ import annotations

import fnmatch
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from app.modules.cve_watch.config import PRIORITY_RANK
from app.modules.nmap.nvd_verify import _in_range, _parse_cpe, _version_key

CATEGORY_ORDER = ["red", "servidores", "erp", "hosting", "endpoints", "aplicaciones"]
MAX_ASSETS_PER_TICKET = 500
# Umbral imposible: productos "solo KEV" no abren ticket por CVSS
ONLY_KEV_THRESHOLD = 99.0

# Palabras que pueden acompañar al nombre del producto en el registro del CNA
# sin que sea otro producto ("rabbitmq-server", "Apache Tomcat" de "Apache
# Software Foundation"). Cualquier otra palabra extra = otro producto
# ("PostgreSQL Anonymizer", "Acronis Backup plugin for cPanel").
_CNA_GENERIC = {
    "server", "servers", "http", "httpd", "community", "edition", "enterprise", "core", "broker",
    "standard", "software", "foundation", "project", "inc", "llc", "ltd", "corp", "corporation",
    "the", "agent", "os", "daemon", "service", "services", "platform", "web", "x64", "64", "bit",
    "apache", "microsoft", "windows", "sap", "se", "fortinet", "open", "source",
}


def _tokens(text: str) -> list[str]:
    return [t for t in re.split(r"[^a-z0-9]+", (text or "").lower()) if t]


def _numeric_tokens(text: str) -> set[str]:
    return {t for t in _tokens(text) if t.isdigit()}


def _keyword_re(keyword: str) -> re.Pattern:
    return re.compile(r"(?<![A-Za-z0-9])" + re.escape(keyword.strip()) + r"(?![A-Za-z0-9])", re.IGNORECASE)


_VERSION_RE = re.compile(r"\d+(?:\.\d+)*(?:-[A-Za-z0-9]+)?")


def normalize_version(version: str) -> str:
    """'v7.6.7' → '7.6.7', 'ad 9.8.5' → '9.8.5', '6.0.0 (37205)' → '6.0.0', '9.11.4-P2' igual."""
    m = _VERSION_RE.search(version or "")
    return m.group(0) if m else ""


def cpe_pair(criteria: str) -> tuple[str, str, str] | None:
    """cpe:2.3:a:sap:business_one:10.0:... → ("sap", "business_one", "10.0")."""
    return _parse_cpe(criteria)


def _pattern_matches(pattern: str, vendor: str, product: str) -> bool:
    return fnmatch.fnmatchcase(f"{vendor}:{product}", pattern.strip().lower())


def version_affected(version: str, match: dict[str, Any]) -> bool:
    """¿La versión cae en el rango de un cpeMatch de NVD?"""
    parsed = cpe_pair(match.get("criteria", ""))
    if not parsed:
        return False
    crit_version = parsed[2]
    if crit_version not in ("*", "-", ""):
        # Versión exacta en el CPE: "10.0" cubre 10.0.x (SAP, IIS reportan más dígitos)
        mine, crit = _version_key(version), _version_key(crit_version)
        return bool(crit) and mine[:len(crit)] == crit
    return _in_range(version, match, crit_version)


def _edition_compatible(asset_product: str, cpe_product: str) -> bool:
    """
    Si tanto el nombre del activo como el producto CPE traen números
    (años/ediciones), deben coincidir: "Windows Server 2019" no es
    windows_server_2022; "Windows 11 Pro" no es windows_10_22h2.
    """
    a, c = _numeric_tokens(asset_product), _numeric_tokens(cpe_product)
    return not a or not c or bool(a & c)


def _product_vendors(product: dict[str, Any]) -> set[str]:
    return {c.split(":", 1)[0].lower() for c in product.get("cpes") or []
            if ":" in c and "*" not in c.split(":", 1)[0]}


def cna_entry_matches(entry: dict[str, Any], product: dict[str, Any]) -> bool:
    """¿Este producto afectado según el CNA es nuestro producto vigilado?"""
    for cpe in entry.get("cpes") or []:
        parsed = cpe_pair(cpe)
        if parsed and any(_pattern_matches(pat, parsed[0], parsed[1]) for pat in product.get("cpes") or []):
            return True
    prod_tokens = set(_tokens(entry.get("product", "")))
    vendor_tokens = set(_tokens(entry.get("vendor", "")))
    for kw in product.get("keywords") or []:
        kw_tokens = set(_tokens(kw))
        if not kw_tokens or not kw_tokens <= (prod_tokens | vendor_tokens):
            continue
        if not (prod_tokens - kw_tokens - vendor_tokens - _CNA_GENERIC):
            return True
    return False


_NO_BOUND = {"", "0", "*", "-", "n/a", "unspecified"}
_STATUS_ORDER = {"afectado": 0, "version_desconocida": 1, "sin_verificar": 2}


def cna_version_status(version: str, entries: list[dict[str, Any]]) -> str:
    """Estado de una versión según los rangos del CNA (formato CVE 5)."""
    v = normalize_version(version)
    if not v:
        return "version_desconocida"
    vk = _version_key(v)
    usable = False
    for e in entries:
        versions = e.get("versions") or []
        if not versions and (e.get("defaultStatus") or "").lower() == "affected":
            return "afectado"
        for ver in versions:
            if (ver.get("status") or "").lower() != "affected":
                continue
            start = str(ver.get("version") or "").strip()
            lt, le = ver.get("lessThan"), ver.get("lessThanOrEqual")
            start_ok = start.lower() in _NO_BOUND or vk >= _version_key(normalize_version(start) or start)
            if lt or le:
                usable = True
                bound = str(lt or le).strip()
                if bound in ("*", ""):
                    upper_ok = True
                else:
                    bk = _version_key(normalize_version(bound) or bound)
                    upper_ok = vk < bk if lt else vk <= bk
                if start_ok and upper_ok:
                    return "afectado"
            elif start.lower() not in _NO_BOUND:
                usable = True
                sk = _version_key(normalize_version(start) or start)
                if sk and vk[:len(sk)] == sk:
                    return "afectado"
    return "no_afectado" if usable else "sin_verificar"


def evaluate_assets(product: dict[str, Any], method: str,
                    cpe_hits: list[dict[str, Any]],
                    cna_hits: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    assets = list(product.get("assets") or [])
    for v in product.get("manual_versions") or []:
        assets.append({"source": "manual", "asset": "declarado en el panel",
                       "product": product["name"], "version": v, "detail": ""})

    out = []
    for a in assets:
        version = normalize_version(a.get("version", ""))
        if method == "keyword":
            status = "sin_verificar"
        elif method == "cna":
            status = cna_version_status(version, cna_hits or [])
        else:
            hits = [m for m in cpe_hits
                    if _edition_compatible(a.get("product", ""), (cpe_pair(m["criteria"]) or ("", "", ""))[1])]
            if not hits:
                status = "no_afectado"
            elif not version:
                status = "version_desconocida"
            else:
                status = "afectado" if any(version_affected(version, m) for m in hits) else "no_afectado"
        out.append({
            "product": product["name"],
            "source": a.get("source"),
            "asset": a.get("asset"),
            "inventory_product": a.get("product"),
            "version": a.get("version") or "",
            "detail": a.get("detail") or "",
            "status": status,
        })
    return out


def match_cve(cve: dict[str, Any], products: list[dict[str, Any]], cfg: dict[str, Any],
              kev: dict[str, dict] | None = None, now: datetime | None = None,
              cna_affected: list[dict[str, Any]] | None = None) -> dict[str, Any] | None:
    """
    Devuelve None si el CVE no toca ningún producto vigilado. Si lo toca,
    devuelve el ticket propuesto con:
      eligible → True si debe abrir ticket nuevo (umbral, antigüedad)
      reason   → por qué no es elegible (o por qué se descartó por versión)
      needs_cna → hay coincidencias por palabra clave sin confirmar: conviene
                  consultar CVE.org y volver a llamar con cna_affected
    cna_affected: productos afectados según CVE.org (None = no consultado).
    """
    now = now or datetime.now(timezone.utc)
    kev = kev or {}
    desc = cve.get("description") or ""
    cpe_matches = cve.get("cpe_matches") or []
    pairs = [(m, cpe_pair(m.get("criteria", ""))) for m in cpe_matches]
    pairs = [(m, p) for m, p in pairs if p]
    excluded = set(cfg.get("excluded_vendors") or [])

    matched: list[dict[str, Any]] = []
    assets: list[dict[str, Any]] = []
    discarded_by_version = False
    cve_vendors = {p[0] for _, p in pairs}

    for product in products:
        if not product.get("enabled", True):
            continue
        cpe_hits = [m for m, (vendor, prod, _) in pairs
                    if any(_pattern_matches(pat, vendor, prod) for pat in product.get("cpes") or [])]
        cna_hits: list[dict[str, Any]] = []
        same_vendor = bool(pairs) and bool(cve_vendors & _product_vendors(product))
        if cpe_hits:
            method = "cpe"
        elif product.get("keywords") and (not pairs or same_vendor):
            if not any(_keyword_re(k).search(desc) for k in product["keywords"] if k.strip()):
                continue
            if any(_keyword_re(k).search(desc) for k in product.get("exclude_keywords") or [] if k.strip()):
                continue
            if not pairs and any(_keyword_re(v).search(desc) for v in excluded):
                continue
            method = "keyword"
            if not pairs and cna_affected is not None:
                cna_hits = [a for a in cna_affected if cna_entry_matches(a, product)]
                if not cna_hits:
                    continue
                # Los rangos del fabricante mandan sobre los de terceros (ADP)
                cna_hits = [a for a in cna_hits if a.get("_source") != "adp"] or cna_hits
                method = "cna"
        else:
            continue

        evaluated = evaluate_assets(product, method, cpe_hits, cna_hits)
        if evaluated and all(a["status"] == "no_afectado" for a in evaluated):
            discarded_by_version = True
            continue

        matched.append({
            "id": product.get("id"), "name": product["name"], "category": product.get("category"),
            "method": method, "min_cvss": product.get("min_cvss"), "only_kev": bool(product.get("only_kev")),
            "cpes": sorted({f"{p[0]}:{p[1]}" for m, p in pairs if m in cpe_hits}),
        })
        assets.extend(a for a in evaluated if a["status"] != "no_afectado")

    if not matched:
        return {"eligible": False, "reason": "no_afectado_por_version", "cve_id": cve.get("cve_id")} \
            if discarded_by_version else None

    kev_entry = kev.get((cve.get("cve_id") or "").upper())
    in_kev = bool(cve.get("kev_date_added") or kev_entry)
    score = cve.get("cvss_score")
    thresholds = [ONLY_KEV_THRESHOLD if p["only_kev"] else
                  float(p["min_cvss"]) if p.get("min_cvss") is not None else float(cfg.get("min_cvss", 7.0))
                  for p in matched]
    threshold = min(thresholds)

    severity = cve.get("severity") or "none"
    priority = "kev" if in_kev else severity if severity in ("critical", "high") else "other"

    kev_added = _to_date(cve.get("kev_date_added") or (kev_entry or {}).get("date_added"))
    max_age = timedelta(days=int(cfg.get("max_cve_age_days", 60)))
    published = cve.get("published_at")
    recent = (published is not None and published >= now - max_age) or \
             (kev_added is not None and kev_added >= (now - max_age).date())

    reason = None
    if not (in_kev or (score is not None and score >= threshold)):
        reason = "sin_puntaje" if score is None else "bajo_umbral"
    elif not recent:
        reason = "antiguo"

    categories = sorted({p["category"] for p in matched if p.get("category")},
                        key=lambda c: CATEGORY_ORDER.index(c) if c in CATEGORY_ORDER else 99)

    title = (cve.get("title") or (kev_entry or {}).get("name") or "").strip()
    if not title:
        first = re.split(r"(?<=[.!?])\s", desc.strip(), maxsplit=1)[0]
        title = first[:160] + ("…" if len(first) > 160 else "")

    return {
        **{k: cve.get(k) for k in ("cve_id", "description", "cvss_score", "cvss_version", "cvss_vector",
                                    "severity", "published_at", "nvd_last_modified", "nvd_status",
                                    "kev_due_date", "kev_required_action", "refs")},
        "title": title,
        "in_kev": in_kev,
        "kev_ransomware": bool(kev_entry and kev_entry.get("ransomware")),
        "kev_date_added": kev_added,
        "priority": priority,
        "categories": categories,
        "category": categories[0] if categories else "aplicaciones",
        "matched_products": matched,
        # Primero lo confirmado como afectado; luego lo que hay que verificar
        "affected_assets": sorted(assets, key=lambda a: _STATUS_ORDER.get(a["status"], 9))[:MAX_ASSETS_PER_TICKET],
        "match_method": next((m for m in ("cpe", "cna", "keyword") if any(p["method"] == m for p in matched))),
        "eligible": reason is None,
        "reason": reason,
        "needs_cna": cna_affected is None and not pairs and any(p["method"] == "keyword" for p in matched),
    }


def _to_date(value: Any):
    if value is None or value == "":
        return None
    if hasattr(value, "year") and not isinstance(value, datetime):
        return value
    if isinstance(value, datetime):
        return value.date()
    try:
        return datetime.strptime(str(value)[:10], "%Y-%m-%d").date()
    except ValueError:
        return None


def is_escalation(old_priority: str, new_priority: str) -> bool:
    return PRIORITY_RANK.get(new_priority, 0) > PRIORITY_RANK.get(old_priority, 0)
