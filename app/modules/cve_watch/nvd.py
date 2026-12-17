"""
app/modules/cve_watch/nvd.py

Cliente de la API 2.0 de NVD para la vigilancia de CVEs, y enriquecimiento
con EPSS (FIRST). El catálogo CISA KEV se reutiliza de app/modules/nmap/kev.py.

NVD sin API key admite ~5 peticiones cada 30 s; con NVD_API_KEY (opcional,
gratuita en https://nvd.nist.gov/developers/request-an-api-key) unas 50.
"""
from __future__ import annotations

import logging
import os
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator

import requests

logger = logging.getLogger("soc-platform")

NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_CPE_URL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"

PAGE_SIZE = 2000
# NVD no admite ventanas de lastModified mayores a 120 días
MAX_WINDOW_DAYS = 120

_last_request = 0.0


def _interval() -> float:
    return 0.8 if os.getenv("NVD_API_KEY") else 6.5


def _get(url: str, params: dict[str, Any]) -> dict[str, Any]:
    """GET a NVD respetando el límite de peticiones y reintentando 403/429/5xx."""
    global _last_request
    headers = {}
    if os.getenv("NVD_API_KEY"):
        headers["apiKey"] = os.getenv("NVD_API_KEY")
    for attempt in range(5):
        wait = _interval() - (time.monotonic() - _last_request)
        if wait > 0:
            time.sleep(wait)
        _last_request = time.monotonic()
        try:
            resp = requests.get(url, params=params, headers=headers, timeout=90)
        except (requests.Timeout, requests.ConnectionError) as exc:
            if attempt == 4:
                raise
            logger.warning(f"[cve_watch] NVD {type(exc).__name__}, reintento {attempt + 1}")
            time.sleep(15 * (attempt + 1))
            continue
        # NVD responde 403 cuando se excede el límite de peticiones
        if resp.status_code in (403, 429, 500, 502, 503, 504):
            if attempt == 4:
                resp.raise_for_status()
            logger.warning(f"[cve_watch] NVD HTTP {resp.status_code}, reintento {attempt + 1}")
            time.sleep(15 * (attempt + 1))
            continue
        resp.raise_for_status()
        return resp.json()
    raise RuntimeError("NVD no respondió")


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def iter_modified(start: datetime, end: datetime) -> Iterator[dict[str, Any]]:
    """CVEs (registro 'cve' de NVD) modificados en [start, end], paginando."""
    chunk_start = start
    while chunk_start < end:
        chunk_end = min(end, chunk_start + timedelta(days=MAX_WINDOW_DAYS))
        index = 0
        while True:
            data = _get(NVD_CVE_URL, {
                "lastModStartDate": _iso(chunk_start),
                "lastModEndDate": _iso(chunk_end),
                "resultsPerPage": PAGE_SIZE,
                "startIndex": index,
            })
            vulns = data.get("vulnerabilities") or []
            for v in vulns:
                if v.get("cve"):
                    yield v["cve"]
            index += len(vulns)
            if not vulns or index >= int(data.get("totalResults") or 0):
                break
        chunk_start = chunk_end


def fetch_cve(cve_id: str) -> dict[str, Any] | None:
    data = _get(NVD_CVE_URL, {"cveId": cve_id})
    vulns = data.get("vulnerabilities") or []
    return vulns[0]["cve"] if vulns else None


def search_cpe_products(keyword: str, limit: int = 25) -> list[dict[str, str]]:
    """Busca en el diccionario CPE de NVD → [{vendor, product, title}] únicos por vendor:product."""
    data = _get(NVD_CPE_URL, {"keywordSearch": keyword, "resultsPerPage": 200})
    seen: dict[str, dict[str, str]] = {}
    for p in data.get("products") or []:
        cpe = p.get("cpe") or {}
        fields = (cpe.get("cpeName") or "").split(":")
        if len(fields) < 5:
            continue
        key = f"{fields[3]}:{fields[4]}"
        if key not in seen:
            title = next((t.get("title") for t in cpe.get("titles") or [] if t.get("lang") == "en"), "")
            seen[key] = {"cpe": key, "vendor": fields[3], "product": fields[4], "title": title or ""}
        if len(seen) >= limit:
            break
    return list(seen.values())


# =============================================================================
# Normalización del registro NVD
# =============================================================================

def _cvss(cve: dict[str, Any]) -> tuple[float | None, str | None, str | None]:
    metrics = cve.get("metrics") or {}
    for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV40", "4.0"),
                     ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        entries = metrics.get(key) or []
        if not entries:
            continue
        # Preferir la evaluación primaria (NVD) sobre la del CNA
        entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = entry.get("cvssData") or {}
        if data.get("baseScore") is not None:
            return float(data["baseScore"]), ver, data.get("vectorString")
    return None, None, None


def severity_of(score: float | None) -> str:
    if score is None:
        return "none"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def vulnerable_cpe_matches(cve: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                if m.get("vulnerable") and m.get("criteria"):
                    out.append(m)
    return out


def normalize(cve: dict[str, Any]) -> dict[str, Any]:
    score, ver, vector = _cvss(cve)
    desc = next((d.get("value") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "") or ""
    refs = []
    for r in (cve.get("references") or [])[:15]:
        url = r.get("url") or ""
        if url.startswith(("https://", "http://")):
            refs.append({"url": url[:500], "tags": (r.get("tags") or [])[:4]})
    return {
        "cve_id": cve.get("id", "").upper(),
        "description": desc,
        "title": cve.get("cisaVulnerabilityName") or "",
        "cvss_score": score,
        "cvss_version": ver,
        "cvss_vector": vector,
        "severity": severity_of(score),
        "published_at": _parse_dt(cve.get("published")),
        "nvd_last_modified": _parse_dt(cve.get("lastModified")),
        "nvd_status": cve.get("vulnStatus"),
        "kev_date_added": cve.get("cisaExploitAdd"),
        "kev_due_date": cve.get("cisaActionDue"),
        "kev_required_action": cve.get("cisaRequiredAction"),
        "cpe_matches": vulnerable_cpe_matches(cve),
        "refs": refs,
    }


# =============================================================================
# CVE.org (registro oficial del CNA)
# =============================================================================

CVE_ORG_URL = "https://cveawg.mitre.org/api/cve/{}"
_NA = {"", "n/a", "na", "unknown", "unspecified"}


def fetch_cna_affected(cve_id: str) -> list[dict[str, Any]] | None:
    """
    Productos afectados según el CNA que publicó el CVE (y el ADP de CISA):
    [{vendor, product, versions, defaultStatus, cpes}]. Sirve para confirmar
    coincidencias por palabra clave mientras NVD no asigna CPEs.
    None = no se pudo consultar o el CNA no identifica el producto ("n/a").
    """
    try:
        resp = requests.get(CVE_ORG_URL.format(cve_id), timeout=30)
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        containers = resp.json().get("containers") or {}
    except Exception as exc:
        logger.warning(f"[cve_watch] CVE.org no disponible para {cve_id}: {exc}")
        return None
    # "_source" distingue al fabricante (cna) de terceros (adp): un ADP puede
    # describir un producto propio que embebe al nuestro con otros rangos
    # (Siemens RUGGEDCOM con FortiOS), y el matcher prefiere al CNA.
    affected = [{**a, "_source": "cna"} for a in (containers.get("cna") or {}).get("affected") or []
                if isinstance(a, dict)]
    for adp in containers.get("adp") or []:
        affected.extend({**a, "_source": "adp"} for a in (adp or {}).get("affected") or [] if isinstance(a, dict))
    affected = [a for a in affected
                if isinstance(a, dict) and (str(a.get("product") or "").strip().lower() not in _NA
                                            or a.get("cpes"))]
    return affected or None


# =============================================================================
# EPSS
# =============================================================================

def fetch_epss(cve_ids: list[str]) -> dict[str, tuple[float, float]]:
    """{CVE: (epss, percentil)}. Si FIRST no responde, devuelve lo que haya."""
    out: dict[str, tuple[float, float]] = {}
    ids = sorted(set(cve_ids))
    for i in range(0, len(ids), 100):
        try:
            resp = requests.get(EPSS_URL, params={"cve": ",".join(ids[i:i + 100])}, timeout=30)
            resp.raise_for_status()
            for row in resp.json().get("data") or []:
                out[row["cve"].upper()] = (float(row["epss"]), float(row["percentile"]))
        except Exception as exc:
            logger.warning(f"[cve_watch] EPSS no disponible: {exc}")
            break
    return out
