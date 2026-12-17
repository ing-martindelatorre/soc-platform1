"""
Destinos de tráfico Fortinet — a qué sitios, apps, IPs y países sale el tráfico.

Lo consume /api/fortinet/traffic (dashboard/server.py) y la página
fortinet_traffic_dashboard.html. Consulta en vivo fortinet_threats:
  - source='webfilter' → dominios (hostname) y categoría (catdesc). No trae bytes.
  - source='traffic'   → app, IP destino, país, servicio y bytes enviados/recibidos.

Solo ventanas de 24 h y 7 días: con 30 días el tráfico son millones de filas y la
agregación tarda ~30 s. Las respuestas se cachean CACHE_TTL_SECONDS por combinación
de filtros para no repetir la agregación en cada refresco de la página.
"""

from __future__ import annotations

import ipaddress
import threading
import time
from collections import defaultdict
from typing import Any, Callable

ALLOWED_HOURS = (24, 168)
CACHE_TTL_SECONDS = 90
MAX_FILTER_LEN = 100

TOP_SITES = 150
TOP_APPS = 100
TOP_DESTINATIONS = 150
TOP_SOURCES = 100
RECENT_ROWS = 300

# Sufijos de dos niveles más comunes, para agrupar "www.google.com.mx" → "google.com.mx"
_TWO_LEVEL_SUFFIXES = frozenset({
    "com.mx", "gob.mx", "org.mx", "edu.mx", "net.mx",
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.br", "com.ar", "com.co", "com.pe", "com.cl", "com.es",
    "co.jp", "ne.jp", "com.au", "net.au", "com.cn", "com.hk", "co.in",
})

# Dominio base → servicio, para leer de un vistazo a qué marca va el tráfico
_BRANDS = {
    "google.com": "Google", "google.com.mx": "Google", "googleapis.com": "Google",
    "gstatic.com": "Google", "googleusercontent.com": "Google", "gvt1.com": "Google",
    "gvt2.com": "Google", "doubleclick.net": "Google Ads", "googlesyndication.com": "Google Ads",
    "googleadservices.com": "Google Ads", "google-analytics.com": "Google",
    "youtube.com": "YouTube", "googlevideo.com": "YouTube", "ytimg.com": "YouTube",
    "facebook.com": "Facebook", "facebook.net": "Facebook", "fbcdn.net": "Facebook",
    "fb.com": "Facebook", "instagram.com": "Instagram", "cdninstagram.com": "Instagram",
    "whatsapp.com": "WhatsApp", "whatsapp.net": "WhatsApp", "messenger.com": "Facebook",
    "tiktok.com": "TikTok", "tiktokcdn.com": "TikTok", "tiktokv.com": "TikTok",
    "byteoversea.com": "TikTok", "ibytedtos.com": "TikTok",
    "microsoft.com": "Microsoft", "office.com": "Microsoft 365", "office.net": "Microsoft 365",
    "office365.com": "Microsoft 365", "microsoftonline.com": "Microsoft 365",
    "sharepoint.com": "Microsoft 365", "live.com": "Microsoft", "windows.net": "Microsoft",
    "windowsupdate.com": "Windows Update", "msftconnecttest.com": "Microsoft",
    "skype.com": "Microsoft Teams", "teams.microsoft.com": "Microsoft Teams",
    "apple.com": "Apple", "icloud.com": "Apple iCloud", "mzstatic.com": "Apple",
    "amazon.com": "Amazon", "amazonaws.com": "AWS", "amazonvideo.com": "Prime Video",
    "netflix.com": "Netflix", "nflxvideo.net": "Netflix", "spotify.com": "Spotify",
    "scdn.co": "Spotify", "dropbox.com": "Dropbox", "dropboxapi.com": "Dropbox",
    "x.com": "X / Twitter", "twitter.com": "X / Twitter", "twimg.com": "X / Twitter",
    "linkedin.com": "LinkedIn", "licdn.com": "LinkedIn", "zoom.us": "Zoom",
    "cloudflare.com": "Cloudflare", "akamaihd.net": "Akamai CDN", "akamaized.net": "Akamai CDN",
    "mercadolibre.com.mx": "Mercado Libre", "mercadolibre.com": "Mercado Libre",
    "openai.com": "OpenAI", "chatgpt.com": "OpenAI", "anthropic.com": "Anthropic",
    "claude.ai": "Anthropic",
}

_cache: dict[tuple, tuple[float, dict]] = {}
_cache_lock = threading.Lock()


def base_domain(hostname: str | None) -> str:
    """Dominio registrable aproximado: 'z-m-gateway.facebook.com' → 'facebook.com'."""
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    if ".".join(parts[-2:]) in _TWO_LEVEL_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def brand_for(domain: str) -> str:
    return _BRANDS.get(domain, "")


def _like(value: str) -> str:
    """Patrón ILIKE con los comodines del usuario escapados."""
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _filters(hours: int, device_name: str | None, q: str, src: str, source: str) -> tuple[str, list]:
    """WHERE común. 'q' busca en el destino, 'src' en el origen (IP / equipo / usuario)."""
    sql = ["source = %s", "collected_at >= NOW() - make_interval(hours => %s)"]
    params: list[Any] = [source, hours]
    if device_name:
        sql.append("device_name = %s")
        params.append(device_name)
    if q:
        cols = ("hostname", "url", "catdesc", "dstip", "dstcountry") if source == "webfilter" \
            else ("app", "hostname", "dstip", "dstcountry", "service")
        sql.append("(" + " OR ".join(f"{c} ILIKE %s" for c in cols) + ")")
        params.extend([_like(q)] * len(cols))
    if src:
        cols = ("srcip", "srcname", "user_hostname", "user_email")
        sql.append("(" + " OR ".join(f"{c} ILIKE %s" for c in cols) + ")")
        params.extend([_like(src)] * len(cols))
    return " AND ".join(sql), params


def _num(v: Any) -> int:
    return int(v or 0)


def _attach_ip_orgs(db_connect: Callable, dests: list[dict]) -> None:
    """
    Agrega 'org' (dueño de la IP) desde ip_reputation_cache, que llena el enriquecedor
    ip_intel. Solo lee la caché —sin TTL: el dueño de una IP casi no cambia— para no
    hacer consultas externas en una petición del dashboard.
    """
    ips = [d["dstip"] for d in dests if d.get("dstip")]
    if not ips:
        return
    try:
        with db_connect() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    SELECT ip, COALESCE(NULLIF(org, ''), trust_reason) AS org, hostnames
                    FROM ip_reputation_cache WHERE ip = ANY(%s)
                """, (ips,))
                info = {r["ip"]: r for r in cur.fetchall()}
    except Exception:
        return  # la tabla se crea al primer uso de ip_intel; sin ella no hay org
    for d in dests:
        r = info.get(d.get("dstip"))
        if r:
            d["org"] = r["org"] or ""
            hostnames = r["hostnames"] or []
            d["rdns"] = hostnames[0] if isinstance(hostnames, list) and hostnames else ""


def build_traffic_destinations(
    db_connect: Callable,
    hours: int = 24,
    device_name: str | None = None,
    q: str = "",
    src: str = "",
) -> dict:
    if hours not in ALLOWED_HOURS:
        hours = 24
    q = (q or "").strip()[:MAX_FILTER_LEN]
    src = (src or "").strip()[:MAX_FILTER_LEN]

    key = (hours, device_name or "", q.lower(), src.lower())
    now = time.time()
    with _cache_lock:
        hit = _cache.get(key)
        if hit and now - hit[0] < CACHE_TTL_SECONDS:
            return hit[1]

    t0 = time.time()
    web_where, web_params = _filters(hours, device_name, q, src, "webfilter")
    tr_where, tr_params = _filters(hours, device_name, q, src, "traffic")

    with db_connect() as conn:
        with conn.cursor() as cur:
            # JIT añadía ~2 s de compilación a cada agregación sin acelerarla
            cur.execute("SET LOCAL jit = off")
            cur.execute("SET LOCAL statement_timeout = '60s'")

            # ── Webfilter: dominios ────────────────────────────────────────────
            cur.execute(f"""
                SELECT LOWER(hostname) AS hostname,
                       MAX(catdesc)    AS catdesc,
                       COUNT(*)        AS hits,
                       COUNT(*) FILTER (WHERE action IN ('blocked', 'block', 'deny')) AS blocked,
                       COUNT(DISTINCT srcip) AS users,
                       MAX(collected_at)     AS last_seen
                FROM fortinet_threats
                WHERE {web_where} AND hostname IS NOT NULL AND hostname <> ''
                GROUP BY LOWER(hostname)
            """, web_params)
            host_rows = cur.fetchall()

            cur.execute(f"""
                SELECT srcip,
                       COUNT(*) AS hits,
                       COUNT(*) FILTER (WHERE action IN ('blocked', 'block', 'deny')) AS blocked,
                       COUNT(DISTINCT LOWER(hostname)) AS hosts,
                       MAX(user_hostname) AS user_hostname,
                       MAX(user_email)    AS user_email
                FROM fortinet_threats
                WHERE {web_where} AND srcip IS NOT NULL
                GROUP BY srcip
            """, web_params)
            web_src_rows = cur.fetchall()

            cur.execute(f"""
                SELECT COALESCE(catdesc, 'Sin categoría') AS category,
                       COUNT(*) AS hits,
                       COUNT(*) FILTER (WHERE action IN ('blocked', 'block', 'deny')) AS blocked
                FROM fortinet_threats
                WHERE {web_where}
                GROUP BY 1 ORDER BY hits DESC LIMIT 40
            """, web_params)
            categories = [dict(r) for r in cur.fetchall()]

            # ── Tráfico forward: una sola pasada con GROUPING SETS ─────────────
            cur.execute(f"""
                SELECT GROUPING(app) AS g_app, GROUPING(dstip) AS g_dst,
                       GROUPING(srcip) AS g_src, GROUPING(dstcountry) AS g_cty,
                       app, dstip, srcip, dstcountry,
                       COUNT(*) AS sessions,
                       COALESCE(SUM(sentbyte), 0) AS sent,
                       COALESCE(SUM(rcvdbyte), 0) AS rcvd,
                       COUNT(DISTINCT srcip) AS users,
                       COUNT(*) FILTER (WHERE action IN ('deny', 'blocked', 'block', 'dropped')) AS blocked,
                       MAX(app)           AS any_app,
                       MAX(dstcountry)    AS any_country,
                       MAX(service)       AS any_service,
                       MAX(dstport)       AS any_port,
                       MAX(user_hostname) AS user_hostname,
                       MAX(user_email)    AS user_email,
                       MAX(srcname)       AS srcname
                FROM fortinet_threats
                WHERE {tr_where}
                GROUP BY GROUPING SETS ((app), (dstip), (srcip), (dstcountry), ())
            """, tr_params)
            tr_rows = cur.fetchall()

            cur.execute(f"""
                (SELECT 'web' AS kind, collected_at, log_date, log_time, srcip, user_hostname, user_email,
                        hostname AS destination, url AS detail, catdesc AS category, action,
                        dstip, dstcountry, NULL::bigint AS bytes
                 FROM fortinet_threats WHERE {web_where}
                 ORDER BY collected_at DESC LIMIT %s)
                UNION ALL
                (SELECT 'traffic', collected_at, log_date, log_time, srcip, user_hostname, user_email,
                        COALESCE(NULLIF(hostname, ''), app, dstip), service, app, action,
                        dstip, dstcountry, COALESCE(sentbyte, 0) + COALESCE(rcvdbyte, 0)
                 FROM fortinet_threats WHERE {tr_where}
                 ORDER BY collected_at DESC LIMIT %s)
                ORDER BY collected_at DESC LIMIT %s
            """, web_params + [RECENT_ROWS] + tr_params + [RECENT_ROWS, RECENT_ROWS])
            recent = [dict(r) for r in cur.fetchall()]

    # ── Sitios: agrupar subdominios por dominio base ─────────────────────────
    sites: dict[str, dict] = {}
    subs: dict[str, list] = defaultdict(list)
    for r in host_rows:
        dom = base_domain(r["hostname"])
        s = sites.setdefault(dom, {"domain": dom, "brand": brand_for(dom), "hits": 0, "blocked": 0,
                                   "users": 0, "categories": set(), "subdomains": 0, "last_seen": None})
        s["hits"] += r["hits"]
        s["blocked"] += r["blocked"]
        # Aproximado: el máximo por subdominio (el mismo equipo puede contar en varios)
        s["users"] = max(s["users"], r["users"])
        if r["catdesc"]:
            s["categories"].add(r["catdesc"])
        s["subdomains"] += 1
        if r["last_seen"] and (s["last_seen"] is None or r["last_seen"] > s["last_seen"]):
            s["last_seen"] = r["last_seen"]
        subs[dom].append((r["hits"], r["hostname"]))
    site_list = sorted(sites.values(), key=lambda s: s["hits"], reverse=True)[:TOP_SITES]
    for s in site_list:
        s["categories"] = sorted(s["categories"])
        s["top_hosts"] = [h for _, h in sorted(subs[s["domain"]], reverse=True)[:5]]

    # ── Tráfico: separar los grouping sets ───────────────────────────────────
    total = {"sessions": 0, "sent": 0, "rcvd": 0, "users": 0, "blocked": 0}
    apps, dests, srcs, countries = [], [], [], []
    for r in tr_rows:
        g = (r["g_app"], r["g_dst"], r["g_src"], r["g_cty"])
        base = {"sessions": _num(r["sessions"]), "sent": _num(r["sent"]), "rcvd": _num(r["rcvd"]),
                "bytes": _num(r["sent"]) + _num(r["rcvd"]), "users": _num(r["users"]),
                "blocked": _num(r["blocked"])}
        if g == (1, 1, 1, 1):
            total = base
        elif g == (0, 1, 1, 1):
            apps.append({"app": r["app"] or "(sin identificar)", **base})
        elif g == (1, 0, 1, 1):
            dests.append({"dstip": r["dstip"], "country": r["any_country"], "app": r["any_app"],
                          "service": r["any_service"], "port": r["any_port"], **base})
        elif g == (1, 1, 0, 1):
            srcs.append({"srcip": r["srcip"], "user_hostname": r["user_hostname"],
                         "user_email": r["user_email"], "srcname": r["srcname"], **base})
        elif g == (1, 1, 1, 0):
            countries.append({"country": r["dstcountry"] or "Desconocido", **base})

    def top(items: list, n: int) -> list:
        return sorted(items, key=lambda x: (x["bytes"], x["sessions"]), reverse=True)[:n]

    # Equipos: el tráfico forward da bytes; el webfilter, qué sitios visita (sin bytes).
    # Se combinan por IP origen para que filtrar por un dominio también muestre quién lo visita.
    by_src = {s["srcip"]: {**s, "web_hits": 0, "web_blocked": 0, "web_hosts": 0} for s in srcs}
    for r in web_src_rows:
        s = by_src.setdefault(r["srcip"], {
            "srcip": r["srcip"], "user_hostname": r["user_hostname"], "user_email": r["user_email"],
            "srcname": None, "sessions": 0, "sent": 0, "rcvd": 0, "bytes": 0, "users": 1, "blocked": 0,
        })
        s["web_hits"] = _num(r["hits"])
        s["web_blocked"] = _num(r["blocked"])
        s["web_hosts"] = _num(r["hosts"])
        s["user_hostname"] = s.get("user_hostname") or r["user_hostname"]
        s["user_email"] = s.get("user_email") or r["user_email"]
    sources = sorted(by_src.values(), key=lambda x: (x["bytes"], x.get("web_hits", 0)), reverse=True)[:TOP_SOURCES]
    if not any(s["bytes"] for s in sources):
        sources = sorted(by_src.values(), key=lambda x: x.get("web_hits", 0), reverse=True)[:TOP_SOURCES]

    top_dests = top(dests, TOP_DESTINATIONS)
    _attach_ip_orgs(db_connect, top_dests)

    data = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "hours": hours,
        "device": device_name,
        "filters": {"q": q, "src": src},
        "kpis": {
            "sessions": total["sessions"],
            "bytes_sent": total["sent"],
            "bytes_rcvd": total["rcvd"],
            "blocked_sessions": total["blocked"],
            "sources": len(by_src),
            "dst_ips": len(dests),
            "web_requests": sum(r["hits"] for r in host_rows),
            "web_blocked": sum(r["blocked"] for r in host_rows),
            "domains": len(sites),
            "hostnames": len(host_rows),
        },
        "sites": site_list,
        "categories": categories,
        "apps": top(apps, TOP_APPS),
        "destinations": top_dests,
        "sources": sources,
        "countries": top(countries, 60),
        "recent": recent,
        "query_seconds": round(time.time() - t0, 2),
    }

    with _cache_lock:
        if len(_cache) > 200:
            _cache.clear()
        _cache[key] = (time.time(), data)
    return data
