"""
app/pipeline/registry.py

Registro central de módulos del SOC.
Todos los módulos deben exponer una clase con método execute(**kwargs)
o una función run_<modulo>_pipeline(**kwargs).
"""
from __future__ import annotations

import logging

logger = logging.getLogger("soc-platform")

# ---------------------------------------------------------------------------
# Sentinel
# ---------------------------------------------------------------------------
try:
    from app.modules.sentinel.service import SentinelPipeline
    _sentinel = SentinelPipeline()
except Exception as e:
    logger.warning(f"[registry] Sentinel no disponible: {e}")
    class _FallbackSentinel:
        name = "sentinel"
        def execute(self, **kwargs):
            return {"ok": False, "module": "sentinel", "error": "no disponible"}
    _sentinel = _FallbackSentinel()

# ---------------------------------------------------------------------------
# Snyk
# ---------------------------------------------------------------------------
try:
    from app.modules.snyk.service import run_snyk_scan_for_repos
    from pathlib import Path

    class _SnykPipeline:
        name = "snyk"
        def execute(self, **kwargs):
            batch_file = kwargs.get("repos_file")
            sync_error = None
            if batch_file is None:
                # Sin batch explícito: regenerar el batch con los repos que en
                # GitHub tienen ambiente=produccion. Si falla, se usa el último.
                batch_file = "repos_snyk_batch.txt"
                try:
                    from app.pipeline.sync_repos import sync_repos
                    sync_repos()
                except Exception as e:
                    sync_error = str(e)
                    logger.warning(f"[snyk] sync_repos falló, se usa el batch existente: {e}")
            batch_path = Path(batch_file)
            if not batch_path.exists():
                return {"ok": False, "module": "snyk", "error": f"batch file no encontrado: {batch_file}"}
            repo_paths = [
                line.strip() for line in batch_path.read_text().splitlines()
                if line.strip() and not line.startswith("#")
            ]
            if not repo_paths:
                return {"ok": True, "module": "snyk", "message": "No hay repos en el batch file"}
            results = run_snyk_scan_for_repos(repo_paths)
            total   = sum(r.get("findings_count", 0) for r in results)
            failed  = sum(1 for r in results if r.get("status") == "failed_cli_error")
            return {
                "ok":      True,
                "module":  "snyk",
                "message": f"Snyk completado: {len(results)} repos, {total} findings"
                           + (f" (sync_repos falló: {sync_error})" if sync_error else ""),
                "results": results,
                "total_findings": total,
                "failed": failed,
            }

    _snyk = _SnykPipeline()
except Exception as e:
    logger.warning(f"[registry] Snyk no disponible: {e}")
    class _FallbackSnyk:
        name = "snyk"
        def execute(self, **kwargs):
            return {"ok": False, "module": "snyk", "error": "no disponible"}
    _snyk = _FallbackSnyk()

# ---------------------------------------------------------------------------
# Nmap
# ---------------------------------------------------------------------------
try:
    from app.modules.nmap.service import NmapPipeline
    _nmap = NmapPipeline()
except Exception as e:
    logger.warning(f"[registry] Nmap no disponible: {e}")
    class _FallbackNmap:
        name = "nmap"
        def execute(self, **kwargs):
            return {"ok": False, "module": "nmap", "error": "no disponible"}
    _nmap = _FallbackNmap()

# ---------------------------------------------------------------------------
# Fortinet
# ---------------------------------------------------------------------------
try:
    from app.modules.fortinet.service import run_fortinet_pipeline

    class _FortinetPipeline:
        name = "fortinet"
        def execute(self, **kwargs):
            return run_fortinet_pipeline(**kwargs)

    _fortinet = _FortinetPipeline()
except Exception as e:
    logger.warning(f"[registry] Fortinet no disponible: {e}")
    class _FallbackFortinet:
        name = "fortinet"
        def execute(self, **kwargs):
            return {"ok": False, "module": "fortinet", "error": "no disponible"}
    _fortinet = _FallbackFortinet()

# ---------------------------------------------------------------------------
# cPanel / WHM
# ---------------------------------------------------------------------------
try:
    from app.modules.cpanel.service import run_cpanel_pipeline

    class _CpanelPipeline:
        name = "cpanel"
        def execute(self, **kwargs):
            return run_cpanel_pipeline(**kwargs)

    _cpanel = _CpanelPipeline()
except Exception as e:
    logger.warning(f"[registry] cPanel no disponible: {e}")
    class _FallbackCpanel:
        name = "cpanel"
        def execute(self, **kwargs):
            return {"ok": False, "module": "cpanel", "error": "no disponible"}
    _cpanel = _FallbackCpanel()

# ---------------------------------------------------------------------------
# Replicación remota
# ---------------------------------------------------------------------------
try:
    from app.modules.replication.service import ReplicationPipeline
    _replication = ReplicationPipeline()
except Exception as e:
    logger.warning(f"[registry] Replicación no disponible: {e}")
    class _FallbackReplication:
        name = "replication"
        def execute(self, **kwargs):
            return {"ok": False, "module": "replication", "error": "no disponible"}
    _replication = _FallbackReplication()

# ---------------------------------------------------------------------------
# Vigilancia de CVEs (NVD × inventario propio → tickets)
# ---------------------------------------------------------------------------
try:
    from app.modules.cve_watch.service import run_cve_watch_pipeline

    class _CveWatchPipeline:
        name = "cve_watch"
        def execute(self, **kwargs):
            return run_cve_watch_pipeline(**kwargs)

    _cve_watch = _CveWatchPipeline()
except Exception as e:
    logger.warning(f"[registry] CVE watch no disponible: {e}")
    class _FallbackCveWatch:
        name = "cve_watch"
        def execute(self, **kwargs):
            return {"ok": False, "module": "cve_watch", "error": "no disponible"}
    _cve_watch = _FallbackCveWatch()

# ---------------------------------------------------------------------------
# Registro central
# ---------------------------------------------------------------------------
MODULES = {
    "sentinel":    _sentinel,
    "snyk":        _snyk,
    "nmap":        _nmap,
    "fortinet":    _fortinet,
    "cpanel":      _cpanel,
    "replication": _replication,
    "cve_watch":   _cve_watch,
}


def get_module(name: str):
    if name not in MODULES:
        raise ValueError(f"Módulo no registrado: '{name}'. Disponibles: {list(MODULES)}")
    return MODULES[name]
