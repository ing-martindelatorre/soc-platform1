"""Pruebas del cruce CVE × inventario (app/modules/cve_watch/matcher.py), sin BD ni red."""
from datetime import datetime, timedelta, timezone

from app.modules.cve_watch.config import recipients_for
from app.modules.cve_watch.matcher import cna_entry_matches, cna_version_status, match_cve, normalize_version

NOW = datetime(2026, 12, 17, tzinfo=timezone.utc)
CFG = {"min_cvss": 7.0, "max_cve_age_days": 60, "excluded_vendors": ["oracle"]}


def _cve(**kw):
    base = {"cve_id": "CVE-2026-0001", "description": "", "cvss_score": 8.1, "severity": "high",
            "published_at": NOW - timedelta(days=2), "cpe_matches": [], "refs": []}
    base.update(kw)
    return base


def _cpe(vendor, product, version="*", **bounds):
    return {"criteria": f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*", "vulnerable": True, **bounds}


FORTIOS = {"id": 1, "name": "FortiOS", "category": "red", "cpes": ["fortinet:fortios"],
           "keywords": ["FortiOS"], "inventory_patterns": ["FortiOS"],
           "assets": [{"source": "fortinet", "asset": "morelos", "product": "FortiOS", "version": "7.6.7"},
                      {"source": "fortinet", "asset": "telas", "product": "FortiOS", "version": "7.6.8"}]}
WINSRV = {"id": 2, "name": "Windows Server", "category": "servidores", "cpes": ["microsoft:windows_server_20*"],
          "keywords": [], "min_cvss": 9.0,
          "assets": [{"source": "s1_os", "asset": "SRV1", "product": "Windows Server 2022 Standard", "version": ""}]}
IIS = {"id": 3, "name": "Microsoft IIS", "category": "servidores",
       "cpes": ["microsoft:internet_information_services*"], "keywords": ["IIS", "HTTP.sys"],
       "assets": [{"source": "nmap", "asset": "10.0.0.5", "product": "Microsoft IIS httpd", "version": "10.0"}]}
POSTGRES = {"id": 4, "name": "PostgreSQL", "category": "servidores", "cpes": ["postgresql:postgresql"],
            "keywords": ["PostgreSQL"], "assets": []}
CHROME = {"id": 5, "name": "Google Chrome", "category": "endpoints", "cpes": ["google:chrome"],
          "keywords": ["Google Chrome"], "only_kev": True,
          "assets": [{"source": "s1_app", "asset": "PC1", "product": "Google Chrome", "version": "140.0.1"}]}


def test_normalize_version():
    assert normalize_version("v7.6.7") == "7.6.7"
    assert normalize_version("ad 9.8.5") == "9.8.5"
    assert normalize_version("6.0.0 (37205)") == "6.0.0"
    assert normalize_version("9.11.4-P2") == "9.11.4-P2"
    assert normalize_version("") == ""


def test_cpe_match_filters_by_version_range():
    cve = _cve(cpe_matches=[_cpe("fortinet", "fortios", versionStartIncluding="7.6.0", versionEndExcluding="7.6.8")])
    m = match_cve(cve, [FORTIOS], CFG, now=NOW)
    assert m["eligible"]
    assert [a["asset"] for a in m["affected_assets"]] == ["morelos"]


def test_cpe_match_all_versions_patched_is_discarded():
    cve = _cve(cpe_matches=[_cpe("fortinet", "fortios", versionEndExcluding="7.6.4")])
    m = match_cve(cve, [FORTIOS], CFG, now=NOW)
    assert m == {"eligible": False, "reason": "no_afectado_por_version", "cve_id": "CVE-2026-0001"}


def test_windows_edition_must_match():
    cve = _cve(cvss_score=9.8, severity="critical",
               cpe_matches=[{"criteria": "cpe:2.3:o:microsoft:windows_server_2019:-:*:*:*:*:*:*:*",
                             "vulnerable": True, "versionEndExcluding": "10.0.17763.9999"}])
    assert match_cve(cve, [WINSRV], CFG, now=NOW)["reason"] == "no_afectado_por_version"


def test_windows_unknown_build_needs_verification():
    cve = _cve(cvss_score=9.8, severity="critical",
               cpe_matches=[{"criteria": "cpe:2.3:o:microsoft:windows_server_2022:-:*:*:*:*:*:*:*",
                             "vulnerable": True, "versionEndExcluding": "10.0.20348.4405"}])
    m = match_cve(cve, [WINSRV], CFG, now=NOW)
    assert m["eligible"] and m["affected_assets"][0]["status"] == "version_desconocida"


def test_product_threshold_and_kev_override():
    cve = _cve(cvss_score=7.8, cpe_matches=[{"criteria": "cpe:2.3:o:microsoft:windows_server_2022:-:*:*:*:*:*:*:*",
                                             "vulnerable": True}])
    assert match_cve(cve, [WINSRV], CFG, now=NOW)["reason"] == "bajo_umbral"
    m = match_cve({**cve, "kev_date_added": "2026-12-10"}, [WINSRV], CFG, now=NOW)
    assert m["eligible"] and m["priority"] == "kev"


def test_only_kev_product():
    cve = _cve(cvss_score=9.6, severity="critical", cpe_matches=[_cpe("google", "chrome", versionEndExcluding="143.0")])
    assert match_cve(cve, [CHROME], CFG, now=NOW)["reason"] == "bajo_umbral"
    assert match_cve(cve, [CHROME], CFG, kev={"CVE-2026-0001": {"date_added": "2026-12-15"}}, now=NOW)["eligible"]


def test_iis_keyword_with_same_vendor_cpes():
    cve = _cve(description="Out-of-bounds read in Windows Internet Information Services allows ... via HTTP.sys",
               cpe_matches=[{"criteria": "cpe:2.3:o:microsoft:windows_server_2022:-:*:*:*:*:*:*:*", "vulnerable": True}])
    m = match_cve(cve, [IIS], CFG, now=NOW)
    assert m["eligible"] and m["matched_products"][0]["method"] == "keyword"


def test_keyword_ignored_when_nvd_lists_other_vendor():
    cve = _cve(description="PostgreSQL Anonymizer allows code execution",
               cpe_matches=[_cpe("dalibo", "postgresql_anonymizer")])
    assert match_cve(cve, [POSTGRES], CFG, now=NOW) is None


def test_keyword_without_cpes_is_confirmed_with_cna():
    cve = _cve(description="PostgreSQL Anonymizer contains a vulnerability in PostgreSQL extensions")
    m = match_cve(cve, [POSTGRES], CFG, now=NOW)
    assert m["needs_cna"]
    cna = [{"vendor": "DALIBO", "product": "PostgreSQL Anonymizer",
            "versions": [{"version": "0.10.0", "lessThan": "3.4.0", "status": "affected"}]}]
    assert match_cve(cve, [POSTGRES], CFG, now=NOW, cna_affected=cna) is None


def test_cna_versions_decide_fortios():
    cve = _cve(description="A path traversal vulnerability in Fortinet FortiOS 7.6.0 through 7.6.7")
    cna = [{"vendor": "Fortinet", "product": "FortiOS", "defaultStatus": "unaffected",
            "versions": [{"version": "7.6.0", "lessThanOrEqual": "7.6.7", "status": "affected"}]}]
    m = match_cve(cve, [FORTIOS], CFG, now=NOW, cna_affected=cna)
    assert m["match_method"] == "cna"
    assert [a["asset"] for a in m["affected_assets"]] == ["morelos"]


def test_cna_ranges_win_over_adp():
    cve = _cve(description="A path traversal vulnerability in Fortinet FortiOS 7.6.0 through 7.6.7")
    cna = [{"vendor": "Fortinet", "product": "FortiOS", "_source": "cna",
            "versions": [{"version": "7.6.0", "lessThanOrEqual": "7.6.7", "status": "affected"}]},
           {"vendor": "Siemens", "product": "Fortinet FortiOS", "_source": "adp",
            "versions": [{"version": "0", "lessThan": "V7.6.9", "status": "affected"}]}]
    m = match_cve(cve, [FORTIOS], CFG, now=NOW, cna_affected=cna)
    assert [a["asset"] for a in m["affected_assets"]] == ["morelos"]


def test_cna_entry_matching():
    tomcat = {"cpes": ["apache:tomcat"], "keywords": ["Apache Tomcat"]}
    assert cna_entry_matches({"vendor": "Apache Software Foundation", "product": "Apache Tomcat"}, tomcat)
    cpanel = {"cpes": ["cpanel:*"], "keywords": ["cPanel", "WHM"]}
    assert not cna_entry_matches({"vendor": "Acronis", "product": "Acronis Backup plugin for cPanel & WHM"}, cpanel)
    rabbit = {"cpes": ["vmware:rabbitmq*"], "keywords": ["RabbitMQ"]}
    assert cna_entry_matches({"vendor": "rabbitmq", "product": "rabbitmq-server"}, rabbit)


def test_cna_version_status():
    exim = [{"vendor": "Exim", "product": "Exim", "versions": [{"version": "0", "lessThan": "4.100.2", "status": "affected"}]}]
    assert cna_version_status("4.98", exim) == "afectado"
    assert cna_version_status("4.100.2", exim) == "no_afectado"
    assert cna_version_status("", exim) == "version_desconocida"
    assert cna_version_status("1.0", [{"product": "X", "versions": []}]) == "sin_verificar"


def test_old_cve_not_eligible_unless_recent_kev():
    cve = _cve(published_at=NOW - timedelta(days=400), cpe_matches=[_cpe("fortinet", "fortios")])
    assert match_cve(cve, [FORTIOS], CFG, now=NOW)["reason"] == "antiguo"
    assert match_cve({**cve, "kev_date_added": "2026-12-01"}, [FORTIOS], CFG, now=NOW)["eligible"]


def test_recipients_by_category_with_fallback():
    cfg = {"recipients_by_category": {"red": ["redes@x.com"]}, "recipients_default": ["soc@x.com"]}
    assert recipients_for(["red", "servidores"], cfg) == ["redes@x.com"]
    assert recipients_for(["erp"], cfg) == ["soc@x.com"]
