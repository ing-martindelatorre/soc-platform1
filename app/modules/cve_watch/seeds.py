"""
app/modules/cve_watch/seeds.py

Lista inicial de productos vigilados, armada a partir del inventario real
(S1, Nmap, FortiGate, cPanel) en diciembre 2026. Se inserta solo si la tabla
cve_watch_products está vacía; después se administra desde el panel.

min_cvss: None = umbral global (7.0). En Windows y equipos de usuario se sube a
9.0: un solo Patch Tuesday trae 200+ CVEs de Windows con CVSS ≥ 7, y abrir un
ticket por cada uno no es accionable. Los KEV siempre abren ticket.
only_kev: navegadores que se actualizan solos (Chrome publica decenas de CVEs
9.6 por versión); solo interesa si se explota activamente.
IIS no tiene CPE propio en NVD (sus CVEs llegan con CPEs de Windows): se
reconoce por palabra clave (HTTP.sys, IIS) con umbral normal.
"""
from __future__ import annotations

SEED_PRODUCTS: list[dict] = [
    # ── Red ──────────────────────────────────────────────────────────────────
    {"name": "FortiOS (FortiGate)", "category": "red",
     "cpes": ["fortinet:fortios", "fortinet:fortigate*"], "keywords": ["FortiOS", "FortiGate"],
     "inventory_patterns": ["FortiOS"]},
    {"name": "FortiClient VPN", "category": "red",
     "cpes": ["fortinet:forticlient*"], "keywords": ["FortiClient"],
     "inventory_patterns": ["%FortiClient%"]},

    # ── Servidores ───────────────────────────────────────────────────────────
    {"name": "Windows Server", "category": "servidores", "min_cvss": 9.0,
     "cpes": ["microsoft:windows_server_20*"], "keywords": [],
     "inventory_patterns": ["%Windows Server%"]},
    {"name": "Microsoft IIS", "category": "servidores",
     "cpes": ["microsoft:internet_information_services*", "microsoft:iis*"],
     "keywords": ["Internet Information Services", "IIS", "HTTP.sys"],
     "inventory_patterns": ["%IIS%"]},
    {"name": "Microsoft SQL Server", "category": "servidores", "min_cvss": 8.8,
     "cpes": ["microsoft:sql_server*"], "keywords": ["SQL Server"],
     # Solo el motor: S1 lista además Native Client, ODBC, Setup, VSS Writer… en
     # decenas de laptops, que no son un servidor SQL. Nmap: "Microsoft SQL Server 2019".
     "inventory_patterns": ["Microsoft SQL Server 20__", "Microsoft SQL Server 20__ (%-bit)",
                            "Microsoft SQL Server 20__ Express%", "!%LocalDB%"]},
    {"name": "Veeam Backup", "category": "servidores",
     "cpes": ["veeam:*"], "keywords": ["Veeam"],
     "inventory_patterns": ["%Veeam%"]},
    {"name": "Zabbix Agent", "category": "servidores",
     "cpes": ["zabbix:zabbix*"], "keywords": ["Zabbix"],
     "inventory_patterns": ["%Zabbix%"]},
    {"name": "OpenSSL", "category": "servidores",
     "cpes": ["openssl:openssl"], "keywords": ["OpenSSL"],
     "inventory_patterns": ["%OpenSSL%"]},
    {"name": "Apache Tomcat", "category": "servidores",
     "cpes": ["apache:tomcat"], "keywords": ["Apache Tomcat"],
     "inventory_patterns": ["%Tomcat%"]},
    {"name": "RabbitMQ", "category": "servidores",
     "cpes": ["vmware:rabbitmq*", "broadcom:rabbitmq*", "pivotal_software:rabbitmq*"],
     "keywords": ["RabbitMQ"], "inventory_patterns": ["%RabbitMQ%"]},
    {"name": "VNC (RealVNC / TightVNC)", "category": "servidores",
     "cpes": ["realvnc:*", "tightvnc:tightvnc"], "keywords": ["RealVNC", "TightVNC"],
     "inventory_patterns": ["%VNC%"]},
    {"name": "PostgreSQL", "category": "servidores",
     "cpes": ["postgresql:postgresql"], "keywords": ["PostgreSQL"],
     "inventory_patterns": ["PostgreSQL%"]},
    {"name": "Eclipse Jetty", "category": "servidores",
     "cpes": ["eclipse:jetty"], "keywords": ["Eclipse Jetty"],
     "inventory_patterns": ["%Jetty%"]},
    {"name": "InfluxDB", "category": "servidores",
     "cpes": ["influxdata:influxdb"], "keywords": ["InfluxDB"],
     "inventory_patterns": ["%InfluxDB%"]},

    # ── ERP ──────────────────────────────────────────────────────────────────
    {"name": "SAP Business One", "category": "erp",
     "cpes": ["sap:business_one*"], "keywords": ["SAP Business One"],
     "inventory_patterns": ["%SAP Business One%"]},
    {"name": "SAP HANA", "category": "erp",
     "cpes": ["sap:hana*"], "keywords": ["SAP HANA"],
     "inventory_patterns": ["%SAP HANA%"]},
    {"name": "SAP Crystal Reports", "category": "erp",
     "cpes": ["sap:crystal_reports*"], "keywords": ["Crystal Reports"],
     "inventory_patterns": ["%Crystal Reports%"]},
    {"name": "CONTPAQi", "category": "erp",
     "cpes": ["contpaqi:*"], "keywords": ["CONTPAQi", "CONTPAQ i"],
     "inventory_patterns": ["%CONTPAQ%"]},

    # ── Hosting / cPanel ─────────────────────────────────────────────────────
    {"name": "cPanel & WHM", "category": "hosting",
     "cpes": ["cpanel:*", "webpros:cpanel*"], "keywords": ["cPanel", "WHM"],
     "inventory_patterns": ["%cPanel%"]},
    {"name": "Exim", "category": "hosting",
     "cpes": ["exim:exim"], "keywords": ["Exim"],
     "inventory_patterns": ["%Exim%"]},
    {"name": "Apache HTTP Server", "category": "hosting",
     "cpes": ["apache:http_server"], "keywords": ["Apache HTTP Server"],
     "inventory_patterns": ["Apache httpd%"]},
    {"name": "nginx", "category": "hosting",
     "cpes": ["f5:nginx*", "nginx:nginx*"], "keywords": ["nginx"],
     "exclude_keywords": ["ingress-nginx", "NGINX Ingress", "nginx-ui", "Nginx UI"],
     "inventory_patterns": ["nginx%"]},
    {"name": "OpenSSH", "category": "hosting",
     "cpes": ["openbsd:openssh"], "keywords": ["OpenSSH"],
     "inventory_patterns": ["%OpenSSH%"]},
    {"name": "Dovecot", "category": "hosting",
     "cpes": ["dovecot:dovecot", "open-xchange:dovecot*"], "keywords": ["Dovecot"],
     "inventory_patterns": ["%Dovecot%"]},
    {"name": "Pure-FTPd", "category": "hosting",
     "cpes": ["pureftpd:pure-ftpd"], "keywords": ["Pure-FTPd"],
     "inventory_patterns": ["%Pure-FTPd%"]},
    {"name": "PowerDNS Authoritative", "category": "hosting",
     "cpes": ["powerdns:authoritative*"], "keywords": ["PowerDNS Authoritative"],
     "inventory_patterns": ["%PowerDNS%"]},
    {"name": "ISC BIND", "category": "hosting",
     "cpes": ["isc:bind"], "keywords": ["ISC BIND", "BIND 9"],
     "inventory_patterns": ["ISC BIND%"]},
    {"name": "MySQL (Oracle)", "category": "hosting", "enabled": False,
     "cpes": ["oracle:mysql", "oracle:mysql_server"], "keywords": ["MySQL Server"],
     "inventory_patterns": ["MySQL"],
     "notes": "Desactivado: proveedor Oracle. Nmap detecta MySQL 5.7.44 (sin soporte) y 8.0.46."},

    # ── Equipos de usuario ───────────────────────────────────────────────────
    {"name": "Windows 10 / 11", "category": "endpoints", "min_cvss": 9.0,
     "cpes": ["microsoft:windows_10*", "microsoft:windows_11*"], "keywords": [],
     "inventory_patterns": ["Windows 10%", "Windows 11%"]},
    {"name": "Microsoft Office", "category": "endpoints", "min_cvss": 9.0,
     "cpes": ["microsoft:office*", "microsoft:365_apps*", "microsoft:excel*", "microsoft:word*", "microsoft:outlook*"],
     "keywords": [], "inventory_patterns": ["Microsoft Office%"]},
    {"name": "Google Chrome", "category": "endpoints", "only_kev": True,
     "cpes": ["google:chrome"], "keywords": ["Google Chrome"],
     "inventory_patterns": ["Google Chrome"]},
    {"name": "Microsoft Edge", "category": "endpoints", "only_kev": True,
     "cpes": ["microsoft:edge*"], "keywords": ["Microsoft Edge"],
     "inventory_patterns": ["Microsoft Edge"]},
    {"name": "WinRAR", "category": "endpoints",
     "cpes": ["rarlab:winrar"], "keywords": ["WinRAR"],
     "inventory_patterns": ["WinRAR%"]},
    {"name": "7-Zip", "category": "endpoints",
     "cpes": ["7-zip:7-zip"], "keywords": ["7-Zip"],
     "inventory_patterns": ["7-Zip%"]},
    {"name": "AnyDesk", "category": "endpoints",
     "cpes": ["anydesk:anydesk"], "keywords": ["AnyDesk"],
     "inventory_patterns": ["AnyDesk%"]},
    {"name": "Adobe Acrobat", "category": "endpoints", "min_cvss": 9.0,
     "cpes": ["adobe:acrobat*"], "keywords": ["Adobe Acrobat"],
     "inventory_patterns": ["Adobe Acrobat%"]},
    {"name": "Zoom Workplace", "category": "endpoints", "min_cvss": 9.0,
     "cpes": ["zoom:*"], "keywords": ["Zoom Workplace"],
     "inventory_patterns": ["Zoom%"]},
    {"name": "Java (Oracle)", "category": "endpoints", "enabled": False,
     "cpes": ["oracle:jre", "oracle:jdk"], "keywords": [],
     "inventory_patterns": ["Java % Update%"],
     "notes": "Desactivado: proveedor Oracle. S1 detecta Java 8 en 4 equipos."},
]


def seed_products(cur) -> int:
    """Inserta SEED_PRODUCTS si la tabla está vacía. Devuelve cuántos insertó."""
    cur.execute("SELECT COUNT(*) AS n FROM cve_watch_products")
    if cur.fetchone()["n"]:
        return 0
    for p in SEED_PRODUCTS:
        cur.execute(
            """
            INSERT INTO cve_watch_products
                (name, category, cpes, keywords, exclude_keywords, inventory_patterns,
                 manual_versions, min_cvss, only_kev, enabled, notes)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (name) DO NOTHING
            """,
            (p["name"], p["category"], p.get("cpes", []), p.get("keywords", []),
             p.get("exclude_keywords", []), p.get("inventory_patterns", []),
             p.get("manual_versions", []), p.get("min_cvss"), p.get("only_kev", False),
             p.get("enabled", True), p.get("notes")),
        )
    return len(SEED_PRODUCTS)
