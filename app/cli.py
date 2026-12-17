from __future__ import annotations

import argparse

from app.core.logging import setup_logging
from app.pipeline.runner import run_module


def build_parser():
    parser = argparse.ArgumentParser(description="SOC Security Platform")

    parser.add_argument(
        "module",
        choices=["sentinel", "snyk", "nmap", "fortinet", "cpanel", "replication", "cve_watch"],
        help="module to run"
    )

    # Sin --mode cada módulo usa su propio default (fortinet: config, cpanel: stats, cve_watch: poll)
    parser.add_argument("--mode", choices=["config", "logs", "threats", "stats", "security", "accounts",
                                           "inventory", "poll", "reminders"])
    parser.add_argument("--limit", type=int, default=100)
    parser.add_argument("--csv-path")
    parser.add_argument("--log-path")
    parser.add_argument("--endpoint", default="/api/v2/log/memory/traffic/forward")
    parser.add_argument("--date-from")
    parser.add_argument("--date-to")
    parser.add_argument("--profile", help="nmap: perfil para todos los targets (quick, full_tcp, cve, vuln…)")
    parser.add_argument("--dry-run", action="store_true",
                        help="cve_watch poll: solo muestra qué tickets abriría, sin escribir ni enviar correos")
    parser.add_argument("--lookback-days", type=int,
                        help="cve_watch poll: revisa los CVEs modificados en los últimos N días")

    return parser



def main():
    logger = setup_logging()
    parser = build_parser()
    args = parser.parse_args()

    kwargs = {
        "limit": args.limit,
        "csv_path": args.csv_path,
        "log_path": args.log_path,
        "endpoint": args.endpoint,
        "date_from": args.date_from,
        "date_to": args.date_to,
    }
    if args.mode:
        kwargs["mode"] = args.mode
    if args.profile:
        kwargs["profile_override"] = args.profile
    if args.dry_run:
        kwargs["dry_run"] = True
    if args.lookback_days:
        kwargs["lookback_days"] = args.lookback_days

    logger.info(f"Running module: {args.module}")
    result = run_module(args.module, **kwargs)
    logger.info(f"Result: {result}")


if __name__ == "__main__":
    main()