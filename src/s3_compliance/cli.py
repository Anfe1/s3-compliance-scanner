from __future__ import annotations

import argparse
import sys
from typing import Sequence

from .config import fail_on_statuses, load_config
from .reporting import print_console, write_json
from .scanner import ScanOptions, scan


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="s3-compliance",
        description="Scan AWS S3 buckets for common compliance misconfigurations (read-only).",
    )
    sub = p.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan S3 buckets and report compliance findings")
    scan_p.add_argument("--profile", help="AWS profile name (from ~/.aws/config or credentials)")
    scan_p.add_argument("--region", help="AWS region for the session / initial API calls (e.g. us-east-1)")
    scan_p.add_argument(
        "--regions",
        help="Comma-separated regions to include (bucket region must match). Example: us-east-1,us-west-2",
    )
    scan_p.add_argument(
        "--all-regions",
        action="store_true",
        help="Scan buckets in all regions (overrides --regions/config regions)",
    )
    scan_p.add_argument("--config", help="Path to YAML config file (see config.example.yaml)")
    scan_p.add_argument("--json", dest="json_out", help="Write JSON report to this path")
    scan_p.add_argument(
        "--bucket",
        action="append",
        dest="buckets",
        help="Only scan this bucket (can be specified multiple times)",
    )
    scan_p.add_argument(
        "--show-passing",
        action="store_true",
        help="Show PASS findings in console output (JSON always includes all findings)",
    )
    scan_p.add_argument(
        "--fail-on",
        help="Comma-separated statuses that cause exit code 2 (default from config: FAIL,ERROR)",
    )
    scan_p.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress console report (useful with --json in CI)",
    )
    return p


def _parse_csv(value: str | None) -> list[str]:
    if not value:
        return []
    return [v.strip() for v in value.split(",") if v.strip()]


def cmd_scan(args: argparse.Namespace) -> int:
    config = load_config(args.config)

    regions = _parse_csv(args.regions)
    # If --region provided but --regions not provided, default to scanning that region only
    if not regions and args.region and not args.all_regions:
        regions = [args.region]

    options = ScanOptions(
        regions=regions,
        all_regions=bool(args.all_regions),
        buckets=args.buckets or None,
    )

    report = scan(profile=args.profile, region=args.region, config=config, options=options)

    if args.json_out:
        write_json(report, args.json_out)

    show_passing = bool(args.show_passing) or bool(
        (config.get("report") or {}).get("show_passing", False)
    )
    if not args.quiet:
        print_console(report, show_passing=show_passing)
        if args.json_out:
            print(f"JSON report written to: {args.json_out}")

    fail_statuses = {s.upper() for s in _parse_csv(args.fail_on)} or fail_on_statuses(config)
    has_failing = any(f.status in fail_statuses for f in report.findings)
    has_scan_errors = bool(report.errors) and ("ERROR" in fail_statuses)

    if has_failing or has_scan_errors:
        return 2
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "scan":
            return cmd_scan(args)
        parser.error(f"Unknown command: {args.command}")
        return 2
    except FileNotFoundError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except ValueError as e:
        print(f"Configuration error: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
