from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import ScanReport


STATUS_ORDER = {"FAIL": 0, "ERROR": 1, "WARN": 2, "PASS": 3}


def _status_counts(report: ScanReport) -> dict[str, int]:
    return report.summary


def format_console(report: ScanReport, *, show_passing: bool = False) -> str:
    lines: list[str] = []
    lines.append("S3 Compliance Scan")
    lines.append("=" * 72)
    lines.append(f"Generated at : {report.generated_at}")
    lines.append(f"Account      : {report.account_id or 'unknown'}")
    lines.append(f"Regions      : {', '.join(report.regions_requested) if report.regions_requested else '(default)'}")
    lines.append(f"Buckets      : {report.buckets_scanned}")
    summary = _status_counts(report)
    lines.append(
        "Summary      : "
        + ", ".join(f"{k}={summary.get(k, 0)}" for k in ["FAIL", "ERROR", "WARN", "PASS"])
    )
    if report.errors:
        lines.append("")
        lines.append("Scan errors:")
        for e in report.errors:
            lines.append(f"  - {e}")

    lines.append("")
    if not report.buckets:
        lines.append("No buckets scanned (none found or all filtered out).")
        return "\n".join(lines)

    for b in report.buckets:
        counts = b.counts
        lines.append(f"[{b.name}] region={b.region or 'unknown'} " +
                     f"(FAIL={counts['FAIL']}, ERROR={counts['ERROR']}, WARN={counts['WARN']}, PASS={counts['PASS']})")
        findings = b.findings
        if not show_passing:
            findings = [f for f in findings if f.status != "PASS"]
        if not findings:
            lines.append("  - No failing/warning findings.")
        else:
            for f in sorted(findings, key=lambda x: (STATUS_ORDER.get(x.status, 99), x.rule_id)):
                lines.append(f"  - {f.status:<5} {f.rule_id}: {f.details or f.title}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def to_json_dict(report: ScanReport) -> dict[str, Any]:
    return report.to_dict()


def write_json(report: ScanReport, path: str) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", encoding="utf-8") as f:
        json.dump(to_json_dict(report), f, indent=2, sort_keys=False)
        f.write("\n")


def print_console(report: ScanReport, *, show_passing: bool = False) -> None:
    print(format_console(report, show_passing=show_passing), end="")
