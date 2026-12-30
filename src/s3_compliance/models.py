from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

Status = Literal["PASS", "FAIL", "WARN", "ERROR"]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Finding:
    rule_id: str
    bucket: str
    status: Status
    severity: str = "medium"
    title: str = ""
    details: str = ""
    remediation: str = ""
    resource: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RuleResult:
    rule_id: str
    bucket: str
    status: Status
    title: str
    details: str = ""
    remediation: str = ""
    severity: str = "medium"
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_finding(self) -> Finding:
        resource = f"arn:aws:s3:::{self.bucket}" if self.bucket else ""
        return Finding(
            rule_id=self.rule_id,
            bucket=self.bucket,
            status=self.status,
            severity=self.severity,
            title=self.title,
            details=self.details,
            remediation=self.remediation,
            resource=resource,
            evidence=self.evidence,
        )


@dataclass
class BucketReport:
    name: str
    region: str | None = None
    creation_date: str | None = None
    findings: list[Finding] = field(default_factory=list)

    @property
    def counts(self) -> dict[str, int]:
        out = {"PASS": 0, "FAIL": 0, "WARN": 0, "ERROR": 0}
        for f in self.findings:
            out[f.status] = out.get(f.status, 0) + 1
        return out


@dataclass
class ScanReport:
    generated_at: str
    account_id: str | None
    regions_requested: list[str]
    buckets_scanned: int
    findings: list[Finding] = field(default_factory=list)
    buckets: list[BucketReport] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def summary(self) -> dict[str, int]:
        out = {"PASS": 0, "FAIL": 0, "WARN": 0, "ERROR": 0}
        for f in self.findings:
            out[f.status] = out.get(f.status, 0) + 1
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "account_id": self.account_id,
            "regions_requested": self.regions_requested,
            "buckets_scanned": self.buckets_scanned,
            "summary": self.summary,
            "errors": self.errors,
            "buckets": [
                {
                    "name": b.name,
                    "region": b.region,
                    "creation_date": b.creation_date,
                    "summary": b.counts,
                    "findings": [f.to_dict() for f in b.findings],
                }
                for b in self.buckets
            ],
            # flat list is convenient for CI/tooling
            "findings": [f.to_dict() for f in self.findings],
        }
