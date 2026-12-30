from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from .aws import AWSContext, build_context, error_message, get_bucket_region, list_buckets, s3_client
from .config import is_rule_enabled, rule_config
from .models import BucketReport, Finding, ScanReport, utc_now_iso
from .rules import RULES


@dataclass
class ScanOptions:
    regions: list[str]
    all_regions: bool = False
    buckets: list[str] | None = None  # optional explicit bucket allowlist


def _normalize_regions(regions: list[str] | None, all_regions: bool) -> list[str]:
    if all_regions:
        return ["all"]
    cleaned = [r.strip() for r in (regions or []) if r and r.strip()]
    if not cleaned:
        # Default to session/default later; marker means "unspecified".
        return []
    # allow "all" in config
    if any(r.lower() == "all" for r in cleaned):
        return ["all"]
    # dedupe preserving order
    seen = set()
    out = []
    for r in cleaned:
        if r not in seen:
            out.append(r)
            seen.add(r)
    return out


def scan(
    *,
    profile: str | None = None,
    region: str | None = None,
    config: dict[str, Any],
    options: ScanOptions | None = None,
) -> ScanReport:
    ctx: AWSContext = build_context(profile=profile, region=region)
    opts = options or ScanOptions(regions=[], all_regions=False)
    requested_regions = _normalize_regions(opts.regions, opts.all_regions)
    if not requested_regions:
        # fallback to config regions, then session region, then us-east-1
        cfg_regions = config.get("regions") or []
        if isinstance(cfg_regions, list):
            requested_regions = _normalize_regions([str(r) for r in cfg_regions], False)
    if not requested_regions:
        requested_regions = [ctx.default_region or "us-east-1"]

    report = ScanReport(
        generated_at=utc_now_iso(),
        account_id=ctx.account_id,
        regions_requested=requested_regions,
        buckets_scanned=0,
    )

    try:
        buckets = list_buckets(ctx.session)
    except (ClientError, BotoCoreError) as e:
        report.errors.append(f"Failed to list buckets: {error_message(e)}")
        return report

    allowlist = set(opts.buckets or [])

    for b in buckets:
        name = b.get("Name")
        if not name:
            continue
        if allowlist and name not in allowlist:
            continue

        # Determine bucket region (API calls must target bucket region)
        try:
            bucket_region = get_bucket_region(
                ctx.session, name, fallback_region=ctx.default_region or "us-east-1"
            )
        except (ClientError, BotoCoreError) as e:
            # Still report the bucket with an error finding.
            bucket_region = None
            report.errors.append(f"{name}: failed to determine region: {error_message(e)}")

        # Region filtering
        if requested_regions != ["all"]:
            if bucket_region and bucket_region not in requested_regions:
                continue
            if bucket_region is None and (ctx.default_region not in requested_regions):
                # Unknown region and default not requested: skip to avoid accidental cross-region noise.
                continue

        bucket_report = BucketReport(
            name=name,
            region=bucket_region,
            creation_date=b.get("CreationDate").isoformat() if b.get("CreationDate") else None,
        )

        if bucket_region is None:
            # Can't safely run region-specific checks without a region.
            finding = Finding(
                rule_id="bucket_region",
                bucket=name,
                status="ERROR",
                severity="high",
                title="Bucket region could not be determined",
                details="Skipping rule evaluation because bucket region is unknown.",
                remediation="Ensure s3:GetBucketLocation permission and network access; re-run the scan.",
                resource=f"arn:aws:s3:::{name}",
            )
            bucket_report.findings.append(finding)
            report.findings.append(finding)
            report.buckets.append(bucket_report)
            report.buckets_scanned += 1
            continue

        s3 = s3_client(ctx.session, region=bucket_region)

        for rule_id, rule_fn in RULES:
            if not is_rule_enabled(config, rule_id):
                continue
            rcfg = rule_config(config, rule_id)
            try:
                result = rule_fn(s3, name, rcfg)
                finding = result.to_finding()
            except (ClientError, BotoCoreError) as e:
                finding = Finding(
                    rule_id=rule_id,
                    bucket=name,
                    status="ERROR",
                    severity=str(rcfg.get("severity", "medium")),
                    title=f"{rule_id} check failed with AWS API error",
                    details=error_message(e),
                    remediation="Verify IAM permissions and bucket accessibility, then re-run.",
                    resource=f"arn:aws:s3:::{name}",
                )
            except Exception as e:  # noqa: BLE001 - surface unexpected rule bugs as ERROR finding
                finding = Finding(
                    rule_id=rule_id,
                    bucket=name,
                    status="ERROR",
                    severity=str(rcfg.get("severity", "medium")),
                    title=f"{rule_id} check failed with unexpected error",
                    details=f"{type(e).__name__}: {e}",
                    remediation="Inspect the scanner logs/code; this indicates a bug or unsupported response shape.",
                    resource=f"arn:aws:s3:::{name}",
                )

            bucket_report.findings.append(finding)
            report.findings.append(finding)

        report.buckets.append(bucket_report)
        report.buckets_scanned += 1

    # Deterministic ordering for CI diffs
    report.buckets.sort(key=lambda x: x.name)
    report.findings.sort(key=lambda x: (x.bucket, x.rule_id))
    for b in report.buckets:
        b.findings.sort(key=lambda x: x.rule_id)
    return report
