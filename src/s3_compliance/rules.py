from __future__ import annotations

import json
from typing import Any, Iterable

from botocore.exceptions import BotoCoreError, ClientError

from .aws import error_message, safe_call
from .models import RuleResult


def _result(
    rule_id: str,
    bucket: str,
    status: str,
    title: str,
    *,
    severity: str = "medium",
    details: str = "",
    remediation: str = "",
    evidence: dict[str, Any] | None = None,
) -> RuleResult:
    return RuleResult(
        rule_id=rule_id,
        bucket=bucket,
        status=status,  # type: ignore[arg-type]
        title=title,
        details=details,
        remediation=remediation,
        severity=severity,
        evidence=evidence or {},
    )


def _is_no_such_config(err: Exception, codes: Iterable[str]) -> bool:
    if not isinstance(err, ClientError):
        return False
    code = err.response.get("Error", {}).get("Code", "")
    return code in set(codes)


def check_public_access_block(s3, bucket: str, cfg: dict[str, Any]) -> RuleResult:
    rule_id = "public_access_block"
    severity = str(cfg.get("severity", "high"))
    title = "S3 Block Public Access is fully enabled"
    remediation = (
        "Enable all Block Public Access settings (BlockPublicAcls, IgnorePublicAcls, "
        "BlockPublicPolicy, RestrictPublicBuckets) at the bucket level (and preferably account level)."
    )
    resp, err = safe_call(s3.get_public_access_block, Bucket=bucket)
    if err:
        if isinstance(err, ClientError) and err.response.get("Error", {}).get("Code") == "NoSuchPublicAccessBlockConfiguration":
            return _result(
                rule_id,
                bucket,
                "FAIL",
                title,
                severity=severity,
                details="No Public Access Block configuration is set on the bucket.",
                remediation=remediation,
                evidence={"error": error_message(err)},
            )
        return _result(
            rule_id,
            bucket,
            "ERROR",
            title,
            severity=severity,
            details=f"Could not retrieve Public Access Block configuration: {error_message(err)}",
            remediation=remediation,
        )

    conf = (resp or {}).get("PublicAccessBlockConfiguration", {})
    required = [
        "BlockPublicAcls",
        "IgnorePublicAcls",
        "BlockPublicPolicy",
        "RestrictPublicBuckets",
    ]
    missing = [k for k in required if not bool(conf.get(k))]
    if missing:
        return _result(
            rule_id,
            bucket,
            "FAIL",
            title,
            severity=severity,
            details=f"Public Access Block is missing/disabled for: {', '.join(missing)}.",
            remediation=remediation,
            evidence={"config": conf},
        )
    return _result(
        rule_id,
        bucket,
        "PASS",
        title,
        severity=severity,
        details="All Public Access Block flags are enabled.",
        evidence={"config": conf},
    )


def check_bucket_encryption(s3, bucket: str, cfg: dict[str, Any]) -> RuleResult:
    rule_id = "bucket_encryption"
    severity = str(cfg.get("severity", "high"))
    require_kms = bool(cfg.get("require_kms", False))
    title = "Default bucket encryption is enabled"
    if require_kms:
        title = "Default bucket encryption is enabled (SSE-KMS required)"
    remediation = "Enable default bucket encryption (SSE-S3 or SSE-KMS). Prefer SSE-KMS for sensitive data."

    resp, err = safe_call(s3.get_bucket_encryption, Bucket=bucket)
    if err:
        if _is_no_such_config(err, {"ServerSideEncryptionConfigurationNotFoundError"}):
            return _result(
                rule_id,
                bucket,
                "FAIL",
                title,
                severity=severity,
                details="Default encryption is not configured for the bucket.",
                remediation=remediation,
                evidence={"error": error_message(err)},
            )
        return _result(
            rule_id,
            bucket,
            "ERROR",
            title,
            severity=severity,
            details=f"Could not retrieve bucket encryption configuration: {error_message(err)}",
            remediation=remediation,
        )

    rules = (
        (resp or {})
        .get("ServerSideEncryptionConfiguration", {})
        .get("Rules", [])
    )
    if not rules:
        return _result(
            rule_id,
            bucket,
            "FAIL",
            title,
            severity=severity,
            details="Encryption configuration exists but contains no rules.",
            remediation=remediation,
            evidence={"response": resp},
        )

    algos = []
    for r in rules:
        algo = (
            r.get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm")
        )
        if algo:
            algos.append(algo)

    if require_kms and not any(a == "aws:kms" or a == "aws:kms:dsse" for a in algos):
        return _result(
            rule_id,
            bucket,
            "FAIL",
            title,
            severity=severity,
            details=f"SSE-KMS required but configured algorithms are: {algos or 'unknown'}.",
            remediation="Configure default encryption to use SSE-KMS (aws:kms) with an appropriate KMS key.",
            evidence={"algorithms": algos, "rules": rules},
        )

    return _result(
        rule_id,
        bucket,
        "PASS",
        title,
        severity=severity,
        details=f"Default encryption is configured (algorithms: {', '.join(algos) or 'present'}).",
        evidence={"algorithms": algos},
    )


def check_versioning(s3, bucket: str, cfg: dict[str, Any]) -> RuleResult:
    rule_id = "versioning"
    severity = str(cfg.get("severity", "medium"))
    title = "Bucket versioning is enabled"
    remediation = "Enable S3 versioning to protect against accidental deletion/overwrite and support recovery."
    resp, err = safe_call(s3.get_bucket_versioning, Bucket=bucket)
    if err:
        return _result(
            rule_id,
            bucket,
            "ERROR",
            title,
            severity=severity,
            details=f"Could not retrieve versioning status: {error_message(err)}",
            remediation=remediation,
        )
    status = (resp or {}).get("Status", "")
    mfa_delete = (resp or {}).get("MfaDelete", "")
    if status == "Enabled":
        return _result(
            rule_id,
            bucket,
            "PASS",
            title,
            severity=severity,
            details="Versioning is enabled.",
            evidence={"status": status, "mfa_delete": mfa_delete},
        )
    if status == "Suspended":
        return _result(
            rule_id,
            bucket,
            "FAIL",
            title,
            severity=severity,
            details="Versioning is suspended.",
            remediation=remediation,
            evidence={"status": status, "mfa_delete": mfa_delete},
        )
    return _result(
        rule_id,
        bucket,
        "FAIL",
        title,
        severity=severity,
        details="Versioning is not enabled.",
        remediation=remediation,
        evidence={"status": status or "unset", "mfa_delete": mfa_delete},
    )


def check_access_logging(s3, bucket: str, cfg: dict[str, Any]) -> RuleResult:
    rule_id = "access_logging"
    severity = str(cfg.get("severity", "medium"))
    title = "Server access logging is enabled"
    remediation = "Enable S3 server access logging (or CloudTrail data events) to support audit and incident response."
    resp, err = safe_call(s3.get_bucket_logging, Bucket=bucket)
    if err:
        return _result(
            rule_id,
            bucket,
            "ERROR",
            title,
            severity=severity,
            details=f"Could not retrieve bucket logging configuration: {error_message(err)}",
            remediation=remediation,
        )
    logging = (resp or {}).get("LoggingEnabled")
    if logging and logging.get("TargetBucket"):
        return _result(
            rule_id,
            bucket,
            "PASS",
            title,
            severity=severity,
            details=f"Access logging enabled to s3://{logging.get('TargetBucket')}/{logging.get('TargetPrefix', '')}",
            evidence={"logging": logging},
        )
    return _result(
        rule_id,
        bucket,
        "FAIL",
        title,
        severity=severity,
        details="Server access logging is not enabled.",
        remediation=remediation,
        evidence={"logging_enabled": False},
    )


def _policy_statements(policy: dict[str, Any]) -> list[dict[str, Any]]:
    stmts = policy.get("Statement", [])
    if isinstance(stmts, dict):
        return [stmts]
    if isinstance(stmts, list):
        return [s for s in stmts if isinstance(s, dict)]
    return []


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _is_public_principal(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for v in principal.values():
            for item in _as_list(v):
                if item == "*":
                    return True
    return False


def _has_restrictive_condition(stmt: dict[str, Any]) -> bool:
    # Best-effort: recognize common non-public constraints.
    cond = stmt.get("Condition")
    if not isinstance(cond, dict):
        return False
    # Common patterns that constrain access to non-public scope.
    keys_of_interest = {
        "aws:sourcearn",
        "aws:sourceaccount",
        "aws:principalorgid",
        "aws:principalaccount",
        "aws:sourcevpce",
        "aws:sourcevpc",
        "s3:dataaccesspointaccount",
    }
    for _op, clause in cond.items():
        if not isinstance(clause, dict):
            continue
        for k in clause.keys():
            if str(k).lower() in keys_of_interest:
                return True
    # Presence of any condition reduces likelihood of public access; treat as restrictive for this heuristic.
    return True


def check_public_policy(s3, bucket: str, cfg: dict[str, Any]) -> RuleResult:
    rule_id = "public_policy"
    severity = str(cfg.get("severity", "high"))
    title = "Bucket policy does not allow public access"
    remediation = (
        "Remove wildcard public principals or constrain them with strict conditions (e.g., aws:PrincipalOrgID). "
        "Prefer private access via IAM roles, VPC endpoints, or CloudFront OAC."
    )
    resp, err = safe_call(s3.get_bucket_policy, Bucket=bucket)
    if err:
        if _is_no_such_config(err, {"NoSuchBucketPolicy"}):
            return _result(
                rule_id,
                bucket,
                "PASS",
                title,
                severity=severity,
                details="No bucket policy is configured.",
                evidence={"policy": None},
            )
        return _result(
            rule_id,
            bucket,
            "ERROR",
            title,
            severity=severity,
            details=f"Could not retrieve bucket policy: {error_message(err)}",
            remediation=remediation,
        )

    raw = (resp or {}).get("Policy", "")
    try:
        policy = json.loads(raw) if isinstance(raw, str) else (raw or {})
    except json.JSONDecodeError:
        return _result(
            rule_id,
            bucket,
            "ERROR",
            title,
            severity=severity,
            details="Bucket policy exists but could not be parsed as JSON.",
            remediation=remediation,
            evidence={"policy_raw": raw[:500]},
        )

    public_stmts = []
    for stmt in _policy_statements(policy):
        effect = str(stmt.get("Effect", "")).lower()
        if effect != "allow":
            continue
        if not _is_public_principal(stmt.get("Principal")):
            continue
        if _has_restrictive_condition(stmt):
            # Conservative: principal wildcard but constrained; flag as WARN for review.
            public_stmts.append({"type": "wildcard_principal_with_condition", "sid": stmt.get("Sid")})
        else:
            public_stmts.append({"type": "wildcard_principal", "sid": stmt.get("Sid")})

    hard_public = [s for s in public_stmts if s["type"] == "wildcard_principal"]
    if hard_public:
        return _result(
            rule_id,
            bucket,
            "FAIL",
            title,
            severity=severity,
            details="Bucket policy allows public (wildcard principal) access without restrictive conditions.",
            remediation=remediation,
            evidence={"public_statements": public_stmts},
        )
    if public_stmts:
        return _result(
            rule_id,
            bucket,
            "WARN",
            title,
            severity=severity,
            details="Bucket policy contains wildcard principals but includes conditions; manual review recommended.",
            remediation=remediation,
            evidence={"public_statements": public_stmts},
        )
    return _result(
        rule_id,
        bucket,
        "PASS",
        title,
        severity=severity,
        details="No public wildcard Allow statements detected in bucket policy.",
    )


def check_acl_not_public(s3, bucket: str, cfg: dict[str, Any]) -> RuleResult:
    rule_id = "acl_not_public"
    severity = str(cfg.get("severity", "high"))
    title = "Bucket ACL does not grant public access"
    remediation = "Remove public ACL grants and enable Object Ownership (BucketOwnerEnforced) to disable ACLs."
    resp, err = safe_call(s3.get_bucket_acl, Bucket=bucket)
    if err:
        return _result(
            rule_id,
            bucket,
            "ERROR",
            title,
            severity=severity,
            details=f"Could not retrieve bucket ACL: {error_message(err)}",
            remediation=remediation,
        )

    public_groups = {
        "http://acs.amazonaws.com/groups/global/AllUsers",
        "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
    }
    public_grants = []
    for grant in (resp or {}).get("Grants", []) or []:
        grantee = grant.get("Grantee", {}) or {}
        uri = grantee.get("URI")
        if uri in public_groups:
            public_grants.append(
                {
                    "grantee": uri,
                    "permission": grant.get("Permission"),
                    "type": grantee.get("Type"),
                }
            )

    if public_grants:
        return _result(
            rule_id,
            bucket,
            "FAIL",
            title,
            severity=severity,
            details="Bucket ACL grants access to a public group.",
            remediation=remediation,
            evidence={"public_grants": public_grants},
        )
    return _result(
        rule_id,
        bucket,
        "PASS",
        title,
        severity=severity,
        details="No public ACL grants found.",
    )


def _statement_denies_insecure_transport(stmt: dict[str, Any]) -> bool:
    effect = str(stmt.get("Effect", "")).lower()
    if effect != "deny":
        return False
    actions = [str(a).lower() for a in _as_list(stmt.get("Action"))]
    if not any(a in ("s3:*", "*") for a in actions):
        # could be specific actions; accept if it covers broad S3 actions
        if not any(a.startswith("s3:") for a in actions):
            return False
    cond = stmt.get("Condition")
    if not isinstance(cond, dict):
        return False
    # Look for Bool aws:SecureTransport false
    for op, clause in cond.items():
        if not isinstance(clause, dict):
            continue
        if str(op).lower() != "bool":
            continue
        for key, val in clause.items():
            if str(key).lower() == "aws:securetransport":
                values = [str(v).lower() for v in _as_list(val)]
                if "false" in values:
                    return True
    return False


def check_ssl_only(s3, bucket: str, cfg: dict[str, Any]) -> RuleResult:
    rule_id = "ssl_only"
    severity = str(cfg.get("severity", "high"))
    title = "Bucket policy enforces SSL/TLS (aws:SecureTransport)"
    remediation = (
        "Add a bucket policy Deny statement for s3:* when aws:SecureTransport is false to require HTTPS."
    )
    resp, err = safe_call(s3.get_bucket_policy, Bucket=bucket)
    if err:
        if _is_no_such_config(err, {"NoSuchBucketPolicy"}):
            return _result(
                rule_id,
                bucket,
                "FAIL",
                title,
                severity=severity,
                details="No bucket policy found; cannot confirm SSL-only enforcement.",
                remediation=remediation,
            )
        return _result(
            rule_id,
            bucket,
            "ERROR",
            title,
            severity=severity,
            details=f"Could not retrieve bucket policy: {error_message(err)}",
            remediation=remediation,
        )

    raw = (resp or {}).get("Policy", "")
    try:
        policy = json.loads(raw) if isinstance(raw, str) else (raw or {})
    except json.JSONDecodeError:
        return _result(
            rule_id,
            bucket,
            "ERROR",
            title,
            severity=severity,
            details="Bucket policy exists but could not be parsed as JSON.",
            remediation=remediation,
        )

    for stmt in _policy_statements(policy):
        if _statement_denies_insecure_transport(stmt):
            return _result(
                rule_id,
                bucket,
                "PASS",
                title,
                severity=severity,
                details="Found a Deny statement enforcing aws:SecureTransport=false protection.",
                evidence={"statement_sid": stmt.get("Sid")},
            )

    return _result(
        rule_id,
        bucket,
        "FAIL",
        title,
        severity=severity,
        details="No Deny statement found requiring aws:SecureTransport for S3 actions.",
        remediation=remediation,
    )


def check_object_ownership(s3, bucket: str, cfg: dict[str, Any]) -> RuleResult:
    rule_id = "object_ownership"
    severity = str(cfg.get("severity", "medium"))
    required = str(cfg.get("required", "BucketOwnerEnforced"))
    title = f"Object Ownership is set to {required}"
    remediation = (
        "Set S3 Object Ownership to BucketOwnerEnforced to disable ACLs and simplify ownership management."
    )

    # boto3/botocore method name compatibility (older/newer clients).
    getter = getattr(s3, "get_bucket_ownership_controls", None) or getattr(s3, "get_ownership_controls", None)
    if getter is None:
        return _result(
            rule_id,
            bucket,
            "ERROR",
            title,
            severity=severity,
            details="S3 client does not support ownership controls API (upgrade boto3/botocore).",
            remediation=remediation,
        )

    resp, err = safe_call(getter, Bucket=bucket)
    if err:
        if _is_no_such_config(err, {"OwnershipControlsNotFoundError", "NoSuchOwnershipControls"}):
            return _result(
                rule_id,
                bucket,
                "FAIL",
                title,
                severity=severity,
                details="Object Ownership controls are not configured.",
                remediation=remediation,
                evidence={"error": error_message(err)},
            )
        return _result(
            rule_id,
            bucket,
            "ERROR",
            title,
            severity=severity,
            details=f"Could not retrieve Object Ownership controls: {error_message(err)}",
            remediation=remediation,
        )

    rules = (resp or {}).get("OwnershipControls", {}).get("Rules", [])
    actual = None
    if rules:
        actual = rules[0].get("ObjectOwnership")
    if actual == required:
        return _result(
            rule_id,
            bucket,
            "PASS",
            title,
            severity=severity,
            details=f"Object Ownership is {actual}.",
            evidence={"object_ownership": actual},
        )
    return _result(
        rule_id,
        bucket,
        "FAIL",
        title,
        severity=severity,
        details=f"Object Ownership is {actual or 'unset'} (expected {required}).",
        remediation=remediation,
        evidence={"object_ownership": actual, "rules": rules},
    )


RULES = [
    ("public_access_block", check_public_access_block),
    ("bucket_encryption", check_bucket_encryption),
    ("versioning", check_versioning),
    ("access_logging", check_access_logging),
    ("public_policy", check_public_policy),
    ("acl_not_public", check_acl_not_public),
    ("ssl_only", check_ssl_only),
    ("object_ownership", check_object_ownership),
]


def get_rule(rule_id: str):
    for rid, fn in RULES:
        if rid == rule_id:
            return fn
    raise KeyError(f"Unknown rule: {rule_id}")
