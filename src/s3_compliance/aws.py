from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError


@dataclass
class AWSContext:
    session: boto3.Session
    account_id: str | None
    caller_arn: str | None
    default_region: str | None


def build_session(profile: str | None = None, region: str | None = None) -> boto3.Session:
    return boto3.Session(profile_name=profile, region_name=region)


def get_caller_identity(session: boto3.Session) -> dict[str, Any]:
    sts = session.client("sts")
    return sts.get_caller_identity()


def build_context(profile: str | None = None, region: str | None = None) -> AWSContext:
    session = build_session(profile=profile, region=region)
    account_id = None
    caller_arn = None
    try:
        ident = get_caller_identity(session)
        account_id = ident.get("Account")
        caller_arn = ident.get("Arn")
    except (BotoCoreError, ClientError):
        # Allow scanning/reporting to proceed if STS is restricted; account_id will be unknown.
        pass
    return AWSContext(
        session=session,
        account_id=account_id,
        caller_arn=caller_arn,
        default_region=region or session.region_name,
    )


def _client_config() -> Config:
    return Config(retries={"max_attempts": 10, "mode": "standard"})


def s3_client(session: boto3.Session, region: str | None = None):
    # For most bucket-level API calls, use a region-specific client.
    return session.client("s3", region_name=region, config=_client_config())


def list_buckets(session: boto3.Session) -> list[dict[str, Any]]:
    client = s3_client(session, region=session.region_name or "us-east-1")
    resp = client.list_buckets()
    return list(resp.get("Buckets", []))


def get_bucket_region(session: boto3.Session, bucket: str, fallback_region: str | None = None) -> str:
    """
    Return the bucket's region for API calls.
    GetBucketLocation returns None for us-east-1 (legacy) and may return 'EU' for eu-west-1.
    """
    client = s3_client(session, region=fallback_region or session.region_name or "us-east-1")
    try:
        resp = client.get_bucket_location(Bucket=bucket)
        loc = resp.get("LocationConstraint")
    except ClientError:
        # Fall back rather than failing region discovery hard.
        loc = None

    if loc in (None, "", "US"):
        return "us-east-1"
    if loc == "EU":
        return "eu-west-1"
    return str(loc)


def safe_call(fn, *args, **kwargs):
    """
    Helper for rule code: returns (result, error).
    Does not swallow non-botocore exceptions (programmer errors should surface in tests).
    """
    try:
        return fn(*args, **kwargs), None
    except (ClientError, BotoCoreError) as e:
        return None, e


def error_message(err: Exception) -> str:
    if isinstance(err, ClientError):
        code = err.response.get("Error", {}).get("Code", "ClientError")
        msg = err.response.get("Error", {}).get("Message", str(err))
        return f"{code}: {msg}"
    return str(err)
