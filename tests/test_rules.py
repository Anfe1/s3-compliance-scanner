from __future__ import annotations

import json

import boto3
from botocore.stub import Stubber

from s3_compliance.rules import (
    check_access_logging,
    check_acl_not_public,
    check_bucket_encryption,
    check_object_ownership,
    check_public_access_block,
    check_public_policy,
    check_ssl_only,
    check_versioning,
)


def _s3():
    return boto3.client("s3", region_name="us-east-1")


def test_public_access_block_pass():
    s3 = _s3()
    with Stubber(s3) as stub:
        stub.add_response(
            "get_public_access_block",
            {
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                }
            },
            {"Bucket": "my-bucket"},
        )
        res = check_public_access_block(s3, "my-bucket", {"severity": "high"})
    assert res.status == "PASS"


def test_public_access_block_missing_config_fails():
    s3 = _s3()
    with Stubber(s3) as stub:
        stub.add_client_error(
            "get_public_access_block",
            service_error_code="NoSuchPublicAccessBlockConfiguration",
            service_message="Not found",
            http_status_code=404,
            expected_params={"Bucket": "my-bucket"},
        )
        res = check_public_access_block(s3, "my-bucket", {})
    assert res.status == "FAIL"
    assert "No Public Access Block" in res.details


def test_bucket_encryption_fail_when_missing():
    s3 = _s3()
    with Stubber(s3) as stub:
        stub.add_client_error(
            "get_bucket_encryption",
            service_error_code="ServerSideEncryptionConfigurationNotFoundError",
            service_message="nope",
            http_status_code=404,
            expected_params={"Bucket": "my-bucket"},
        )
        res = check_bucket_encryption(s3, "my-bucket", {})
    assert res.status == "FAIL"


def test_bucket_encryption_kms_required():
    s3 = _s3()
    with Stubber(s3) as stub:
        stub.add_response(
            "get_bucket_encryption",
            {
                "ServerSideEncryptionConfiguration": {
                    "Rules": [
                        {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
                    ]
                }
            },
            {"Bucket": "my-bucket"},
        )
        res = check_bucket_encryption(s3, "my-bucket", {"require_kms": True})
    assert res.status == "FAIL"
    assert "SSE-KMS required" in res.details


def test_versioning_suspended_fails():
    s3 = _s3()
    with Stubber(s3) as stub:
        stub.add_response(
            "get_bucket_versioning",
            {"Status": "Suspended"},
            {"Bucket": "my-bucket"},
        )
        res = check_versioning(s3, "my-bucket", {})
    assert res.status == "FAIL"


def test_access_logging_pass():
    s3 = _s3()
    with Stubber(s3) as stub:
        stub.add_response(
            "get_bucket_logging",
            {"LoggingEnabled": {"TargetBucket": "logs-bucket", "TargetPrefix": "s3/"}},
            {"Bucket": "my-bucket"},
        )
        res = check_access_logging(s3, "my-bucket", {})
    assert res.status == "PASS"


def test_public_policy_detects_wildcard():
    s3 = _s3()
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "PublicRead",
                "Effect": "Allow",
                "Principal": "*",
                "Action": ["s3:GetObject"],
                "Resource": ["arn:aws:s3:::my-bucket/*"],
            }
        ],
    }
    with Stubber(s3) as stub:
        stub.add_response(
            "get_bucket_policy",
            {"Policy": json.dumps(policy)},
            {"Bucket": "my-bucket"},
        )
        res = check_public_policy(s3, "my-bucket", {})
    assert res.status == "FAIL"


def test_acl_not_public_detects_all_users_grant():
    s3 = _s3()
    with Stubber(s3) as stub:
        stub.add_response(
            "get_bucket_acl",
            {
                "Owner": {"DisplayName": "owner", "ID": "abc"},
                "Grants": [
                    {
                        "Grantee": {
                            "Type": "Group",
                            "URI": "http://acs.amazonaws.com/groups/global/AllUsers",
                        },
                        "Permission": "READ",
                    }
                ],
            },
            {"Bucket": "my-bucket"},
        )
        res = check_acl_not_public(s3, "my-bucket", {})
    assert res.status == "FAIL"


def test_ssl_only_pass_when_deny_insecure_transport_present():
    s3 = _s3()
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyInsecureTransport",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [
                    "arn:aws:s3:::my-bucket",
                    "arn:aws:s3:::my-bucket/*",
                ],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            }
        ],
    }
    with Stubber(s3) as stub:
        stub.add_response(
            "get_bucket_policy",
            {"Policy": json.dumps(policy)},
            {"Bucket": "my-bucket"},
        )
        res = check_ssl_only(s3, "my-bucket", {})
    assert res.status == "PASS"


def test_object_ownership_fail_when_not_enforced():
    s3 = _s3()
    with Stubber(s3) as stub:
        stub.add_response(
            "get_bucket_ownership_controls",
            {"OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerPreferred"}]}},
            {"Bucket": "my-bucket"},
        )
        res = check_object_ownership(s3, "my-bucket", {"required": "BucketOwnerEnforced"})
    assert res.status == "FAIL"
    assert "BucketOwnerPreferred" in res.details
