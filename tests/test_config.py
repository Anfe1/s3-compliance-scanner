from __future__ import annotations

from s3_compliance.config import DEFAULT_CONFIG, fail_on_statuses, is_rule_enabled, load_config


def test_load_config_defaults_when_none():
    cfg = load_config(None)
    assert cfg["rules"]["public_access_block"]["enabled"] is True
    assert "FAIL" in cfg["report"]["fail_on"]


def test_default_config_has_expected_rules():
    assert "ssl_only" in DEFAULT_CONFIG["rules"]
    assert "object_ownership" in DEFAULT_CONFIG["rules"]


def test_is_rule_enabled_and_fail_on_statuses():
    cfg = {
        "rules": {"versioning": {"enabled": False}},
        "report": {"fail_on": ["fail", "error", "warn"]},
    }
    merged = {**DEFAULT_CONFIG, **cfg, "rules": {**DEFAULT_CONFIG["rules"], **cfg["rules"]}}
    assert is_rule_enabled(merged, "versioning") is False
    assert is_rule_enabled(merged, "public_access_block") is True
    assert fail_on_statuses(merged) == {"FAIL", "ERROR", "WARN"}
