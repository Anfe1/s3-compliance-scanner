from __future__ import annotations

from copy import deepcopy
from pathlib import Path
from typing import Any

import yaml

DEFAULT_CONFIG: dict[str, Any] = {
    "regions": [],
    "rules": {
        "public_access_block": {"enabled": True, "severity": "high"},
        "bucket_encryption": {"enabled": True, "severity": "high", "require_kms": False},
        "versioning": {"enabled": True, "severity": "medium"},
        "access_logging": {"enabled": True, "severity": "medium"},
        "public_policy": {"enabled": True, "severity": "high"},
        "acl_not_public": {"enabled": True, "severity": "high"},
        "ssl_only": {"enabled": True, "severity": "high"},
        "object_ownership": {"enabled": True, "severity": "medium", "required": "BucketOwnerEnforced"},
    },
    "report": {"fail_on": ["FAIL", "ERROR"], "show_passing": False},
}


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def load_config(path: str | None) -> dict[str, Any]:
    """Load YAML config merged over defaults. Returns defaults if path is None."""
    if not path:
        return deepcopy(DEFAULT_CONFIG)
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Config file not found: {p}")
    with p.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        raise ValueError("Config file must contain a YAML mapping/object at the top level")
    return _deep_merge(DEFAULT_CONFIG, data)


def rule_config(config: dict[str, Any], rule_id: str) -> dict[str, Any]:
    rules = config.get("rules") or {}
    cfg = rules.get(rule_id) or {}
    if not isinstance(cfg, dict):
        return {}
    return cfg


def is_rule_enabled(config: dict[str, Any], rule_id: str) -> bool:
    cfg = rule_config(config, rule_id)
    return bool(cfg.get("enabled", True))


def fail_on_statuses(config: dict[str, Any]) -> set[str]:
    report = config.get("report") or {}
    vals = report.get("fail_on") or ["FAIL", "ERROR"]
    if not isinstance(vals, list):
        vals = ["FAIL", "ERROR"]
    return {str(v).upper() for v in vals}
