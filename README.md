# S3 Compliance Scanner (Python + boto3)

A small, SRE-friendly **AWS S3 compliance scanner** that checks buckets against common security baselines and produces a console report plus machine-readable JSON.

It is **read-only** (no remediation/fix mode) and designed to be easy to extend with new rules.

## Features

- Scans S3 buckets in one AWS account (selected regions or `--all-regions`)
- Handles per-bucket region discovery (`GetBucketLocation`)
- Evaluates common S3 compliance checks (configurable via YAML)
- Outputs:
  - human-readable console summary
  - JSON report for CI/tooling (`--json report.json`)
- CI-friendly exit codes:
  - `0` = no failing statuses
  - `2` = compliance findings (or scan errors, depending on `fail_on`)
  - `1` = runtime/config error
- Continues scanning when a single bucket/rule fails (records an `ERROR` finding)

## Default compliance checks

1. **Public Access Block** fully enabled (all 4 flags)
2. **Default encryption** enabled (SSE-S3 or SSE-KMS; optional KMS requirement)
3. **Versioning** enabled
4. **Server access logging** enabled
5. **Bucket policy** does not allow public wildcard access (best-effort heuristic)
6. **Bucket ACL** has no public grants (AllUsers / AuthenticatedUsers)
7. **SSL-only** enforced via bucket policy (`Deny` when `aws:SecureTransport=false`, best-effort)
8. **Object Ownership** set to `BucketOwnerEnforced` (ACLs disabled)

## Project layout

```text
.
├── config.example.yaml
├── pyproject.toml
├── requirements.txt
├── src/s3_compliance/
│   ├── aws.py          # boto3 session/clients/helpers
│   ├── cli.py          # CLI entrypoint
│   ├── config.py       # YAML config loading/defaults
│   ├── models.py       # dataclasses for findings/report
│   ├── reporting.py    # console + JSON output
│   ├── rules.py        # compliance checks
│   └── scanner.py      # orchestration
└── tests/
    ├── test_config.py
    └── test_rules.py
```

## Requirements

- Python 3.10+
- AWS credentials configured (AWS CLI profile, env vars, or IAM role)
- Network access to AWS S3/STS APIs

## Setup

### Option A: install locally (editable)

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate

pip install -r requirements.txt
pip install -e .
```

### Option B: run without installing the console script

```bash
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
# Run via module path (from repo root):
$env:PYTHONPATH="src"; python -m s3_compliance.cli scan --help
```

## Usage

### Basic scan (default region/config)

```bash
s3-compliance scan
```

### Scan a specific region/profile and write JSON

```bash
s3-compliance scan --profile prod-readonly --region us-east-1 --json report.json
```

### Scan specific regions

```bash
s3-compliance scan --regions us-east-1,us-west-2 --json report.json
```

### Scan all bucket regions

```bash
s3-compliance scan --all-regions --json report.json
```

### Scan specific buckets only

```bash
s3-compliance scan --bucket my-bucket-1 --bucket my-bucket-2
```

### Use a config file

```bash
copy config.example.yaml config.yaml
s3-compliance scan --config config.yaml --json report.json
```

### Useful flags

- `--show-passing` : include PASS findings in console output (JSON always includes all findings)
- `--fail-on FAIL,ERROR,WARN` : override exit-code failure statuses
- `--quiet` : suppress console output (useful in CI when writing JSON)

## Configuration

See `config.example.yaml` for a full example. Key sections:

- `regions`: list of regions to scan (or use `--all-regions`)
- `rules`: enable/disable rules and per-rule settings (e.g. `require_kms`)
- `report.fail_on`: statuses that trigger exit code `2` (default: `FAIL`, `ERROR`)

Example (require KMS and fail on warnings too):

```yaml
rules:
  bucket_encryption:
    enabled: true
    require_kms: true
report:
  fail_on: ["FAIL", "ERROR", "WARN"]
```

## Exit codes

- `0`: Scan completed and no findings matched `fail_on`
- `2`: One or more findings matched `fail_on` (compliance failure / actionable errors)
- `1`: Runtime or configuration error (e.g., invalid config path/YAML)

## IAM permissions (least privilege, read-only)

Attach a policy similar to this to the role/user running the scanner:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "S3ComplianceReadOnly",
      "Effect": "Allow",
      "Action": [
        "s3:ListAllMyBuckets",
        "s3:GetBucketLocation",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetEncryptionConfiguration",
        "s3:GetBucketVersioning",
        "s3:GetBucketLogging",
        "s3:GetBucketPolicy",
        "s3:GetBucketAcl",
        "s3:GetBucketOwnershipControls"
      ],
      "Resource": "*"
    },
    {
      "Sid": "OptionalCallerIdentity",
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity"
      ],
      "Resource": "*"
    }
  ]
}
```

Notes:
- `s3:ListAllMyBuckets` and bucket location lookups are account-level/bucket-list operations and typically require `Resource: "*"`.
- If some permissions are missing, the scanner will report `ERROR` findings for affected checks instead of crashing.

## JSON report format (summary)

The JSON report includes:
- scan metadata (`generated_at`, `account_id`, `regions_requested`)
- overall `summary` counts
- per-bucket findings and per-bucket summaries
- a flat `findings` array for easy filtering in CI

This makes it straightforward to feed into dashboards, alerts, or policy gates.

## Extending with new rules

1. Add a rule function in `src/s3_compliance/rules.py` returning a `RuleResult`.
2. Register it in the `RULES` list.
3. Add default config in `src/s3_compliance/config.py` and `config.example.yaml`.
4. Add a unit test in `tests/test_rules.py` using `botocore.stub.Stubber`.

## Development / tests

```bash
pip install -r requirements.txt
pytest -q
```

## Limitations (intentional for this example)

- Uses best-effort heuristics for some policy checks (e.g., public policy / SSL-only detection)
- Does not evaluate SCPs, account-level BPA, or CloudTrail data events
- No auto-remediation (`--fix`) by default (report-only)

## Example CI usage

```bash
s3-compliance scan --config config.yaml --json s3-compliance-report.json --quiet
# Exit code 2 fails the job when noncompliant (based on fail_on)
```
