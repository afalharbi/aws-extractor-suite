# AWS Extractor Suite

| Directory | Purpose |
| --- | --- |
| [Assistant](Assistant/) | AWSIR Access Assistant 0.2.0 plans a scoped reader role and prepares an analyst profile and collection jobs. |
| [Collector](Collector/) | AWSIR 0.1.0a1 collects evidence from authorized AWS accounts. |

Use the [administrator guide](Assistant/ADMIN.md) and [analyst guide](Assistant/ANALYST.md) for approved cases. The [permission matrix](Assistant/COVERAGE.csv) maps 34 entries. Review [limitations and recovery](Assistant/OPERATIONS.md) before use. Run the individual tools' documented commands from their respective directories.

## Offline end-to-end lab

Run these commands from the repository root. Use a dedicated Python 3.12 environment on Windows x64. The dependency installation step needs a package source. The lab itself runs offline.

~~~powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r Collector/requirements-windows.txt
~~~

~~~powershell
python Assistant/tests/run_lab.py
~~~

The scenario covers **CloudTrail Event History**. boto3 loads the generated profile and requests temporary role credentials from a simulated STS endpoint. The fixture checks the administrator, trusted source role, external ID, time limit, region and CloudTrail permission. It models CloudFormation, IAM and CloudTrail in memory.

The real AWSIR CLI validates the profile, runs preflight, collects two pages, and verifies its case manifest. The lab checks 51 records including a duplicate, excludes the event at the exclusive end boundary and tests a one-byte change in a disposable copy. It repeats installation and cleanup and requires a fresh role assumption to fail.

Each run uses a new `lab-results/` directory under this checkout. To choose another new directory, append `--out <path>`. Check `result.json` for PASS, compare `denied.json`, `ready.json` and `retired.json`, and inspect `evidence/`. The lab compares the exported payloads with synthetic inputs and checks that cleanup preserves evidence. Keep run outputs private. The launcher accepts no cloud credentials or live mode.

This scenario does not test live STS, policy evaluation, S3, KMS, CloudWatch or other AWSIR sources. Offline success cannot establish operational readiness or invalidate previously issued tokens.

## Regression tests

~~~powershell
$env:PYTHONPATH = (Resolve-Path Collector/src).Path
python -m pytest -q Assistant
python -m pytest -q Collector/tests
~~~

[Assistant documentation](Assistant/README.md) · [Collector documentation](Collector/README.md) · [Reviewed source hashes](Assistant/collector.lock)
