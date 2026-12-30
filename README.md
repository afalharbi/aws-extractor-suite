# AWS Extractor Suite · AWSIR

**Windows x64 · 0.1.0a1 · experimental.** Collect scoped evidence into a local case, keep each attempt separate and verify a copied case offline. Tested with synthetic records. Clean-host and authorized AWS validation are outstanding. Review [coverage](docs/coverage.md) before using any preset.

## First run

From the folder containing the executable, use either CMD or PowerShell.

```bat
.\awsir.exe version
.\awsir.exe list sources
.\awsir.exe auth validate --profile IR --region us-east-1
.\awsir.exe collect audit --profile IR --region us-east-1 --case IR-042 --hours 24 --output D:\Evidence --compress
.\awsir.exe verify --path D:\Evidence\IR-042
```

Use an authorized identity and your approved Region. Only the first two commands and local verification are offline. Open `collection_summary.html` and check gaps even when verification passes. Never ingest every attempt recursively. Use the current lists in `manifest.json`.

[Analyst runbook](docs/runbook.md) · [Source matrix](docs/coverage.md) · [Example configuration](example.yaml) · [API references](docs/references.md) · [IAM examples](docs/iam.json)

## Build and validation

On Windows x64, use PowerShell 7 and a dedicated Python 3.12 environment. No administrator account is needed.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-windows.txt
python -m ruff check --select E4,E7,E9,F src tests
.\scripts\build-windows.ps1
```

The build runs pytest, packages a portable directory first, then builds one file. Both smoke tests restrict PATH to System32, load service models and presets, and verify a synthetic Unicode case. Supply `-CertificateThumbprint` only with a configured Windows signing identity and signtool on PATH. The unsigned local build includes `dist/awsir.exe`, `awsir-portable.zip`, checksums, dependency inventory and notices. For the fallback, extract the entire ZIP and run awsir.exe inside the awsir directory. No AWS CLI is needed for collection.

Compare `Get-FileHash .\awsir.exe` with a separately trusted SHA-256 value. On a clean standard-user VM without Python or AWS CLI, repeat version, help, list sources, and verification of a copied synthetic case. Confirm missing validation dependencies cause a failure. Test paths with spaces and Unicode. Retain platform, hash, results and operator in the custody record.

### OES migration

Reference reviewed in part at [faae2efa](https://github.com/afalharbi/oci-extractor-suite/tree/faae2efa498800460c1a47451ede35f6fb09566d), including README, CLI, state, standard preset, analyst guidance, methodology and Windows script. Output modules and recovery tests could not be matched completely. No parity certification.

| OES workflow | AWSIR |
|---|---|
| collect audit | Regional CloudTrail management history |
| collect logs | Named CloudWatch groups or expressly authorized raw log prefixes |
| plan, resume, retry-failed, reconcile | Same order, with immutable attempts by job |
| verify | Offline case integrity, separate from AWS coverage and signed validation |
| tenancy and compartment | STS identity, account, Regions and exact destinations |
| quick, standard, full | See packaged [expansions](src/awsir/presets.yaml). Full includes unavailable families and will report gaps. |

