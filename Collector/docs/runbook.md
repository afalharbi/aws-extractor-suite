# Analyst runbook

Record authorization, analyst, clock source, account, role, allowed Regions, destinations and UTC interval. Use a short path on an encrypted local volume with restricted permissions. Keep credentials and case directories outside the repository. Never send a case to GitHub.

## Identity

Use a named profile, valid SDK Identity Center cache or issuer-provided temporary environment credentials including AWS_SESSION_TOKEN. Supply AWS_DEFAULT_REGION or an explicit Region. The tool rejects profiles containing credential_process, including other profiles in the same configuration. Use an isolated approved configuration. An explicit --role-arn selects one AssumeRole target. Do not run a saved plan from an untrusted origin.

For standalone IAM Identity Center access, replace the examples below with your approved portal, portal Region, assigned account and role. The evidence Region is separate. Approve only the matching browser request. Credentials last for this process. An auth login command checks access for that invocation. Repeat the SSO options with collect.

```bat
awsir.exe collect audit --region us-east-1 --case IR-101 --sso-start-url https://example.awsapps.com/start --sso-region us-west-2 --sso-account 123456789012 --sso-role IncidentResponse
```

Status, validate and refresh resolve the selected credentials and check STS. Refresh relies on the SDK or issuer. Logout has no persistent AWSIR sessions to clear. It leaves external sessions untouched.

## Scope and cases

Bare collect uses audit and the previous 24 hours. CLI options override YAML. Use quoted offset-bearing timestamps in YAML. Specify past whole seconds. Windows use UTC [start, end). Repeated --region selects Regions. --all-regions enumerates enabled Regions using the configured Region. Review global activity and excluded Regions. --json controls stdout, while --format csv or json creates additional API views. CSV stores a complete JSON object in one quoted cell. --compress applies to API originals.

```bat
awsir.exe preflight --profile IR --preset standard --region us-east-1
awsir.exe plan --config example.yaml
awsir.exe resume --path D:\Evidence\IR-042 --profile IR
awsir.exe status --path D:\Evidence\IR-042
awsir.exe reconcile --path D:\Evidence\IR-042 --profile IR --deep-verify
```

Dry runs and plans save no primary events. Review plan.json for exact windows, requested sources and destinations. Preflight checks identity and discovery only. A successful plan gives no assurance of evidence access. Use a new case to change scope.

### Investigation examples

- IAM compromise. Start with audit and include approved Regions for global events. Correlate the original event ID, userIdentity and session issuer with GuardDuty. Current findings do not reconstruct prior states. Use --finding-time created to include items updated after the window, knowing this excludes earlier creations.
- Organization trail. Obtain the exact approved member path, including organization ID. Use --source archive --s3-prefix s3://example-log-bucket/AWSLogs/o-example/123456789012/CloudTrail/us-east-1/ with that account and Region. Run digest separately with CloudTrail-Digest. Only proceed with authority to preserve mixed objects and full selected delivery days.
- EKS. Use collect logs --log-group-name /aws/eks/prod/cluster for a known group. The kubernetes preset discovers groups. Verify audit was enabled for the incident interval.
- S3 object access. Query approved CloudTrail archives containing S3 data events. Inspect eventSource, bucket and key in the derived records. Event History cannot answer this alone. Server access logs require a separate approved raw log prefix.
- Network. The network preset includes audit, Flow Logs and Resolver. Check destination coverage, overlapping flow intervals and SKIPDATA. No generic bucket sweep is appropriate.

S3 reads can incur LIST, GET, retrieval, decryption and transfer charges. Repeated verification against AWS repeats reads. Review storage class and size with the owner before acquiring. A raw prefix authorizes every object below it. Use only dedicated log paths.

## Triage and permissions

Start with collection_summary.html and errors.ndjson. Review discovery/metadata.json for denied discovery. The [IAM fragments](iam.json) use illustrative resources. Select only the statements required, constrain resources wherever supported, and validate them with the account owner. Add kms:Decrypt only for the approved key and context if needed. Cross-account reads may also require bucket and key policies. AWSIR never changes policies.

| Result | Interpretation and next command |
|---|---|
| 0 | Operation succeeded. For verify, read acquisition gaps separately. Run awsir.exe status --path CASE. |
| 2 ACCESS_DENIED | Check operation, request ID, source policy, SCP and KMS. After access is restored run awsir.exe retry-failed --profile IR --path CASE. Typer syntax errors also use 2 before any case is created. |
| 2 UNKNOWN or UNSUPPORTED | Check retention, destination and discovery permissions. Run awsir.exe list log-groups --profile IR --region REGION and plan a separate authorized case. |
| 2 PARTIAL, FAILED or OUTSIDE_RETENTION | Inspect the job and inventory. Reconcile late deliveries with awsir.exe reconcile --path CASE --deep-verify. For older audit data request an archive case. |
| 3 | Renew with the issuer, then awsir.exe auth validate --profile IR --region REGION and resume with the same principal. |
| 4 | Review awsir.exe collect --help and correct scope or choose a new case ID. |
| 5 or 130 | Restore space and access or investigate interruption. Run awsir.exe resume --path CASE on the original trusted case. |
| 6 | Preserve both copies. Run awsir.exe verify --path TRUSTED_COPY and investigate mismatches before any further use. |

## Evidence and custody

API originals are UTF-8 NDJSON. SDK timestamps serialize as UTC ISO strings and binary values as Base64. Parsed views reference one-based event lines or zero-based Records indexes. S3 keys map to hashed filenames. Inventory relates names to bucket, key, ETag and available version and checksum fields. An ETag is a read condition. It cannot serve as a universal content digest.

COMPLETE means the planned query traversed all observed pages without a recorded acquisition gap. NO_EVENTS requires successful exhaustion. Neither proves visibility or historical logging. Preserve previous attempts. The current lists include the latest attempt even if partial. Review status before ingesting. A rerun is a fresh observation of the same service.

Record SHA-256 of plan.json, manifest.json, state.sqlite and hashes.sha256 separately in a signed or immutable custody register. Preserve all files, including checkpoints. Record handler, time, reason and transfer medium. Verify a copy offline. Local verification uses case baselines and cannot detect a coordinated replacement of both evidence and baselines.

CloudTrail authenticity requires separate online validation. Obtain approval for additional reads at original locations. Use an approved absolute AWS CLI v2 path, the original profile, matching session and a discovered trail.

```bat
awsir.exe validate-trail --path CASE --trail-arn TRAIL_ARN --aws-cli "C:\Program Files\Amazon\AWSCLIV2\aws.exe"
```

Review checks/validation-*.json. Unrecognized CLI summaries remain unknown. The tool reports no automatic pass. Validate coverage independently, including missing digest periods and object matches. No CLI is required for offline verify.

## Controlled lab gate

With written authorization, use isolated test accounts and an independent known population. Record service configuration, selectors, retention, approved identifiers and expected ID multiplicities. Include two Regions, a denied Region, simultaneous and boundary timestamps, Unicode messages, deleted resources, centralized paths, a pending delivery, missing digest, changed version and KMS denial. Compare originals, derived indexes and hashes. Repeat after delivery stabilizes. Kill the process mid-page and around publication, resume, and compare against uninterrupted output. Alter a copy and verify failure. Document discrepancies and sign off before operational use.

