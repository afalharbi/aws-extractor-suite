# AWSIR Access Assistant 0.2.0

For AWSIR 0.1.0a1 • Commercial AWS • Windows x64 or Python 3.12

An administrator prepares one reader role per authorized account and investigation. An analyst uses temporary STS credentials through an existing IAM role. No IAM user, access key, secret file, logging change, or automatic policy attachment to an existing principal. The collector stays separate. Only **install** creates AWS resources. **cleanup** deletes the verified stack after explicit approval.

Start with the [customer quick start](ADMIN.md), [analyst quick start](ANALYST.md), [coverage matrix](COVERAGE.csv), [operations and live checklist](OPERATIONS.md) and [changes](CHANGELOG.md). Run the executable without arguments for a guided menu. This is an offline-tested candidate for AWSIR [ae8db7d](https://github.com/afalharbi/aws-extractor-suite/tree/ae8db7d6b53ea0635b7d0b1d299d82388cffb7ca).

## Shortest path for a management history test

The examples use fictitious IDs. Replace the evidence account, Region, and analyst role. Use the role's full IAM ARN including its path. An STS session ARN from GetCallerIdentity is different. The source role must exist. Use a dedicated analyst role and an approved AWS profile. Keep all files in a private directory.

```powershell
.\awsir-assistant.exe plan --account 123456789012 --region eu-north-1 --trust arn:aws:iam::111122223333:role/DFIR --source audit --hours 4 --out review
```

This command is offline. It needs no credentials. It makes a new folder or stops if it exists. To cover multiple log sources, use the next section instead. Both paths continue at administrator review.

## Plan a wider collection

1. Ask the log owner to identify the Regions, any central logging account, incident dates, log destinations, and encryption keys. Include us-east-1 when necessary for global service events. Repeat --region for every authorized evidence Region. The first hosts the CloudFormation stack.
2. Optionally run **inventory** with an existing authorized profile. It calls STS, DescribeTrails and paginated DescribeLogGroups. It reads no messages or S3 objects. An error does not mean logging was disabled. Review the errors array. For CloudShell use the Python file with an approved boto3 environment and --profile - for the current session.
3. Copy targets.example.json to approved.json. Replace the sample account, groups and paths with the exact approved values. Empty arrays are valid. Trail suggestions exclude organization paths. For a central trail get the exact organization ID, member ID, Region and prefix. Inventory does not enumerate arbitrary S3 buckets, historical configurations or every service destination.
4. Generate the wider plan below. Omit --targets if there are no approved destinations. This leaves CloudWatch message and S3 object access ungranted.

```powershell
.\awsir-assistant.exe inventory --account 123456789012 --profile CustomerAdmin --region eu-north-1 --out inventory.json
.\awsir-assistant.exe plan --account 123456789012 --region eu-north-1 --trust arn:aws:iam::111122223333:role/DFIR --operator IR-Operator --targets approved.json --resource-type AWS::EC2::Instance --resource-type AWS::S3::Bucket --hours 24 --out review
```

For a few destinations, replace --targets with repeated --group "eu-north-1=/aws/eks/example/cluster" and --s3 "eu-north-1=s3://example-evidence/AWSLogs/123456789012/CloudTrail/eu-north-1/". Use a dedicated log-only path ending in a slash. A prefix authorizes every object beneath it. An arbitrary non-root path can still contain sensitive data. Do not use a shared application data path.

## Administrator review and deployment

Review scope.json, reader.cfn.json, operator-policy.json, profile.txt, job files and COMMANDS.txt. Rebuild into a new folder for any scope change. The hash matches the canonical scope and template and detects accidental edits. It is not a signature. Verify both through trusted channels. Never run a bundle supplied by an untrusted party.

* Check trust, external ID, Region list, absolute UTC cutoff, log groups, object paths and optional keys. The cutoff runs from plan generation, 24 hours by default, up to seven days. A session is limited to one hour. A time-based deny covers the reader at the cutoff. It does not delete the role or files. Keep the clock synchronized.
* The role grants regional discovery, findings and resource history across the selected regional endpoints by default. This may expose sensitive metadata, including member findings visible to an administrator account. Account and time filters in AWSIR are not authorization boundaries. Limit with repeated --source options. Use --source logs alone for explicit destinations only. Use --source audit alone without destinations for CloudTrail Event history only. The assistant never grants AWS managed ReadOnlyAccess.
* Install using an approved non-root admin profile authorized for CloudFormation stack creation, status, IAM role creation, inline policy management and rollback. Follow your controls for permission boundaries and approved deployment roles. If your account requires custom controls, route the template through normal infrastructure review instead of bypassing them. This helper supports new stacks only. The administrator must not use the reader to deploy itself.
* Replace the confirmation placeholder below with the SHA-256 printed by your own plan. This command requests stack creation. It verifies the target account, regenerates the template and creates one named IAM role in a new stack. Preserve stack.json and the stack ID in the change record. If interrupted, check CloudFormation events and rollback status before retrying.

```powershell
.\awsir-assistant.exe install --profile CustomerAdmin --bundle review --confirm REPLACE_WITH_REVIEWED_HASH
```

The operator's administrator separately checks permission to call sts:AssumeRole on this exact reader ARN. operator-policy.json is a proposed caller-side grant only. Cross-account collection needs both trust and caller authorization. For Identity Center use the approved permission set, never edit the generated SSO role directly. An external ID is generated per plan. Assign a unique trusted operator/customer relationship. Do not accept an unverified third party's chosen external ID.

## Analyst handoff

1. Retain the bundle in approved storage. Use your existing **IR-Operator** profile or the exact name supplied to --operator. Renew the source SSO session if needed. Add the new, reviewed profile.txt stanza to your AWS config alongside that profile, without overwriting other profiles. On Windows the default is %USERPROFILE%\.aws\config. No access keys are included. AWSIR rejects any credential_process entry in the active config. Use a separate approved config when needed.
2. Use the generated profile as-is. The external ID is provided through the SDK profile. Do not also pass --role-arn to AWSIR. The assistant verifies the reader account and role before sampling.

```powershell
.\awsir-assistant.exe check --bundle review --out access-check.json
```

3. Review each check. See result and action for each sampled read. The status field retains raw response classifications and sanitized error codes. Discovery families need separate destination reconciliation. Review permissions, SCPs, resource policies, key policies, explicit denies and activation status. Exit 0 means sampled checks returned data, 2 requires review, 1 means setup or execution failed. Argument syntax errors can also exit 2. Reports contain operational identifiers and no event bodies. Keep them private.
4. S3 checks list up to five keys per entry. Add --read-byte with a new output file only with approval for one conditional ranged GET per eligible entry. Even successful sampling may miss objects under other keys or storage classes. A ranged GET does not test the entire download. S3, decryption and transfer charges may apply.
5. Run selected commands from COMMANDS.txt in the bundle directory with the separate awsir.exe on PATH. Set the authorized interval with --start and --end in UTC for both preflight and collect. Collection defaults to the previous 24 hours, independent of the role lifetime. Verify the resulting case offline. Review gaps, compare observed IDs with a native export and reconcile late arrivals. Keep evidence separate from credentials and source control.

## What each permission covers

| Scope | Access and limitations |
| --- | --- |
| audit | Regional LookupEvents management history for up to 90 days. Data events need a previously configured archive. |
| trails and catalog | DescribeTrails, GetTrailStatus, GetEventSelectors, DescribeRegions and DescribeLogGroups. Metadata only. Explicit S3 jobs bypass trail discovery. Check selectors, delivery, home Region and gaps separately. |
| guardduty, securityhub | Detector, findings list and finding reads, plus Security Hub GetFindings. Visibility can include aggregated data. These sources describe findings, not original workload logs. |
| config | ListDiscoveredResources and GetResourceConfigHistory. Default job requests EC2 instances. Repeat --resource-type to replace the default. Recorder scope and retention still matter. |
| vpc, resolver, eks, rds | DescribeFlowLogs, ListResolverQueryLogConfigs, ListClusters, DescribeCluster and DescribeDBInstances. Group reads require the separately approved names. Discovery jobs may find other destinations, leading to access gaps. Review separately to avoid counting overlapping group records twice. |
| Named groups | FilterLogEvents for exact groups only. No unmask permission. Handles supported CloudWatch destinations including Lambda and application logs when explicitly supplied. |
| Named S3 prefixes | ListBucket with a separate prefix condition per bucket, GetObject restricted to approved paths. Standard CloudTrail and CloudTrail-Digest layouts use separate jobs. Other paths use raw log collection, downloading **every object under the prefix regardless of incident dates**. AWSIR flags bounded delivery and raw copies as partial. |

There are no dedicated adapters in this collector build for ALB, CloudFront, WAF, API Gateway, Lambda, ECS, S3 access logs, SSM or Network Firewall. Use their approved CloudWatch or S3 destinations where available. No automatic organization-wide expansion, CloudTrail Lake queries, archive restoration, digest signature validation permissions, version retrieval or enabling of missing logging. Cross-account buckets and keys may require separate owner-side grants. An identity policy cannot override an explicit deny.

### SSE-KMS

Append a comma and the exact key ARN to an S3 entry, for example

```text
eu-north-1=s3://example-evidence/network/dns/,arn:aws:kms:eu-north-1:123456789012:key/01234567-89ab-cdef-0123-0123456789ab
```

The assistant grants kms:Decrypt only via regional S3 with a matching object ARN encryption context. If S3 Bucket Keys are used, append ,bucket-key to allow the bucket ARN context as well. This broadens the key condition to the bucket while the S3 object permissions remain scoped. AWS's GetObject reference also lists kms:GenerateDataKey for SSE-KMS. The optional ,datakey flag adds this operation under the same restrictions for owner-approved use. Do not enable it blindly. Combine as ,bucket-key,datakey where needed. Check the actual key Region, historical keys and key policy. No general KMS use, grants, S3 writes or key policy changes.

## Close the case

Stop acquisition, retain the evidence and reports, and have the owner remove any separate caller, bucket or key grants. For urgent termination use the approved IAM session revocation process. Use the approved cleanup command in ADMIN.md for a tagged stack. For legacy stacks, in CloudFormation select the original account, first Region and exact stack ID from stack.json. Verify its only resource is the expected reader, delete that stack and confirm DELETE_COMPLETE. Check failed rollbacks for retained resources. Remove the temporary profile stanza and record the cleanup. A time cutoff does not replace this step.

## Verification and references

This build is unsigned. Verify file hashes through a separately trusted channel. Run the source with Python 3.12 and dependencies from requirements.txt. Use python -m pytest -q for offline tests. For integration set PYTHONPATH to the matching collector src directory with its dependencies available. Set AWSIR_SOURCE to the collector checkout root. Run python -m pytest -q test_assistant.py test_cases.py. build.ps1 runs PyInstaller on Windows x64. If your Python executable is outside PATH set AWSIR_PYTHON to its absolute path.

* [STS AssumeRole](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html) and [Boto3 role profiles](https://docs.aws.amazon.com/boto3/latest/guide/credentials.html)
* [CloudFormation roles](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-iam-role.html) and [time-based policies](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_examples_aws-dates.html)
* [CloudTrail Event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html) and [separate integrity validation](https://docs.aws.amazon.com/cli/latest/reference/cloudtrail/validate-logs.html)
* [Log group ARNs](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_LogGroup.html) and [FilterLogEvents](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_FilterLogEvents.html)
* [S3 GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html), [S3 Bucket Keys](https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-key.html) and [KMS conditions](https://docs.aws.amazon.com/kms/latest/developerguide/conditions-kms.html)
