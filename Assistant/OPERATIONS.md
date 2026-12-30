# AWS operations, troubleshooting and live validation

## Coverage and boundaries

Reviewed [AWSIR source](https://github.com/afalharbi/aws-extractor-suite/tree/ae8db7d6b53ea0635b7d0b1d299d82388cffb7ca/src/awsir) includes eleven collection families. COVERAGE.csv also covers discovery, STS and the optional direct SSO path. The reader uses a named boto3 role profile. The collector rejects credential_process anywhere in active config. The SDK resolves the source and external ID. Explicit --role-arn creates a second, fixed-credential session and must be omitted. Reader sessions last up to one hour. Trust and an explicit deny use the absolute approved cutoff, with a maximum seven-day plan. For extended access generate a newly approved plan. There is no automatic stack extension.

See [STS chaining](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html), [SDK profiles](https://docs.aws.amazon.com/boto3/latest/guide/credentials.html), [service action reference](https://docs.aws.amazon.com/service-authorization/latest/reference/reference_policies_actions-resources-contextkeys.html), [CloudTrail retention](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html), [S3 GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html), [KMS conditions](https://docs.aws.amazon.com/kms/latest/developerguide/conditions-kms.html) and [stack deletion](https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_DeleteStack.html).

- The original collector pages through NextToken, nextToken, Marker or ContinuationToken as appropriate. The assistant samples one page, up to ten local trails, one finding and one resource per selected type. The archive probe checks the first incident UTC day. The real collector may fetch later delivery partitions and full objects. Digest acquisition does not verify signatures. No probe stores events. Check reports contain operational identifiers. Protect the original plan and all working directories.
- Use separate member roles and jobs. For organization archives use exact paths of the form s3://bucket/base/AWSLogs/o-abcdefghij/444455556666/CloudTrail/eu-north-1/ with the same account as the reader. Use CloudTrail-Digest for the separate digest job. Obtain the actual organization ID, bucket region and historical keys from the owner. AWSIR enforces the member identity and evidence region. For multi-region buckets test the bucket redirect, regional restrictions and key context. A central-only reader cannot parse other members' archives as its own. The smallest collector change would separate approved recipient account and evidence region from storage region and caller, retaining explicit path and record checks.
- To fix denied reads have the source owner inspect sts:AssumeRole and external ID, then the target owner inspect trust, boundary, SCPs, session policy, explicit denies and endpoint controls. Check bucket owner, object ownership, key policy, S3 Bucket Key context and historical encryption. The optional datakey flag is separately approved because the GetObject reference lists both GenerateDataKey and Decrypt. Only a successful read reporting the expected key verifies a sampled encrypted object. A failed GET may leave KMS untested. Never broaden the prefix or key automatically.
- For an empty first page inspect time filters, regional coverage, service activation, retention, recorder status and known synthetic events. For propagation set --attempts 3. Each check requires a fresh output filename. The text sidecar adds .txt. Status and diagnose read the local ledger. An expired plan, missing source login or failed cleanup requires review regardless of prior successful probes.
- Network jobs may discover unapproved groups. Account/region filters on findings do not constrain aggregated IAM visibility. Named group reads are separate. Only run jobs for which scope is reconciled. Prefer an explicit destination job if discovery would include other groups. S3 reads, KMS and transfer can incur charges. Do not change logging, object versions, policies on existing resources or archival storage classes to fix a test.

## Recovery

Preserve scope.json, reader.cfn.json, the independently approved digest, stack ARN, activity.jsonl and stack.json. Use a single administrator writer. Retry install with an intact state file to inspect the same stack. CloudFormation rolls back failed creations. After a lost response or missing stack.json use the following with the original ARN from the change record.

~~~powershell
awsir-assistant.exe recover --profile CustomerAdmin --bundle review --stack-id $originalArn --confirm $hash
awsir-assistant.exe cleanup --profile CustomerAdmin --bundle review --confirm $hash
~~~

Restore the approved bundle from backup if local files are lost. The helper checks account, region, stack ID, template, ownership tags, resource list and role before deletion. Failed rollback, drift, legacy stacks, unrelated attachments or an expired CloudFormation record may need owner review. Do not delete by case label alone. A stack delete cannot revoke separately issued credentials or prove absence of other grants. Confirm issued-session behavior, delayed policy propagation and local profile removal independently.

## Controlled live checklist

1. Authorize two disposable accounts and two regions, a real test source identity, synthetic events, empty groups, a separate central archive and keys. Record original resources and grants.
2. Compare plan JSON with the approved scope. Test wrong caller, missing caller allow, incorrect external ID, intentionally restricted SCP/boundary, duplicate install, interrupted stack creation and rollback.
3. Verify through the generated profile. Compare approved and disallowed groups, exact member/day paths, cross-account bucket rules, unencrypted, SSE-KMS and Bucket Key samples. Exercise denied KMS and an empty prefix. Verify no event content appears in reports.
4. Separately approve a bounded acquisition and compare native events, delivery times, IDs, duplicates, pagination and manifest integrity. Test source login renewal, chaining and cutoff.
5. Recover state, retire twice and verify previous role access fails. Review active sessions, check account audit records and confirm unrelated resources and acquired evidence remain intact. No live validation has been performed.
