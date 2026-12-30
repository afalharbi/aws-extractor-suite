# Source coverage and evidence contracts

Experimental. A successful traversal describes the selected API scope at read time. Visibility, prior retention, delivery and historical configuration remain separate questions. All collected files are hashed after close, with offline hash and NDJSON row verification. See [source permissions](../src/awsir/permissions.yaml). Test names refer to [synthetic tests](../tests/test_ir.py).

| Source | Discovery and acquisition | Preservation, parsing and limits | Test |
|---|---|---|---|
| audit | LookupEvents, up to 50 per page, serialized per Region | Full SDK envelope plus parsed CloudTrailEvent. Rolling 90 days of management history only. | population, smoke, gap_retry, deep |
| archive | DescribeTrails, scoped ListObjectsV2 and conditional GetObject | Original gzip plus Records view and index. Event time filtered. Delivery date partitions include adjacent events. A bounded scan is always partial. | archive, bad_gzip |
| digest | Same S3 reader for CloudTrail-Digest | Original bytes only. Missing digests flagged. No automated authenticity pass. | No dedicated fixture |
| logs | Explicit FilterLogEvents, optional list log-groups | Original event with message and ingestion fields as returned. Follows empty pages. Retention depends on group. | logs, Stubber |
| logs with S3 prefix | Direct list and conditional reads | Raw only. All objects under the approved prefix, regardless of date. Always partial. | Shared S3 reader |
| guardduty | ListDetectors, ListFindings, GetFindings batches of 50 | Current findings by update or creation time. Returned IDs checked. Service archive defaults apply. | service, missing_finding |
| securityhub | GetFindings with account, Region and date filters | Current CSPM findings. Aggregation and service retention can limit results. | service |
| config | ListDiscoveredResources including deleted, GetResourceConfigHistory | SDK configuration items by capture time. Requires --resource-type. Depends on recording and retention. | service |
| vpc | DescribeFlowLogs to CloudWatch | Original events. Flow intervals may overlap the window. SKIPDATA indicates lost records. No flow parser. | service, discovery_denied |
| resolver | ListResolverQueryLogConfigs to CloudWatch | Original events. Association counts only. | service |
| eks | ListClusters and DescribeCluster to control-plane group | Original events. Enabled categories observed at discovery. Audit availability can change. | service |
| rds | DescribeDBInstances to instance log groups | Original events. Cluster exports excluded. | service |
| alb, cloudfront, waf, apigateway, lambda, ecs, s3-access, ssm, firewall | Dedicated adapters unsupported. Use collect logs for approved log groups or log-only prefixes. | No service-specific parsing. No assumption of historical availability. | unsupported (WAF) |

## Limits before operational use

- One verified account per case. No automatic organization expansion, linked-account reads, multi-account orchestration or organization path inference. Explicit account-specific organization prefixes are possible. No automatic central storage Region attribution.
- Only standard CloudTrail and digest layouts. Insights, network activity, aggregated layouts, Firehose, automated S3 destination discovery outside trails, Parquet decoding and service-specific text parsing are unavailable. KMS access, lifecycle and archive tiers may limit reads. No restoration.
- Plan and preflight perform metadata discovery where available. They do not probe every permission. Source listing is a static catalog. No independent expected totals. No guarantee that current selectors applied historically.
- One worker, fixed windows, bounded retries. No adaptive splitting, cost quotas, byte limits or event caps. Inventories and primary records stream to disk. Large manifests, token sets, metadata and request histories can consume memory. Keep cases and approved prefixes small.
- Recovery uses staging and SQLite. Interrupted attempts may remain in checkpoints. Synthetic process exits mid-page and immediately before and after publication are covered, along with simulated KMS denial, failed ETag conditions, missing objects and archived objects. Long paths, disk exhaustion during a write and live token renewal are outstanding. The free-space test simulates a low initial balance.
- Deep comparison counts canonical record multiplicities and inventory changes. A modified record appears as one missing and one extra. No separate changed-ID classification. Reconciliation repeats the frozen partitions. Use a new authorized case for later partitions.
- No persistent tool-owned token cache. Browser sign-in is process-local. Automated CLI validation is conservative and always requires review. No clean-machine or live validation.

