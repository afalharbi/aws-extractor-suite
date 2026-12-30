# AWS administrator quick start

Use an authorized non-root administrator on an approved Windows workstation. Start in a private directory containing awsir-assistant.exe. Running it without arguments opens the menu. Replace sample identifiers, profiles, regions and incident dates. The role owner must verify the full analyst IAM role ARN independently.

~~~powershell
.\awsir-assistant.exe prerequisites
.\awsir-assistant.exe inventory --account 123456789012 --profile CustomerAdmin --region eu-north-1 --out inventory.json
.\awsir-assistant.exe plan --case-id IR-26 --name "Directory review" --analyst Analyst01 --account 123456789012 --region eu-north-1 --trust arn:aws:iam::111122223333:role/DFIR --operator IR-Operator --preset audit --hours 8 --start 2026-12-16T00:00:00Z --end 2026-12-17T00:00:00Z --out review
~~~

Inventory is optional and reads metadata. Plan works offline. Choose audit, security, network, storage or all. For custom grants repeat --source. Review [destination examples](targets.example.json) before adding --targets. Every supplied group and S3 prefix grants reads even if the regional preset is audit. Network discovery needs separate approved CloudWatch groups. Raw S3 jobs can retrieve all objects under the prefix across all dates.

Check the scope, reader template, external ID, trust, operating cost, hard cutoff and proposed caller policy. The operator's administrator provides sts:AssumeRole separately. Install needs CloudFormation lifecycle and named IAM role and inline policy management including tagging. Cleanup needs stack inspection, IAM inspection and deletion. Use the approved SHA-256 through an independent channel.

~~~powershell
$hash = Read-Host 'Reviewed plan SHA-256'
.\awsir-assistant.exe install --bundle review --profile CustomerAdmin --confirm $hash
.\awsir-assistant.exe handoff --bundle review --out analyst
~~~

Back up the original review folder and stack ARN. Give the analyst only the handoff, tool and [analyst guide](ANALYST.md) through trusted channels. Require analyst check results before acquisition. To plan multiple explicitly approved accounts, adapt accounts.example.json and run `awsir-assistant.exe batch --accounts approved-accounts.json --out cases`. Install, verify and clean each subfolder independently.

~~~powershell
.\awsir-assistant.exe status --bundle review
.\awsir-assistant.exe cleanup --profile CustomerAdmin --bundle review --confirm $hash
~~~

Check CloudFormation and IAM after deletion. Independently remove external grants and profiles. See [operations](OPERATIONS.md) for recovery.
