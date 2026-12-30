# AWS analyst quick start

Use the approved source role or Identity Center profile named in scope.json. Confirm the member account, incident window, region, destinations and cutoff. Work inside the received folder with AWSIR 0.1.0a1 and awsir-assistant on PATH.

1. Append the reviewed profile.txt stanza once to your protected AWS config beside the source profile. Never overwrite an existing profile. Use an isolated config without credential_process. If required run `aws sso login --profile IR-Operator` using the actual source name.
2. Run the following commands. Add --read-byte to check only if one conditional ranged S3 GET per approved entry is authorized. Without it object and KMS access remain untested.

~~~powershell
awsir-assistant.exe connect --bundle .
awsir-assistant.exe check --bundle . --out readiness.json --attempts 3
awsir-assistant.exe diagnose --bundle .
Get-Content COMMANDS.txt
~~~

3. Review readiness.json.txt with the owner. Use the exact preflight and collect commands in COMMANDS.txt for approved jobs only. For example, for an audit job numbered 01 run the following separately.

~~~powershell
awsir.exe preflight --config job-01-audit.json
awsir.exe collect --config job-01-audit.json
~~~

Run the generated offline verify command after collection. Never add --role-arn to a reader job. If AWSIR discovers other groups, stop and reconcile the scope. Avoid duplicate collection of destinations shared by several adapters.

The generated role profile obtains renewable STS sessions. Renew the source login when necessary and run `awsir-assistant.exe renew --bundle .` to test a fresh resolution. It cannot renew an expired source session or extend the role cutoff. Check AWSIR resume instructions for interrupted acquisition. At closure remove only the added reader stanza, confirm session expiry or approved revocation, and retain evidence separately.
