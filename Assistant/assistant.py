"""AWSIR Access Assistant. Cloud writes require explicit install or cleanup approval."""

import argparse
import hashlib
import json
import os
import re
import secrets
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from botocore.loaders import create_loader

VERSION = "0.2.0"
PRESETS = {
    "audit": ["audit"],
    "security": ["guardduty", "securityhub"],
    "network": ["vpc", "resolver", "eks", "rds"],
    "storage": ["logs"],
    "all": None,
}
READ = {
    "audit": ["cloudtrail:LookupEvents"],
    "guardduty": [
        "guardduty:ListDetectors",
        "guardduty:ListFindings",
        "guardduty:GetFindings",
    ],
    "securityhub": ["securityhub:GetFindings"],
    "config": ["config:ListDiscoveredResources", "config:GetResourceConfigHistory"],
    "vpc": ["ec2:DescribeFlowLogs"],
    "resolver": ["route53resolver:ListResolverQueryLogConfigs"],
    "eks": ["eks:ListClusters", "eks:DescribeCluster"],
    "rds": ["rds:DescribeDBInstances"],
    "trails": [
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetEventSelectors",
        "cloudtrail:GetTrailStatus",
    ],
    "catalog": ["logs:DescribeLogGroups", "ec2:DescribeRegions"],
}
DISCOVERY = ("vpc", "resolver", "eks", "rds")
BASE = ("audit", "guardduty", "securityhub", "config")
CFG = Config(
    ignore_configured_endpoint_urls=True,
    connect_timeout=6,
    read_timeout=25,
    retries={"mode": "standard", "total_max_attempts": 3},
    user_agent_extra="AWSIR-Access/" + VERSION,
)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def now():
    return datetime.now(UTC).replace(microsecond=0)


def stamp(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def dump(o):
    return json.dumps(o, indent=2, sort_keys=True) + "\n"


def compact(o):
    return json.dumps(o, separators=(",", ":"), sort_keys=True)


def digest(o):
    return hashlib.sha256(compact(o).encode()).hexdigest()


def unique(pairs):
    d = {}
    for k, v in pairs:
        require(k not in d, "Duplicate JSON field")
        d[k] = v
    return d


def load(file):
    return json.loads(file.read_text(encoding="utf-8-sig"), object_pairs_hook=unique)


def write(file, value):
    with file.open("x", encoding="utf-8", newline="\n") as f:
        f.write(value if isinstance(value, str) else dump(value))


def account_regions(account, regions):
    require(re.fullmatch(r"[0-9]{12}", account), "Expected a 12-digit account ID")
    require(
        isinstance(regions, list) and regions and len(regions) == len(set(regions)),
        "Specify unique Regions",
    )
    available = next(
        part["regions"]
        for part in create_loader().load_data("endpoints")["partitions"]
        if part["partition"] == "aws"
    )
    require(
        all(r in available for r in regions),
        "Use AWS commercial Regions known to this build",
    )


def destination(spec, regions, account):
    # One entry binds the evidence Region, bucket path and optional key.
    r, _, rest = spec.partition("=")
    uri, *options = rest.split(",")
    m = re.fullmatch(
        r"s3://([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])/([A-Za-z0-9_.=+-][A-Za-z0-9_.=+/-]*/)",
        uri,
    )
    require(
        r in regions
        and m
        and ".." not in uri
        and "//" not in uri[5:]
        and "/./" not in uri,
        "Use REGION=s3://bucket/approved-log-path/ without wildcards or root access",
    )
    bucket, path = m.groups()
    require(
        not re.fullmatch(r"[0-9.]+", bucket) and not path.startswith("./"),
        "Invalid bucket or path",
    )
    kind = "logs"
    if "AWSLogs/" in path or "CloudTrail/" in path or "CloudTrail-Digest/" in path:
        match = re.search(
            r"(?:^|/)AWSLogs/(?:o-[a-z0-9]{10,32}/)?([0-9]{12})/(CloudTrail(?:-Digest)?)/([^/]+)/$",
            path,
        )
        if match:
            require(
                match[1] == account and match[3] == r,
                "CloudTrail member or Region mismatch",
            )
            kind = "archive" if match[2] == "CloudTrail" else "digest"
        else:
            require(
                "CloudTrail/" not in path
                and "CloudTrail-Digest/" not in path
                and re.search(
                    r"(?:^|/)AWSLogs/" + account + r"/[a-zA-Z0-9_-]+/" + r + r"/", path
                ),
                "Use an account, service and Region-specific AWSLogs path",
            )
    obj = dict(region=r, bucket=bucket, path=path, kind=kind, uri=uri)
    if options:
        key, *flags = options
        km = re.fullmatch(
            r"arn:aws:kms:([a-z0-9-]+):[0-9]{12}:key/([a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}|mrk-[a-f0-9]{32})",
            key,
        )
        require(
            km and set(flags) <= {"bucket-key", "datakey"},
            "Use an exact key ARN followed by optional bucket-key,datakey",
        )
        account_regions(account, [km[1]])
        obj.update(
            key=key,
            key_region=km[1],
            bucket_key="bucket-key" in flags,
            datakey="datakey" in flags,
        )
    return obj


def validate(p, expired=False):
    require(
        set(p) - {"case_id", "name", "analyst", "start", "end", "output"}
        == set(
            "account regions trust source_profile sources groups s3 types expires token external version".split()
        )
        and p["version"] in ("0.1.0", VERSION),
        "Invalid plan or version",
    )
    if p["version"] == "0.1.0":
        require(
            not (set(p) & {"case_id", "name", "analyst", "start", "end", "output"}),
            "Legacy scope mismatch",
        )
    if p["version"] == VERSION:
        require(
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,27}", p["case_id"])
            and all(
                re.fullmatch(r"[a-zA-Z0-9 @_.+-]{1,100}", p[k])
                for k in ("name", "analyst")
            ),
            "Invalid case ID or label",
        )
        require(
            re.fullmatch(r"[a-zA-Z0-9_./ :\\-]{1,250}", p["output"]),
            "Invalid evidence path",
        )
        require(bool(p["start"]) == bool(p["end"]), "Supply both incident timestamps")
        if p["start"]:
            begin, finish = [datetime.fromisoformat(p[k]) for k in ("start", "end")]
            require(
                begin.tzinfo
                and finish.tzinfo
                and not begin.microsecond
                and not finish.microsecond
                and begin < finish <= now(),
                "Use past whole seconds with timezone",
            )
    account_regions(p["account"], p["regions"])
    require(
        re.fullmatch(
            r"arn:aws:iam::[0-9]{12}:role/(?:[A-Za-z0-9_+=,.@-]+/)*[A-Za-z0-9_+=,.@-]{1,64}",
            p["trust"],
        )
        and len(p["trust"]) <= 600,
        "Specify one exact IAM role ARN, never an STS session or account root",
    )
    require(
        re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", p["source_profile"]),
        "Invalid operator profile name",
    )
    require(
        re.fullmatch("[a-f0-9]{12}", p["token"])
        and re.fullmatch("[a-f0-9]{32}", p["external"]),
        "Invalid case identifiers",
    )
    t = datetime.strptime(p["expires"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    require(
        (expired or now() < t) and t <= now() + timedelta(days=7),
        "Plan expired or expiry beyond seven days",
    )
    for k in ("sources", "groups", "s3", "types"):
        require(
            isinstance(p[k], list) and len(p[k]) == len(set(p[k])),
            "Use unique values for " + k,
        )
    require(set(p["sources"]) <= set(READ), "Unknown source")
    require(
        p["groups"] or p["s3"] or set(p["sources"]) & set(BASE + DISCOVERY),
        "No collection source",
    )
    require(
        "config" not in p["sources"] or p["types"],
        "Config needs one or more resource types",
    )
    require(
        all(re.fullmatch(r"AWS::[A-Za-z0-9]+::[A-Za-z0-9]+", t) for t in p["types"]),
        "Invalid Config resource type",
    )
    groups = []
    for spec in p["groups"]:
        r, _, name = spec.partition("=")
        require(
            r in p["regions"] and re.fullmatch(r"[A-Za-z0-9_./#-]{1,512}", name),
            "Use REGION=exact-group-name",
        )
        groups.append((r, name))
    dests = [destination(x, p["regions"], p["account"]) for x in p["s3"]]
    return groups, dests


def role(p):
    return "AWSIR-Reader-" + p["token"]


def arn(p):
    return "arn:aws:iam::" + p["account"] + ":role/" + role(p)


def doc(statements):
    return {"Version": "2012-10-17", "Statement": statements}


def template(p, expired=False):
    groups, dests = validate(p, expired)
    expiry = {"aws:CurrentTime": p["expires"]}
    trust = doc(
        [
            dict(
                Effect="Allow",
                Principal={"AWS": p["trust"]},
                Action="sts:AssumeRole",
                Condition={
                    "StringEquals": {"sts:ExternalId": p["external"]},
                    "DateLessThan": expiry,
                },
            )
        ]
    )
    statements = [
        dict(
            Sid="EndOfAccess",
            Effect="Deny",
            Action="*",
            Resource="*",
            Condition={"DateGreaterThanEquals": expiry},
        )
    ]

    def allow(sid, actions, resources, conditions=None):
        st = dict(Sid=sid, Effect="Allow", Action=actions, Resource=resources)
        if conditions:
            st["Condition"] = conditions
        statements.append(st)

    actions = sorted({a for name in p["sources"] for a in READ[name]})
    if actions:
        allow(
            "RegionalAPIs",
            actions,
            "*",
            {"StringEquals": {"aws:RequestedRegion": p["regions"]}},
        )
    if groups:
        allow(
            "ApprovedGroups",
            "logs:FilterLogEvents",
            [
                f"arn:aws:logs:{r}:{p['account']}:log-group:{name}:*"
                for r, name in groups
            ],
        )
    buckets = {}
    objects = []
    for i, d in enumerate(dests):
        b = "arn:aws:s3:::" + d["bucket"]
        obj = b + "/" + d["path"] + "*"
        buckets.setdefault(b, set()).add(d["path"] + "*")
        objects.append(obj)
        if "key" in d:
            awsctx = "kms:EncryptionContext:aws:s3:arn"
            cond = {
                "StringEquals": {
                    "kms:ViaService": "s3." + d["key_region"] + ".amazonaws.com"
                },
                "StringLike": {awsctx: [obj, b] if d["bucket_key"] else obj},
            }
            ops = ["kms:Decrypt"] + (["kms:GenerateDataKey"] if d["datakey"] else [])
            allow("S3Key" + str(i), ops, d["key"], cond)
    for i, (b, paths) in enumerate(buckets.items()):
        allow(
            "ListPath" + str(i),
            "s3:ListBucket",
            b,
            {"StringLike": {"s3:prefix": sorted(paths)}},
        )
    if objects:
        allow("ReadLogObjects", "s3:GetObject", sorted(set(objects)))
    policy = doc(statements)
    require(
        len(compact(policy)) <= 10240,
        "IAM inline policy size exceeded. Split by Region or log destination.",
    )
    props = dict(
        RoleName=role(p),
        MaxSessionDuration=3600,
        AssumeRolePolicyDocument=trust,
        Policies=[dict(PolicyName="EvidenceReader", PolicyDocument=policy)],
    )
    if p["version"] == VERSION:
        props["Tags"] = [dict(Key="AWSIRPlan", Value=digest(p))]
    return dict(
        AWSTemplateFormatVersion="2010-09-09",
        Description="AWSIR temporary evidence reader for " + p["account"],
        Resources={"Reader": dict(Type="AWS::IAM::Role", Properties=props)},
        Outputs={"ReaderArn": {"Value": {"Fn::GetAtt": ["Reader", "Arn"]}}},
    )


def jobs(p):
    groups, dests = validate(p)
    for r in p["regions"]:
        base = [s for s in BASE if s in p["sources"]]
        if base:
            yield dict(
                region=[r],
                source=base,
                resource_type=p["types"] if "config" in base else [],
            )
        names = [name for region, name in groups if r == region]
        if names:
            yield dict(region=[r], source=["logs"], log_group_name=names)
        # No group filters here. AWSIR otherwise associates each named group with every family.
        families = [s for s in DISCOVERY if s in p["sources"]]
        if families:
            yield dict(region=[r], source=families)
        for kind in ("archive", "digest", "logs"):
            uris = sorted(
                {d["uri"] for d in dests if d["region"] == r and d["kind"] == kind}
            )
            if uris:
                yield dict(region=[r], source=[kind], s3_prefix=uris)


def emit_jobs(out, p):
    name = role(p)
    if p["version"] == "0.1.0":
        p = p | dict(
            start=None, end=None, output="evidence", case_id="IR", analyst="unspecified"
        )
    write(
        out / "profile.txt",
        f"[profile {name}]\nrole_arn = {arn(p)}\nsource_profile = {p['source_profile']}\nexternal_id = {p['external']}\nrole_session_name = {name}\nregion = {p['regions'][0]}\n",
    )
    warnings = []
    for r in p["regions"]:
        if not any(x.startswith(r + "=") for x in p["groups"]):
            warnings.append(
                r + ": no CloudWatch event reads. Discovery alone cannot read messages."
            )
        if not any(x.startswith(r + "=") for x in p["s3"]):
            warnings.append(
                r + ": no S3 reads. Trail discovery alone cannot read delivered files."
            )
    if "config" in p["sources"]:
        warnings.append(
            "Config collection types: "
            + ", ".join(p["types"])
            + ". IAM allows other types in scope."
        )
    if any("," in x and ",datakey" not in x for x in p["s3"]):
        warnings.append(
            "SSE-KMS GetObject may require GenerateDataKey. Ask key owner to review before enabling datakey."
        )
    if any(",datakey" in x for x in p["s3"]):
        warnings.append(
            "Optional kms:GenerateDataKey granted via S3. Review with the key owner."
        )
    commands = [
        "Run from this folder with AWSIR on PATH after reviewing each JSON config.",
        (
            "Incident window " + p["start"] + " through " + p["end"]
            if p["start"]
            else "Rolling prior 24 hours. Check the approved interval before collection."
        ),
        "Review overlapping group reads. Raw S3 paths download ALL objects regardless of time.",
        "AWSIR role: " + arn(p),
        "Access cutoff: " + p["expires"],
        *warnings,
        f"awsir.exe auth validate --profile {name} --region {p['regions'][0]}",
    ]
    for i, job in enumerate(jobs(p), 1):
        case = f"{p['case_id']}-{p['token'][:6]}-{i:02d}"
        if p["version"] == "0.1.0":
            case = f"IR-{p['token']}-{i:02d}"
        config = f"job-{i:02d}-{job['source'][0]}.json"
        interval = (
            {"start": p["start"], "end": p["end"]} if p["start"] else {"hours": 24}
        )
        write(
            out / config,
            dict(
                job,
                profile=name,
                case_id=case,
                analyst=p["analyst"],
                output=p["output"],
                **interval,
            ),
        )
        commands.extend(
            [
                "",
                "awsir.exe preflight --config " + config,
                "awsir.exe collect --config " + config,
                'awsir.exe verify --path "' + p["output"] + "/" + case + '"',
            ]
        )
    write(out / "COMMANDS.txt", "\n".join(commands) + "\n")
    return warnings


def plan(a):
    require(not (a.preset and a.source), "Choose a preset or explicit sources")
    if a.preset:
        a.source = PRESETS[a.preset]
    require(1 <= a.hours <= 168, "Use a lifetime of 1 to 168 hours")
    extra = {"groups": [], "s3": []}
    if a.targets:
        extra = load(a.targets)
        require(
            set(extra) == {"account", "groups", "s3"}
            and extra["account"] == a.account
            and all(isinstance(extra[k], list) for k in ("groups", "s3")),
            "Use a reviewed targets file with matching account, groups and s3 arrays",
        )
    require(
        not a.source or "logs" not in a.source or len(a.source) == 1,
        "Use --source logs alone to omit regional API grants",
    )
    p = dict(
        version=VERSION,
        case_id=a.case_id or "IR-" + secrets.token_hex(4),
        name=a.name,
        analyst=a.analyst or a.operator,
        start=a.start,
        end=a.end,
        output=a.evidence,
        account=a.account,
        regions=a.region,
        trust=a.trust,
        source_profile=a.operator,
        sources=[] if a.source == ["logs"] else a.source or list(READ),
        groups=a.group + extra["groups"],
        s3=a.s3 + extra["s3"],
        types=a.resource_type or ["AWS::EC2::Instance"],
        expires=stamp(now() + timedelta(hours=a.hours)),
        token=secrets.token_hex(6),
        external=secrets.token_hex(16),
    )
    cf = template(p)
    out = a.out
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    write(out / "scope.json", p)
    write(out / "reader.cfn.json", cf)
    write(
        out / "operator-policy.json",
        doc([dict(Effect="Allow", Action="sts:AssumeRole", Resource=arn(p))]),
    )
    warnings = emit_jobs(out, p)
    print(
        "Offline plan:",
        out,
        "\nRole:",
        arn(p),
        "\nTrust:",
        p["trust"],
        "\nExpires UTC:",
        p["expires"],
    )
    print(dump(p), dump(cf["Resources"]["Reader"]["Properties"]["Policies"]))
    print(
        "Admin needs CloudFormation and named IAM role lifecycle access. Analyst uses STS via source profile. Regional metadata can include aggregated accounts. S3 raw paths read ALL dates. Retrieval, KMS and transfer charges may apply."
    )
    activity(
        out, p, "plan", permissions=cf["Resources"]["Reader"]["Properties"]["Policies"]
    )
    for w in warnings:
        print("REVIEW", w)
    print("After reviewing the scope and template, use --confirm", digest([p, cf]))


def bundle(out, expired=False):
    p = load(out / "scope.json")
    cf = template(p, expired)
    require(
        compact(cf) == compact(load(out / "reader.cfn.json")),
        "Template modified. Generate a fresh plan.",
    )
    return p, cf


def identity(profile, account, region, reader=None):
    require(profile, "Use an explicit profile or '-' for the current AWS session")
    session = boto3.Session(
        profile_name=None if profile == "-" else profile, region_name=region
    )
    require(
        not any(
            x.get("credential_process")
            for x in session._session.full_config["profiles"].values()
        ),
        "Use an isolated configuration without credential_process, as required by AWSIR",
    )
    who = session.client("sts", config=CFG).get_caller_identity()
    require(
        who["Account"] == account and not who["Arn"].endswith(":root"),
        "Wrong account or root caller",
    )
    if reader:
        require(
            who["Arn"].startswith(f"arn:aws:sts::{account}:assumed-role/{reader}/"),
            "Wrong reader role",
        )
    print("Verified caller:", who["Arn"])
    return session


def install(a):
    p, cf = bundle(a.bundle)
    require(
        a.confirm == digest([p, cf]),
        "Confirmation does not match the reviewed scope and template",
    )
    r = p["regions"][0]
    session = identity(a.profile, p["account"], r)
    client = session.client("cloudformation", region_name=r, config=CFG)
    if (a.bundle / "stack.json").exists():
        stack = load(a.bundle / "stack.json")["stack"]
        info = inspect_stack(client, p, cf, stack)
        require(
            info["StackStatus"] in ("CREATE_COMPLETE", "CREATE_IN_PROGRESS"),
            "Review stack status before retry",
        )
        if info["StackStatus"] == "CREATE_IN_PROGRESS":
            client.get_waiter("stack_create_complete").wait(
                StackName=stack, WaiterConfig={"Delay": 5, "MaxAttempts": 60}
            )
        print("Existing deployment", stack)
        return
    activity(a.bundle, p, "install requested", role=arn(p))
    result = client.create_stack(
        StackName=role(p),
        TemplateBody=compact(cf),
        Capabilities=["CAPABILITY_NAMED_IAM"],
        ClientRequestToken=role(p),
        OnFailure="ROLLBACK",
        Tags=[dict(Key="AWSIRPlan", Value=digest(p))],
    )
    stack = result["StackId"]
    print("Save the stack ID for cleanup:", stack, flush=True)
    write(
        a.bundle / "stack.json",
        dict(stack=stack, account=p["account"], region=r, expires=p["expires"]),
    )
    client.get_waiter("stack_create_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 5, "MaxAttempts": 60}
    )
    activity(a.bundle, p, "stack created", stack=stack)
    print(
        "Created", arn(p), "Review profile.txt and run check using the reader profile."
    )


def code(e):
    name = (
        e.response["Error"]["Code"] if isinstance(e, ClientError) else type(e).__name__
    )
    return name if re.fullmatch(r"[A-Za-z0-9._-]{1,64}", name) else "ProviderError"


def inventory(a):
    account_regions(a.account, a.region)
    session = identity(a.profile, a.account, a.region[0])
    report = {
        "account": a.account,
        "regions": {},
        "errors": [],
        "recorded": stamp(now()),
    }
    for r in a.region:
        reg = report["regions"][r] = {"groups": [], "trails": []}
        try:
            c = session.client("logs", region_name=r, config=CFG)
            for page in c.get_paginator("describe_log_groups").paginate():
                for x in page["logGroups"]:
                    reg["groups"].append(
                        dict(
                            group=r + "=" + x["logGroupName"],
                            retentionDays=x.get("retentionInDays"),
                            logClass=x.get("logGroupClass"),
                        )
                    )
        except (ClientError, BotoCoreError) as e:
            report["errors"].append([r, "DescribeLogGroups", code(e)])
        try:
            c = session.client("cloudtrail", region_name=r, config=CFG)
            for t in c.describe_trails(includeShadowTrails=True)["trailList"]:
                item = {
                    k: t.get(k)
                    for k in (
                        "TrailARN",
                        "HomeRegion",
                        "IsOrganizationTrail",
                        "S3BucketName",
                        "S3KeyPrefix",
                        "KmsKeyId",
                        "LogFileValidationEnabled",
                        "CloudWatchLogsLogGroupArn",
                    )
                }
                if (
                    not t.get("IsOrganizationTrail")
                    and t["TrailARN"].split(":")[4] == a.account
                ):
                    base = (
                        "s3://"
                        + t["S3BucketName"]
                        + "/"
                        + (t.get("S3KeyPrefix") or "").strip("/")
                    )
                    item["candidatePaths"] = [
                        r
                        + "="
                        + base.rstrip("/")
                        + "/AWSLogs/"
                        + a.account
                        + "/"
                        + folder
                        + "/"
                        + r
                        + "/"
                        for folder in ("CloudTrail", "CloudTrail-Digest")
                    ]
                else:
                    item["review"] = (
                        "Request the exact organization/member path from the archive owner."
                    )
                reg["trails"].append(item)
        except (ClientError, BotoCoreError) as e:
            report["errors"].append([r, "DescribeTrails", code(e)])
        print(r, len(reg["groups"]), "groups,", len(reg["trails"]), "trails")
    write(a.out, report)
    print(
        "Inventory only. Review retained logs, selectors, keys, central archives and other destinations separately."
    )
    return 2 if report["errors"] else 0


def probe(p, session, read_byte=False):
    groups, dests = validate(p)
    rows = []
    end = datetime.fromisoformat(p["end"]) if p.get("end") else now()
    begin = (
        datetime.fromisoformat(p["start"])
        if p.get("start")
        else end - timedelta(days=1)
    )

    def record(op, target, status, request=None):
        if not isinstance(request, str) or not re.fullmatch(
            r"[a-zA-Z0-9-]{1,100}", request
        ):
            request = None
        rows.append(dict(operation=op, target=target, status=status, request=request))

    for r in p["regions"]:
        clients = {}

        def ask(svc, op, field, *, target=r, clients=clients, r=r, **kwargs):
            try:
                if svc not in clients:
                    clients[svc] = session.client(svc, region_name=r, config=CFG)
                res = getattr(clients[svc], op)(**kwargs)
                if field == "Body":
                    body = res["Body"]
                    try:
                        value = bool(body.read(1))
                    finally:
                        body.close()
                else:
                    value = res.get(field, [])
                record(
                    svc + "." + op,
                    target,
                    "READ_OK" if value else "CALL_OK_EMPTY_PAGE",
                    res.get("ResponseMetadata", {}).get("RequestId"),
                )
                if op == "get_trail_status" and res.get("IsLogging") is False:
                    record("cloudtrail.delivery", target, "LOGGING DISABLED")
                if field == "Body":
                    key = res.get("SSEKMSKeyId")
                    if d.get("key") or key:
                        record(
                            "kms.viaS3",
                            target,
                            "READ_OK"
                            if value and key and key == d.get("key")
                            else "NOT_TESTED:key mismatch or unsampled",
                        )
                return value
            except (ClientError, BotoCoreError, OSError) as e:
                record(
                    svc + "." + op,
                    target,
                    "ERROR:" + code(e),
                    getattr(e, "response", {})
                    .get("ResponseMetadata", {})
                    .get("RequestId"),
                )
                return None

        src = p["sources"]
        if "catalog" in src:
            ask("ec2", "describe_regions", "Regions")
            ask("logs", "describe_log_groups", "logGroups", limit=1)
        if "audit" in src:
            cutoff = now() - timedelta(days=90) + timedelta(seconds=1)
            if begin < cutoff:
                record("cloudtrail.history", r, "OUTSIDE RETENTION")
            if end > cutoff:
                ask(
                    "cloudtrail",
                    "lookup_events",
                    "Events",
                    MaxResults=1,
                    StartTime=max(begin, cutoff),
                    EndTime=end,
                )
        if "trails" in src:
            trails = ask(
                "cloudtrail", "describe_trails", "trailList", includeShadowTrails=True
            )
            home = [t["TrailARN"] for t in trails or [] if t.get("HomeRegion") == r]
            if not home:
                record(
                    "get_trail_status/get_event_selectors",
                    r,
                    "NOT_TESTED:no local trail",
                )
            if len(home) > 10:
                record("trails", r, "NOT_TESTED:more than ten local trails")
            for tr in home[:10]:
                ask(
                    "cloudtrail",
                    "get_trail_status",
                    "ResponseMetadata",
                    target=tr,
                    Name=tr,
                )
                ask(
                    "cloudtrail",
                    "get_event_selectors",
                    "ResponseMetadata",
                    target=tr,
                    TrailName=tr,
                )
        if "guardduty" in src:
            ids = ask("guardduty", "list_detectors", "DetectorIds", MaxResults=1)
            if ids:
                fids = ask(
                    "guardduty",
                    "list_findings",
                    "FindingIds",
                    DetectorId=ids[0],
                    MaxResults=1,
                    FindingCriteria={
                        "Criterion": {
                            "accountId": {"Eq": [p["account"]]},
                            "updatedAt": {
                                "Gte": int(begin.timestamp() * 1000),
                                "Lt": int(end.timestamp() * 1000),
                            },
                        }
                    },
                )
                if fids:
                    ask(
                        "guardduty",
                        "get_findings",
                        "Findings",
                        DetectorId=ids[0],
                        FindingIds=fids[:1],
                    )
                else:
                    record("get_findings", r, "NOT_TESTED:no sampled GuardDuty finding")
            else:
                record(
                    "list_findings/get_findings", r, "NOT_TESTED:no detector returned"
                )
        if "securityhub" in src:
            ask(
                "securityhub",
                "get_findings",
                "Findings",
                MaxResults=1,
                Filters={
                    "AwsAccountId": [{"Value": p["account"], "Comparison": "EQUALS"}],
                    "Region": [{"Value": r, "Comparison": "EQUALS"}],
                    "UpdatedAt": [dict(Start=begin.isoformat(), End=end.isoformat())],
                },
            )
        if "config" in src:
            for kind in p["types"]:
                target = r + ":" + kind
                items = ask(
                    "config",
                    "list_discovered_resources",
                    "resourceIdentifiers",
                    target=target,
                    resourceType=kind,
                    includeDeletedResources=True,
                    limit=1,
                )
                if items:
                    ask(
                        "config",
                        "get_resource_config_history",
                        "configurationItems",
                        target=target,
                        resourceType=kind,
                        resourceId=items[0]["resourceId"],
                        earlierTime=begin,
                        laterTime=end,
                        limit=1,
                    )
                else:
                    record(
                        "get_resource_config_history",
                        target,
                        "NOT_TESTED:no sampled resource",
                    )
        if "eks" in src:
            names = ask("eks", "list_clusters", "clusters", maxResults=1)
            if names:
                ask("eks", "describe_cluster", "cluster", name=names[0])
            else:
                record("describe_cluster", r, "NOT_TESTED:no sampled cluster")
        if "vpc" in src:
            ask("ec2", "describe_flow_logs", "FlowLogs", MaxResults=5)
        if "resolver" in src:
            ask(
                "route53resolver",
                "list_resolver_query_log_configs",
                "ResolverQueryLogConfigs",
                MaxResults=5,
            )
        if "rds" in src:
            ask("rds", "describe_db_instances", "DBInstances", MaxRecords=20)
        for reg, group in groups:
            if reg == r:
                ask(
                    "logs",
                    "filter_log_events",
                    "events",
                    target=r + "=" + group,
                    logGroupName=group,
                    startTime=int(begin.timestamp() * 1000),
                    endTime=int(end.timestamp() * 1000) - 1,
                    limit=1,
                )
        for d in dests:
            if d["region"] != r:
                continue
            loc = d["uri"]
            prefix = d["path"] + (
                begin.astimezone(UTC).strftime("%Y/%m/%d/")
                if d["kind"] != "logs"
                else ""
            )
            items = ask(
                "s3",
                "list_objects_v2",
                "Contents",
                target=loc,
                Bucket=d["bucket"],
                Prefix=prefix,
                MaxKeys=5,
            )
            eligible = [
                x
                for x in items or []
                if x["Key"].startswith(prefix)
                and ".." not in x["Key"]
                and "\\" not in x["Key"]
                and x["Size"] > 0
                and x.get("StorageClass")
                in ("STANDARD", "STANDARD_IA", "ONEZONE_IA", "INTELLIGENT_TIERING")
                and (d["kind"] == "logs" or x["Key"].endswith(".json.gz"))
            ]
            if not read_byte or not eligible:
                if "key" in d:
                    record("kms.viaS3", loc, "NOT_TESTED:no encrypted read")
                record(
                    "get_object",
                    loc,
                    "NOT_TESTED:"
                    + ("use --read-byte" if not read_byte else "no eligible sample"),
                )
                continue
            x = eligible[0]
            ask(
                "s3",
                "get_object",
                "Body",
                target=loc,
                Bucket=d["bucket"],
                Key=x["Key"],
                Range="bytes=0-0",
                IfMatch=x["ETag"],
                ChecksumMode="ENABLED",
            )
    return rows


def activity(root, p, action, **values):
    with (root / "activity.jsonl").open("a", encoding="utf8") as f:
        f.write(
            compact(
                dict(
                    utc=stamp(now()),
                    case=p.get("case_id", p["token"]),
                    action=action,
                    scope=digest(p),
                    **values,
                )
            )
            + "\n"
        )


def inspect_stack(client, p, cf, stack):
    prefix = f"arn:aws:cloudformation:{p['regions'][0]}:{p['account']}:stack/{role(p)}/"
    require(
        stack.startswith(prefix)
        and re.fullmatch("[0-9a-f-]{36}", stack[len(prefix) :]),
        "Expected exact CloudFormation stack ARN",
    )
    info = client.describe_stacks(StackName=stack)["Stacks"][0]
    require(
        info["StackId"] == stack
        and info["StackName"] == role(p)
        and {"Key": "AWSIRPlan", "Value": digest(p)} in info["Tags"],
        "Unrecognized stack or tags. Review legacy stacks manually.",
    )
    if info["StackStatus"] != "DELETE_COMPLETE":
        body = client.get_template(StackName=stack, TemplateStage="Original")[
            "TemplateBody"
        ]
        require(
            (json.loads(body) if isinstance(body, str) else body) == cf,
            "Stack template drift",
        )
        resources = client.list_stack_resources(StackName=stack)
        require(not resources.get("NextToken"), "Unexpected stack size")
        for item in resources["StackResourceSummaries"]:
            require(
                item["LogicalResourceId"] == "Reader"
                and item["ResourceType"] == "AWS::IAM::Role"
                and item.get("PhysicalResourceId") in (None, role(p)),
                "Unexpected resources",
            )
    return info


def retire(client, iam, p, cf, stack, root):
    info = inspect_stack(client, p, cf, stack)
    status = info["StackStatus"]

    def current():
        try:
            return iam.get_role(RoleName=role(p))["Role"]
        except ClientError as exc:
            if code(exc) == "NoSuchEntity":
                return None
            raise

    if status not in ("DELETE_COMPLETE", "DELETE_IN_PROGRESS"):
        require(
            status
            in (
                "CREATE_COMPLETE",
                "ROLLBACK_COMPLETE",
                "ROLLBACK_FAILED",
                "DELETE_FAILED",
                "CREATE_FAILED",
            ),
            "Wait for stable stack or inspect rollback",
        )
        obj = current()
        if obj:
            require(
                obj["Arn"] == arn(p)
                and {"Key": "AWSIRPlan", "Value": digest(p)} in obj.get("Tags", []),
                "Reader ownership mismatch",
            )
            for op, field, allowed in (
                ("list_attached_role_policies", "AttachedPolicies", []),
                ("list_instance_profiles_for_role", "InstanceProfiles", []),
                ("list_role_policies", "PolicyNames", ["EvidenceReader"]),
            ):
                result = getattr(iam, op)(RoleName=role(p))
                require(
                    not result.get("IsTruncated")
                    and all(x in allowed for x in result[field]),
                    "Unexpected role use. Review drift.",
                )
            if "EvidenceReader" in result[field]:
                policy = iam.get_role_policy(
                    RoleName=role(p), PolicyName="EvidenceReader"
                )["PolicyDocument"]
                require(
                    policy
                    == cf["Resources"]["Reader"]["Properties"]["Policies"][0][
                        "PolicyDocument"
                    ],
                    "Reader policy changed",
                )
        activity(root, p, "deletion requested", stack=stack)
        client.delete_stack(StackName=stack)
    if status != "DELETE_COMPLETE":
        client.get_waiter("stack_delete_complete").wait(
            StackName=stack, WaiterConfig={"Delay": 5, "MaxAttempts": 60}
        )
    require(current() is None, "Reader still visible. Check IAM propagation.")
    activity(root, p, "stack removed", stack=stack)
    if not (root / "retired.json").exists():
        write(root / "retired.json", dict(stack=stack, observed=stamp(now())))
    print(
        "Stack removed. Check cached sessions, caller-side and resource policies separately."
    )


def classify(status):
    if status == "READ_OK":
        return "VERIFIED"
    if status == "CALL_OK_EMPTY_PAGE":
        return "NO DATA RETURNED"
    if status.startswith("NOT_TESTED"):
        return "NOT TESTED"
    if status.startswith("ERROR:"):
        reason = status.split(":", 1)[1]
        if reason in (
            "AccessDenied",
            "AccessDeniedException",
            "UnauthorizedOperation",
            "Forbidden",
            "403",
        ):
            return "ACCESS DENIED"
        if reason in (
            "InvalidClientTokenId",
            "InvalidAccessKeyId",
            "ExpiredToken",
            "ExpiredTokenException",
            "NoCredentialsError",
            "UnauthorizedSSOTokenError",
            "ProfileNotFound",
            "WrongIdentity",
            "SignatureDoesNotMatch",
        ):
            return "AUTHENTICATION FAILED"
        if "Throttl" in reason or reason in ("SlowDown", "TooManyRequestsException"):
            return "THROTTLED"
        if reason in ("ServiceUnavailable", "ServiceUnavailableException"):
            return "SERVICE UNAVAILABLE"
        return "MANUAL ACTION REQUIRED"
    return status


def recommendation(op, status):
    if status == "VERIFIED":
        return ""
    if status == "AUTHENTICATION FAILED":
        return "Analyst: check generated profile, account, source SSO session, trust, external ID and cutoff. Stop until identity is verified."
    if status == "NO DATA RETURNED":
        return "Owner: compare the first page with known incident events and retention. An empty page is inconclusive."
    if status == "OUTSIDE RETENTION":
        return "Owner: locate an authorized S3 trail for earlier history."
    if status == "LOGGING DISABLED":
        return "Owner: check trail delivery history. Existing archives may still be readable."
    if "kms" in op or "object" in op:
        return "Archive owner: check exact prefix, regional S3 bucket and KMS policies, storage class, encryption context and --read-byte approval."
    if "destination" in op:
        return "Log owner: reconcile discovered groups with approved targets. Only named groups were tested."
    if status == "CREDENTIAL EXPIRING":
        return "Analyst: renew the source session or request a new approved window."
    if status == "THROTTLED":
        return "Analyst: wait for quota recovery and retry."
    return "Administrator: compare the operation in COVERAGE.csv with IAM, SCP, boundary, session, explicit deny, service activation and endpoint availability."


def check(a):
    import time

    p, _ = bundle(a.bundle, expired=True)
    name = role(p)
    expiry = None
    for n in range(getattr(a, "attempts", 1)):
        if n:
            time.sleep(5 * n)
        try:
            require(datetime.fromisoformat(p["expires"]) > now(), "Plan expired")
            session = identity(a.profile or name, p["account"], p["regions"][0], name)
            expiry = getattr(session.get_credentials(), "_expiry_time", None)
            rows = [
                dict(operation="sts.get_caller_identity", target=name, status="READ_OK")
            ]
            rows += probe(p, session, a.read_byte)
            if min(
                datetime.fromisoformat(p["expires"]),
                expiry or datetime.max.replace(tzinfo=UTC),
            ) < now() + timedelta(minutes=15):
                rows.append(
                    dict(operation="expiry", target=name, status="CREDENTIAL EXPIRING")
                )
            for r in p["regions"]:
                for source in set(DISCOVERY) & set(p["sources"]):
                    rows.append(
                        dict(
                            operation=source + ".destination",
                            target=r,
                            status="NOT_TESTED:reconcile discovered groups",
                        )
                    )
            if a.profile and a.profile != name:
                rows.append(
                    dict(
                        operation="generated profile",
                        target=name,
                        status="NOT_TESTED:alternate profile",
                    )
                )
        except (BotoCoreError, ClientError, OSError, ValueError) as exc:
            reason = "WrongIdentity" if isinstance(exc, ValueError) else code(exc)
            rows = [
                dict(
                    operation="authentication or unfinished probe",
                    target=name,
                    status="ERROR:" + reason,
                )
            ]
        if not any(x["status"].startswith("ERROR") for x in rows):
            break
    for x in rows:
        x["result"] = classify(x["status"])
        x["action"] = recommendation(x["operation"], x["result"])
    bad = [x for x in rows if x["result"] != "VERIFIED"]
    good = any(
        x["result"] == "VERIFIED"
        and x["operation"].split(".")[-1]
        in (
            "lookup_events",
            "get_findings",
            "get_resource_config_history",
            "filter_log_events",
            "get_object",
        )
        for x in rows
    )
    overall = (
        "NOT READY"
        if any(x["result"] == "AUTHENTICATION FAILED" for x in bad)
        else "PARTIALLY READY"
        if bad and good
        else "READY"
        if good
        else "VERIFICATION INCOMPLETE"
    )
    report = dict(
        case=p.get("case_id", p["token"]),
        scope_sha256=digest(p),
        role=arn(p),
        observed=stamp(now()),
        expires=p["expires"],
        sts_expiry=stamp(expiry) if expiry else None,
        overall=overall,
        checks=rows,
    )
    output = f"{report['case']}  {arn(p)}  {overall}  cutoff {p['expires']}\nSampled access only. Continue only with approved verified reads.\n"
    output += "\n".join(
        "  ".join([x["operation"], x["target"], x["result"], x["action"]]) for x in rows
    )
    write(a.out, report)
    write(Path(str(a.out) + ".txt"), output)
    activity(a.bundle, p, "check", results=rows, overall=overall)
    print(output)
    return 0 if overall == "READY" else 2


def lifecycle(a):
    if a.mode == "prerequisites":
        import shutil

        print(
            "Boto3", boto3.__version__, "AWSIR", shutil.which("awsir") or "not on PATH"
        )
        return
    p, cf = bundle(
        a.bundle, expired=a.mode in ("cleanup", "recover", "status", "diagnose")
    )
    root = a.bundle
    if a.mode in ("status", "diagnose"):
        print(
            "Local scope",
            dump(p),
            "Remaining",
            datetime.fromisoformat(p["expires"]) - now(),
            "Review hash",
            digest([p, cf]),
        )
        for f in ("stack.json", "retired.json"):
            print(f, load(root / f) if (root / f).exists() else "not recorded")
        events = (
            [json.loads(x) for x in (root / "activity.jsonl").read_text().splitlines()]
            if (root / "activity.jsonl").exists()
            else []
        )
        print(
            dump(
                next(
                    (e for e in reversed(events) if e["action"] == "check"),
                    "NOT TESTED",
                )
            )
        )
    elif a.mode == "handoff":
        a.out.mkdir(mode=0o700, parents=True)
        write(a.out / "scope.json", p)
        write(a.out / "reader.cfn.json", cf)
        emit_jobs(a.out, p)
        if (root / "activity.jsonl").exists():
            events = [
                json.loads(line)
                for line in (root / "activity.jsonl").read_text().splitlines()
            ]
            last = next(
                (
                    e
                    for e in reversed(events)
                    if e.get("action") == "check" and e.get("scope") == digest(p)
                ),
                None,
            )
            if last:
                write(a.out / "previous-check.json", last)
        write(
            a.out / "START.txt",
            "Review scope and COMMANDS.txt. Install AWSIR 0.1.0a1. Add profile.txt to your approved AWS config. Refresh source SSO if applicable. Run awsir-assistant check --bundle . --out readiness.json before collecting. No readiness until verified locally. Use diagnose for gaps.",
        )
        activity(root, p, "handoff")
    elif a.mode in ("connect", "renew"):
        session = identity(role(p), p["account"], p["regions"][0], role(p))
        print(
            "Reader session expiry",
            getattr(session.get_credentials(), "_expiry_time", "unknown"),
            "AWSIR refreshes from the same profile. Review COMMANDS.txt.",
        )
    else:
        require(a.confirm == digest([p, cf]), "Confirm scope and template digest")
        session = identity(a.profile, p["account"], p["regions"][0])
        client = session.client(
            "cloudformation", region_name=p["regions"][0], config=CFG
        )
        if a.mode == "recover":
            inspect_stack(client, p, cf, a.stack_id)
            write(
                root / "stack.json",
                dict(
                    stack=a.stack_id,
                    account=p["account"],
                    region=p["regions"][0],
                    expires=p["expires"],
                ),
            )
            activity(root, p, "recovered", stack=a.stack_id)
        else:
            require(
                (root / "stack.json").exists(), "Use recover with original stack ARN"
            )
            try:
                retire(
                    client,
                    session.client("iam", config=CFG),
                    p,
                    cf,
                    load(root / "stack.json")["stack"],
                    root,
                )
            except Exception:
                activity(root, p, "cleanup incomplete")
                raise


def batch(a):
    cases = load(a.accounts)
    require(
        isinstance(cases, list) and cases, "Use a non-empty array of account options"
    )
    require(len({case["account"] for case in cases}) == len(cases), "Duplicate account")
    commands = []
    for case in cases:
        require(
            set(case)
            <= set(
                "account region trust operator hours source group s3 resource-type case-id name analyst start end evidence preset".split()
            ),
            "Unknown batch field",
        )
        require(
            re.fullmatch("[0-9]{12}", case["account"])
            and (case.get("source") or case.get("preset")),
            "Specify a scope for each account",
        )
        args = ["plan", "--out", str(a.out / case["account"])]
        for k, v in case.items():
            for value in v if isinstance(v, list) else [v]:
                args.append("--" + k + "=" + str(value))
        commands.append(parser().parse_args(args))
    for opt in commands:
        plan(opt)
    print("Review each account and approve each install independently.")


def guided():
    modes = "prerequisites inventory plan install check handoff connect status renew diagnose recover cleanup".split()
    for i, x in enumerate(modes, 1):
        print(i, x)
    mode = modes[int(input("Choose action number: ")) - 1]
    args = [mode]

    def ask(flag, prompt):
        answer = input(prompt + ": ").strip()
        if answer:
            args.extend(["--" + flag, answer])

    if mode in ("inventory", "plan"):
        ask("account", "Account ID")
        for r in input("Regions separated by spaces: ").split():
            args.extend(["--region", r])
    if mode == "plan":
        for k, msg in (
            ("case-id", "Case ID"),
            ("name", "Investigation"),
            ("analyst", "Analyst"),
            ("trust", "Existing analyst IAM role ARN"),
            ("operator", "Source profile"),
            ("hours", "Access hours"),
            ("start", "Incident start UTC"),
            ("end", "End UTC"),
            ("targets", "Optional approved targets JSON"),
        ):
            ask(k, msg)
        args.extend(
            [
                "--preset",
                input("audit, network, storage, security or all [audit]: ") or "audit",
            ]
        )
    if mode not in ("inventory", "plan", "prerequisites"):
        ask("bundle", "Case directory")
    if mode in ("inventory", "plan", "check", "handoff"):
        ask("out", "New output path")
    if mode in ("inventory", "install", "cleanup", "recover"):
        ask("profile", "Approved administrator profile")
    if mode in ("install", "cleanup", "recover"):
        ask("confirm", "Reviewed SHA-256")
    if mode == "recover":
        ask("stack-id", "Original stack ARN")
    return args


def parser():
    ap = argparse.ArgumentParser(
        description="AWSIR Access Assistant | dedicated temporary evidence reader",
        allow_abbrev=False,
    )
    ap.add_argument("--version", action="version", version=VERSION)
    cmds = ap.add_subparsers(required=True)

    def command(name, fn, description):
        q = cmds.add_parser(
            name, help=description, description=description, allow_abbrev=False
        )
        q.set_defaults(fn=fn)
        return q

    def location(q):
        q.add_argument("--account", required=True)
        q.add_argument(
            "--region",
            action="append",
            required=True,
            help="Approved Region. Repeat for more. First hosts the stack.",
        )

    def profile(q):
        q.add_argument(
            "--profile",
            required=True,
            help="Administrator profile or '-' for current session",
        )

    def output(q, label):
        q.add_argument("--out", type=Path, required=True, help="New " + label)

    q = command(
        "inventory", inventory, "Read regional trail and CloudWatch group metadata only"
    )
    location(q)
    profile(q)
    output(q, "JSON file")
    q = command(
        "plan",
        plan,
        "Offline. Generate reader template, operator handoff and AWSIR jobs",
    )
    location(q)
    q.add_argument(
        "--trust", required=True, help="Exact existing IAM role ARN for the analyst"
    )
    q.add_argument(
        "--operator", default="IR-Operator", help="Existing analyst source profile name"
    )
    q.add_argument(
        "--hours",
        type=int,
        default=24,
        help="Access lifetime from planning, 1-168 hours",
    )
    q.add_argument(
        "--source",
        choices=list(READ) + ["logs"],
        action="append",
        help="Repeat to restrict regional APIs. Default all regional APIs. Use logs alone for destinations only.",
    )
    q.add_argument("--case-id")
    q.add_argument("--name", default="Incident response")
    q.add_argument("--analyst")
    q.add_argument("--start")
    q.add_argument("--end")
    q.add_argument("--evidence", default="evidence")
    q.add_argument("--preset", choices=PRESETS)
    q.add_argument(
        "--targets",
        type=Path,
        help="Reviewed JSON with account, groups and s3 for bulk authorization",
    )
    q.add_argument(
        "--group",
        action="append",
        default=[],
        metavar="REGION=NAME",
        help="Exact CloudWatch group. Repeatable.",
    )
    q.add_argument(
        "--s3",
        action="append",
        default=[],
        metavar="REGION=s3://BUCKET/PREFIX/[,KEY_ARN[,bucket-key][,datakey]]",
        help="Approved log-only prefix. Repeatable. Review potential read costs.",
    )
    q.add_argument(
        "--resource-type",
        action="append",
        default=[],
        help="Config type. Repeatable. Default AWS::EC2::Instance.",
    )
    output(q, "directory")
    q = command(
        "install",
        install,
        "WRITE. Create a new CloudFormation stack with one named role. Never update an existing role.",
    )
    profile(q)
    q.add_argument("--bundle", type=Path, required=True)
    q.add_argument(
        "--confirm",
        required=True,
        help="SHA-256 confirmation printed by plan after scope review",
    )
    q = command(
        "check",
        check,
        "Read as the planned role. Store statuses only. Exit 2 means review required.",
    )
    q.add_argument("--bundle", type=Path, required=True)
    q.add_argument(
        "--profile",
        help="Default generated reader profile. Use '-' for current reader session.",
    )
    q.add_argument(
        "--read-byte",
        action="store_true",
        help="Allow one ranged GET per approved S3 entry. Charges may apply.",
    )
    q.add_argument("--attempts", type=int, choices=range(1, 5), default=1)
    output(q, "JSON file")
    for mode in [
        "cleanup",
        "recover",
        "status",
        "diagnose",
        "connect",
        "renew",
        "handoff",
        "prerequisites",
    ]:
        q = command(mode, lifecycle, mode + " case access")
        q.set_defaults(mode=mode)
        if mode != "prerequisites":
            q.add_argument("--bundle", required=True, type=Path)
        if mode in ("cleanup", "recover"):
            profile(q)
            q.add_argument("--confirm", required=True)
        if mode == "recover":
            q.add_argument("--stack-id", required=True)
        if mode == "handoff":
            output(q, "folder")
    q = command("batch", batch, "Offline plan for an explicit list of member accounts")
    q.add_argument("--accounts", required=True, type=Path)
    output(q, "directory")
    return ap


def main():
    os.umask(0o077)
    try:
        args = parser().parse_args(None if len(sys.argv) > 1 else guided())
        if hasattr(args, "out"):
            require(not args.out.exists(), "Output already exists")
        return args.fn(args) or 0
    except (ValueError, KeyError, TypeError, OSError, AttributeError, IndexError) as e:
        print(
            "Stopped:",
            str(e) if isinstance(e, ValueError) else type(e).__name__,
            file=sys.stderr,
        )
        return 1
    except (ClientError, BotoCoreError) as e:
        print(
            "AWS operation failed:",
            code(e),
            ". For install, inspect the named stack before retrying.",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
