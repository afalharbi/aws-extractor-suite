"""In-memory deployment and STS simulator for the AWSIR audit scenario."""

import json
import secrets
from datetime import timedelta
from unittest.mock import patch

from botocore.client import BaseClient
from botocore.exceptions import ClientError
from botocore.validate import validate_parameters
from awsir import cli
import assistant as a
from run_lab import require, collector, validate_files, fingerprint, population

ACCOUNT = "123456789012"
REGION = "us-east-1"
SOURCE = "arn:aws:iam::111122223333:role/LabOperator"


def invoke(*argv, expected=0):
    options = a.parser().parse_args(list(map(str, argv)))
    rc = options.fn(options) or 0
    require(rc == expected, f"Assistant {argv[0]} returned {rc}, expected {expected}")


class Sandbox:
    def __init__(self, plan, begin):
        self.p = plan
        self.begin = begin
        self.role = a.role(plan)
        self.arn = a.arn(plan)
        self.stack = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/{self.role}/00000000-0000-4000-8000-000000000000"
        self.template = None
        self.blocked = True
        self.status = None
        self.pages = []
        self.sessions = set()
        self.revoked = False
        self.admin = secrets.token_hex(12)
        self.operator = secrets.token_hex(12)

    def service(self, client, op, params):
        service = client.meta.service_model.service_name
        model = client.meta.service_model.operation_model(op)
        if model.input_shape:
            validate_parameters(params, model.input_shape)
        caller = client._request_signer._credentials.get_frozen_credentials().access_key

        def deny(code="AccessDenied"):
            raise ClientError({"Error": {"Code": code, "Message": "lab denial"}}, op)

        if service == "sts" and op == "AssumeRole":
            if self.status != "CREATE_COMPLETE":
                self.revoked = self.status == "DELETE_COMPLETE"
                deny()
            trust = self.props["AssumeRolePolicyDocument"]["Statement"][0]
            if (
                caller != self.operator
                or params["RoleArn"] != self.arn
                or trust["Principal"]["AWS"] != SOURCE
                or params.get("ExternalId")
                != trust["Condition"]["StringEquals"]["sts:ExternalId"]
                or a.now()
                >= a.datetime.fromisoformat(
                    trust["Condition"]["DateLessThan"]["aws:CurrentTime"]
                )
            ):
                deny()
            token = secrets.token_hex(12)
            self.sessions.add(token)
            return {
                "Credentials": {
                    "AccessKeyId": token,
                    "SecretAccessKey": secrets.token_hex(20),
                    "SessionToken": secrets.token_urlsafe(32),
                    "Expiration": a.now() + timedelta(hours=1),
                }
            }
        if service == "sts" and op == "GetCallerIdentity":
            if caller == self.admin:
                return dict(
                    Account=ACCOUNT,
                    Arn=f"arn:aws:iam::{ACCOUNT}:role/LabAdmin",
                    UserId="admin",
                )
            if caller not in self.sessions:
                deny()
            return dict(
                Account=ACCOUNT,
                Arn=f"arn:aws:sts::{ACCOUNT}:assumed-role/{self.role}/lab",
                UserId="reader:lab",
            )
        if service == "cloudtrail" and op == "LookupEvents":
            grant = next(
                s for s in self.policy["Statement"] if s.get("Sid") == "RegionalAPIs"
            )
            if (
                self.status != "CREATE_COMPLETE"
                or self.blocked
                or caller not in self.sessions
                or grant["Effect"] != "Allow"
                or "cloudtrail:LookupEvents" not in grant["Action"]
                or client.meta.region_name
                not in grant["Condition"]["StringEquals"]["aws:RequestedRegion"]
            ):
                deny()
            require(
                params["StartTime"] == self.begin
                and params["EndTime"] == self.begin + timedelta(seconds=2),
                "Incorrect incident time range",
            )
            rows = population()
            pos = int(params.get("NextToken", 0))
            limit = params["MaxResults"]
            self.pages.append((limit, pos))
            result = {
                "Events": [
                    dict(
                        EventId=x["id"],
                        EventTime=self.begin + timedelta(seconds=x["second"]),
                        CloudTrailEvent=json.dumps(x),
                    )
                    for x in rows[pos : pos + limit]
                ]
            }
            if pos + limit < len(rows):
                result["NextToken"] = str(pos + limit)
            return result
        require(caller == self.admin, "Administrative request from analyst")
        if service == "cloudformation":
            if op == "CreateStack":
                require(
                    self.status is None and params["StackName"] == self.role,
                    "Unexpected deployment",
                )
                self.template = json.loads(params["TemplateBody"])
                self.props = self.template["Resources"]["Reader"]["Properties"]
                self.policy = self.props["Policies"][0]["PolicyDocument"]
                require(
                    self.props["RoleName"] == self.role
                    and len(self.template["Resources"]) == 1,
                    "Unexpected resources",
                )
                require(
                    [
                        s["Action"]
                        for s in self.policy["Statement"]
                        if s["Effect"] == "Allow"
                    ]
                    == [["cloudtrail:LookupEvents"]],
                    "Broader grant than approved",
                )
                self.tags = params["Tags"]
                self.status = "CREATE_COMPLETE"
                return {"StackId": self.stack}
            require(params["StackName"] == self.stack, "Unexpected stack identifier")
            if op == "DescribeStacks":
                return {
                    "Stacks": [
                        dict(
                            StackId=self.stack,
                            StackName=self.role,
                            StackStatus=self.status,
                            Tags=self.tags,
                        )
                    ]
                }
            if op == "GetTemplate":
                return {"TemplateBody": self.template}
            if op == "ListStackResources":
                return {
                    "StackResourceSummaries": [
                        dict(
                            LogicalResourceId="Reader",
                            PhysicalResourceId=self.role,
                            ResourceType="AWS::IAM::Role",
                        )
                    ]
                }
            if op == "DeleteStack":
                self.status = "DELETE_COMPLETE"
                return {}
        if service == "iam":
            require(params["RoleName"] == self.role, "Unrelated identity")
            if self.status == "DELETE_COMPLETE":
                deny("NoSuchEntity")
            if op == "GetRole":
                return {"Role": {"Arn": self.arn, "Tags": self.props["Tags"]}}
            if op == "GetRolePolicy":
                return {"PolicyDocument": self.policy}
            if op == "ListRolePolicies":
                return {"PolicyNames": ["EvidenceReader"]}
            if op == "ListAttachedRolePolicies":
                return {"AttachedPolicies": []}
            if op == "ListInstanceProfilesForRole":
                return {"InstanceProfiles": []}
        raise AssertionError(f"Unmodelled call {service}.{op}")


def exercise(folder, private, summary):
    summary.update(
        tool="AWSIR", artifact="CloudTrail Event History", collector=cli.__name__
    )
    checks = summary["checks"]
    begin = a.now() - timedelta(hours=2)
    admin = folder / "admin"
    hand = folder / "analyst"
    invoke(
        "plan",
        "--case-id",
        "LAB-AWS",
        "--account",
        ACCOUNT,
        "--region",
        REGION,
        "--trust",
        SOURCE,
        "--preset",
        "audit",
        "--start",
        a.stamp(begin),
        "--end",
        a.stamp(begin + timedelta(seconds=2)),
        "--out",
        admin,
    )
    p, cf = a.bundle(admin)
    cloud = Sandbox(p, begin)
    creds = "".join(
        f"[{profile}]\naws_access_key_id = {ident}\naws_secret_access_key = {secrets.token_hex(20)}\n"
        for profile, ident in [("Admin", cloud.admin), ("IR-Operator", cloud.operator)]
    )
    (private / "credentials").write_text(creds)
    approval = ["--bundle", admin, "--profile", "Admin", "--confirm", a.digest([p, cf])]

    def transport(client, operation_name, api_params):
        return cloud.service(client, operation_name, api_params)

    with patch.object(BaseClient, "_make_api_call", transport):
        invoke("install", *approval)
        invoke("install", *approval)
        checks.append("single scoped CloudFormation reader and idempotent install")
        invoke("handoff", "--bundle", admin, "--out", hand)
        (private / "config").write_text((hand / "profile.txt").read_text())
        collector(
            cli.app, "auth", "validate", "--profile", a.role(p), "--region", REGION
        )
        require(cloud.sessions, "Profile failed to resolve through STS")
        checks.append(
            "real boto3 profile resolution against simulated STS with external ID"
        )
        invoke("check", "--bundle", hand, "--out", folder / "denied.json", expected=2)
        denied = a.load(folder / "denied.json")
        require(
            denied["overall"] != "READY"
            and any(x["result"] == "ACCESS DENIED" for x in denied["checks"]),
            "Denial not recognized",
        )
        checks.append("explicit denial despite IAM allow")
        cloud.blocked = False
        invoke("check", "--bundle", hand, "--out", folder / "ready.json")
        require(
            a.load(folder / "ready.json")["overall"] == "READY",
            "Permission check failed",
        )
        require(
            "Synthetic activity" not in (folder / "ready.json").read_text(),
            "Leaked sample in verification",
        )
        config = hand / "job-01-audit.json"
        collector(cli.app, "preflight", "--config", config)
        checks.append("analyst verify and actual collector preflight")
        collector(cli.app, "collect", "--config", config)
        require((50, 50) in cloud.pages, "No second acquisition page")
        case = folder / "evidence" / a.load(config)["case_id"]
        count = validate_files(
            cli.app, case, population(), lambda x: json.loads(x["CloudTrailEvent"])
        )
        summary.update(records=count, expected=51)
        checks.append(
            "exact paginated acquisition, duplicates, exclusive end and tamper detection"
        )
        before = fingerprint(case)
        invoke("cleanup", *approval)
        invoke("cleanup", *approval)
        invoke("check", "--bundle", hand, "--out", folder / "retired.json", expected=2)
        require(
            cloud.revoked
            and cloud.status == "DELETE_COMPLETE"
            and a.load(folder / "retired.json")["overall"] != "READY",
            "New assumption not denied",
        )
        require(before == fingerprint(case), "Evidence changed during cleanup")
        checks.append(
            "repeated cleanup, denied new role assumption and preserved evidence"
        )
