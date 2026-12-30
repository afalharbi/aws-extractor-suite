import io
import hashlib
import os
from pathlib import Path
from unittest.mock import Mock
import pytest
from typer.testing import CliRunner
from test_assistant import generate, REG, ACCOUNT, KEY, S3, EXAMPLE
import assistant as a


def stack(p, cf):
    key = f"arn:aws:cloudformation:{REG}:{ACCOUNT}:stack/{a.role(p)}/00000000-0000-4000-8000-000000000000"
    c, iam = Mock(), Mock()
    tags = [dict(Key="AWSIRPlan", Value=a.digest(p))]
    info = dict(
        StackId=key, StackName=a.role(p), StackStatus="CREATE_COMPLETE", Tags=tags
    )
    c.describe_stacks.return_value = {"Stacks": [info]}
    c.get_template.return_value = {"TemplateBody": a.compact(cf)}
    c.list_stack_resources.return_value = {
        "StackResourceSummaries": [
            dict(
                LogicalResourceId="Reader",
                ResourceType="AWS::IAM::Role",
                PhysicalResourceId=a.role(p),
            )
        ]
    }
    obj = dict(Arn=a.arn(p), Tags=tags)
    gone = a.ClientError(
        {"Error": {"Code": "NoSuchEntity", "Message": "private"}}, "GetRole"
    )
    iam.get_role.side_effect = [{"Role": obj}, gone, gone]
    iam.list_role_policies.return_value = {"PolicyNames": ["EvidenceReader"]}
    iam.list_instance_profiles_for_role.return_value = {"InstanceProfiles": []}
    iam.list_attached_role_policies.return_value = {"AttachedPolicies": []}
    iam.get_role_policy.return_value = {
        "PolicyDocument": cf["Resources"]["Reader"]["Properties"]["Policies"][0][
            "PolicyDocument"
        ]
    }
    return c, iam, key, info


def test_expired_cleanup_and_recovery(tmp_path, monkeypatch):
    p, cf = generate(tmp_path)
    c, iam, key, info = stack(p, cf)
    future = a.now() + a.timedelta(days=10)
    monkeypatch.setattr(a, "now", lambda: future)
    session = Mock()
    session.client.side_effect = lambda service, **kwargs: (
        iam if service == "iam" else c
    )
    monkeypatch.setattr(a, "identity", lambda *args: session)
    root = tmp_path / "bundle"
    opts = ["--profile", "admin", "--bundle", str(root), "--confirm", a.digest([p, cf])]
    with pytest.raises(ValueError):
        a.lifecycle(a.parser().parse_args(["cleanup", *opts]))
    a.lifecycle(a.parser().parse_args(["recover", *opts, "--stack-id", key]))
    a.lifecycle(a.parser().parse_args(["cleanup", *opts]))
    info["StackStatus"] = "DELETE_COMPLETE"
    a.lifecycle(a.parser().parse_args(["cleanup", *opts]))
    c.delete_stack.assert_called_once_with(StackName=key)
    assert a.load(root / "retired.json")["stack"] == key


@pytest.mark.parametrize("drift", ["stack", "extra", "role", "template", "partial"])
def test_protect_resources(tmp_path, drift):
    p, cf = generate(tmp_path)
    c, iam, key, info = stack(p, cf)
    if drift == "stack":
        info["Tags"] = []
    if drift == "extra":
        c.list_stack_resources.return_value["NextToken"] = "extra"
    if drift == "template":
        c.get_template.return_value = {"TemplateBody": "{}"}
    if drift == "role":
        iam.list_role_policies.return_value = {"PolicyNames": ["other"]}
    if drift == "partial":
        c.delete_stack.side_effect = TimeoutError
    with pytest.raises((ValueError, TimeoutError)):
        a.retire(c, iam, p, cf, key, tmp_path / "bundle")
    if drift != "partial":
        c.delete_stack.assert_not_called()
    assert not (tmp_path / "bundle/retired.json").exists()


def test_awsir_preflight(tmp_path, monkeypatch):
    import awsir.cli as cli
    import awsir.auth as auth

    p, cf = generate(
        tmp_path,
        "--targets",
        str(EXAMPLE),
        "--case-id",
        "IR-10",
        "--start",
        "2025-01-01T00:00:00Z",
        "--end",
        "2025-01-02T00:00:00Z",
    )
    hand = tmp_path / "handoff"
    a.lifecycle(
        a.parser().parse_args(
            ["handoff", "--bundle", str(tmp_path / "bundle"), "--out", str(hand)]
        )
    )
    monkeypatch.delenv("SSLKEYLOGFILE", raising=False)
    orig = auth.boto3.Session
    session = Mock()
    session.region_name = REG
    session._session.full_config = {"profiles": {}}
    session.get_available_regions.return_value = [REG]
    client = session.client.return_value
    client.get_caller_identity.return_value = dict(
        Account=ACCOUNT,
        Arn=f"arn:aws:sts::{ACCOUNT}:assumed-role/{a.role(p)}/lab",
        UserId="local",
    )
    for op, field in [
        ("list_clusters", "clusters"),
        ("describe_db_instances", "DBInstances"),
        ("describe_flow_logs", "FlowLogs"),
        ("list_resolver_query_log_configs", "ResolverQueryLogConfigs"),
    ]:
        getattr(client, op).return_value = {field: []}
    mock = Mock(return_value=session)
    monkeypatch.setattr(auth.boto3, "Session", mock)
    for args in [["auth", "validate", "--profile", a.role(p), "--region", REG]] + [
        ["preflight", "--config", str(f)] for f in hand.glob("job-*.json")
    ]:
        result = CliRunner().invoke(cli.app, args)
        assert result.exit_code == 0 and "Usage:" not in result.output, (
            result.exception,
            result.output,
        )
        assert mock.call_args.kwargs.get("profile_name") == a.role(p)
    client.assume_role.assert_not_called()
    assert mock.call_count == 1 + len(list(a.jobs(p)))
    # Resolve a real boto3 profile chain offline through a fake STS transport.
    monkeypatch.setattr(auth.boto3, "Session", orig)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(hand / "profile.txt"))
    creds = tmp_path / "mock-credentials"
    creds.write_text(
        "[IR-Operator]\naws_access_key_id = test\naws_secret_access_key = test\n"
    )
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(creds))
    assert orig(profile_name=a.role(p)).get_credentials().method == "assume-role"


@pytest.mark.parametrize(
    "reason,expected",
    [
        ("AccessDenied", "ACCESS DENIED"),
        ("ExpiredToken", "AUTHENTICATION FAILED"),
        ("ThrottlingException", "THROTTLED"),
        ("EndpointConnectionError", "MANUAL ACTION REQUIRED"),
    ],
)
def test_reports(tmp_path, monkeypatch, reason, expected):
    p, _ = generate(tmp_path, "--preset", "audit", "--region", "us-east-1")
    session = Mock()
    session.get_credentials.return_value = None
    monkeypatch.setattr(a, "identity", lambda *args: session)
    session.client.return_value.lookup_events.side_effect = a.ClientError(
        {"Error": dict(Code=reason, Message="SECRET BODY")}, "lookup"
    )
    out = tmp_path / "results.json"
    assert (
        a.check(
            a.parser().parse_args(
                ["check", "--bundle", str(tmp_path / "bundle"), "--out", str(out)]
            )
        )
        == 2
    )
    assert expected in out.read_text() and "SECRET BODY" not in out.read_text()
    assert session.client.call_count == 2


def test_sample_key(tmp_path):
    p, _ = generate(tmp_path, "--source", "logs", "--s3", S3 + "," + KEY)
    session = Mock()
    c = session.client.return_value
    c.list_objects_v2.side_effect = lambda **kw: dict(
        Contents=[
            dict(
                Key=kw["Prefix"] + "x.json.gz",
                ETag="etag",
                StorageClass="STANDARD",
                Size=1,
            )
        ]
    )
    c.get_object.return_value = dict(Body=io.BytesIO(b"x"), SSEKMSKeyId=KEY)
    assert a.probe(p, session, True)[-1]["status"] == "READ_OK"
    c.get_object.return_value = dict(Body=io.BytesIO(b"x"))
    assert a.probe(p, session, True)[-1]["status"].startswith("NOT_TESTED")


def test_collector_drift():
    lock = a.load(Path(__file__).with_name("collector.lock"))
    base = Path(
        os.getenv(
            "AWSIR_SOURCE", Path(__file__).resolve().parents[1] / "Collector"
        )
    )
    assert lock["files"] == {
        f.relative_to(base).as_posix(): hashlib.sha256(
            f.read_bytes().replace(b"\r\n", b"\n")
        ).hexdigest()
        for pat in lock["patterns"]
        for f in base.glob(pat)
        if f.is_file()
    }, "Unreviewed AWSIR changes"


def test_batch_and_handoff(tmp_path):
    path = Path(__file__).with_name("accounts.example.json")
    args = a.parser().parse_args(
        ["batch", "--accounts", str(path), "--out", str(tmp_path / "new")]
    )
    a.batch(args)
    for row in a.load(path):
        folder = tmp_path / "new" / row["account"]
        p, _ = a.bundle(folder)
        assert p["account"] == row["account"]
        (folder / "COMMANDS.txt").write_text("untrusted")
        target = tmp_path / row["account"]
        a.lifecycle(
            a.parser().parse_args(
                ["handoff", "--bundle", str(folder), "--out", str(target)]
            )
        )
        assert "untrusted" not in (target / "COMMANDS.txt").read_text()


def test_propagation_and_expiration(tmp_path, monkeypatch):
    import time

    p, _ = generate(tmp_path, "--preset", "audit")
    session = Mock()
    session.get_credentials.return_value = None
    session.client.return_value.lookup_events.return_value = {
        "Events": [{"message": "SECRET"}]
    }
    identity = Mock(
        side_effect=[
            a.ClientError({"Error": {"Code": "AccessDenied"}}, "AssumeRole"),
            session,
        ]
    )
    monkeypatch.setattr(a, "identity", identity)
    monkeypatch.setattr(time, "sleep", lambda *_: None)
    args = a.parser().parse_args(
        [
            "check",
            "--bundle",
            str(tmp_path / "bundle"),
            "--out",
            str(tmp_path / "out"),
            "--attempts",
            "2",
        ]
    )
    assert a.check(args) == 0 and identity.call_count == 2
    assert "SECRET" not in args.out.read_text()
    future = a.now() + a.timedelta(days=14)
    monkeypatch.setattr(a, "now", lambda: future)
    args.out = tmp_path / "new"
    assert a.check(args) == 2 and identity.call_count == 2
