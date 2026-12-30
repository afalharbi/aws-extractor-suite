"""Offline tests. Set PYTHONPATH to the AWSIR src folder to include integration."""

import io
from pathlib import Path
from unittest.mock import Mock

import botocore.session
import pytest
from botocore.validate import validate_parameters

import assistant as a

ACCOUNT = "123456789012"
REG = "eu-north-1"
ROLE = "arn:aws:iam::111122223333:role/team/DFIR"
S3 = REG + "=s3://example-evidence/AWSLogs/" + ACCOUNT + "/CloudTrail/" + REG + "/"
KEY = "arn:aws:kms:eu-north-1:123456789012:key/01234567-89ab-cdef-0123-0123456789ab"
EXAMPLE = Path(__file__).with_name("targets.example.json")


def generate(tmp_path, *args):
    out = tmp_path / "bundle"
    opts = a.parser().parse_args(
        [
            "plan",
            "--account",
            ACCOUNT,
            "--trust",
            ROLE,
            "--region",
            REG,
            "--out",
            str(out),
            *args,
        ]
    )
    opts.fn(opts)
    return a.bundle(out)


def grants(cf):
    props = cf["Resources"]["Reader"]["Properties"]
    return {x["Sid"]: x for x in props["Policies"][0]["PolicyDocument"]["Statement"]}


def test_audit_only(tmp_path, monkeypatch):
    monkeypatch.setenv("AWS_PROFILE", "does-not-exist")
    monkeypatch.setattr(a.boto3, "Session", Mock(side_effect=AssertionError("Online")))
    p, cf = generate(tmp_path, "--source", "audit")
    props = cf["Resources"]["Reader"]["Properties"]
    trust = props["AssumeRolePolicyDocument"]["Statement"][0]
    assert trust["Principal"] == {"AWS": ROLE}
    assert trust["Condition"]["StringEquals"]["sts:ExternalId"] == p["external"]
    assert trust["Condition"]["DateLessThan"]["aws:CurrentTime"] == p["expires"]
    g = grants(cf)
    assert g["EndOfAccess"]["Effect"] == "Deny"
    assert (
        g["EndOfAccess"]["Condition"]["DateGreaterThanEquals"]["aws:CurrentTime"]
        == p["expires"]
    )
    assert set(g) == {"EndOfAccess", "RegionalAPIs"}
    assert g["RegionalAPIs"]["Action"] == ["cloudtrail:LookupEvents"]
    assert g["RegionalAPIs"]["Condition"]["StringEquals"]["aws:RequestedRegion"] == [
        REG
    ]
    assert a.arn(p) in (tmp_path / "bundle/profile.txt").read_text()
    assert "aws_access_key" not in (tmp_path / "bundle/profile.txt").read_text()


@pytest.mark.parametrize(
    "args",
    [
        ["--trust", "arn:aws:iam::111122223333:root"],
        ["--trust", "arn:aws:iam::111122223333:role/*"],
        ["--trust", "arn:aws:sts::111122223333:assumed-role/a/b"],
        ["--s3", REG + "=s3://example-evidence/"],
        ["--s3", REG + "=s3://example-evidence/logs/*/"],
        ["--s3", REG + "=s3://example-evidence/AWSLogs/"],
        ["--s3", S3.replace(ACCOUNT, "999999999999")],
        ["--s3", S3 + "year/"],
        ["--s3", S3 + ",*"],
        ["--group", REG + "=/aws/*"],
        ["--group", "us-east-1=/aws/xx"],
        ["--operator", "profile\ncredential_process=anything"],
        ["--hours", "169"],
        ["--hours", "0"],
        ["--source", "logs"],
        ["--region", "cn-north-1"],
    ],
)
def test_rejections(tmp_path, args):
    with pytest.raises(ValueError):
        generate(tmp_path, *args)


def test_kms(tmp_path):
    _, cf = generate(
        tmp_path, "--source", "logs", "--s3", S3 + "," + KEY + ",bucket-key,datakey"
    )
    g = grants(cf)
    assert "RegionalAPIs" not in g
    assert g["S3Key0"]["Resource"] == KEY
    assert g["S3Key0"]["Action"] == ["kms:Decrypt", "kms:GenerateDataKey"]
    assert (
        g["S3Key0"]["Condition"]["StringEquals"]["kms:ViaService"]
        == "s3.eu-north-1.amazonaws.com"
    )
    assert g["S3Key0"]["Condition"]["StringLike"][
        "kms:EncryptionContext:aws:s3:arn"
    ] == [g["ReadLogObjects"]["Resource"][0], "arn:aws:s3:::example-evidence"]
    assert g["ListPath0"]["Condition"]["StringLike"]["s3:prefix"] == [
        "AWSLogs/123456789012/CloudTrail/eu-north-1/*"
    ]


def test_org(tmp_path):
    p, cf = generate(
        tmp_path, "--s3", S3.replace("AWSLogs/", "AWSLogs/o-abcdefghij/") + "," + KEY
    )
    assert grants(cf)["S3Key0"]["Action"] == ["kms:Decrypt"]
    assert list(a.jobs(p))[-1]["source"] == ["archive"]


def test_limit(tmp_path):
    p, _ = generate(tmp_path)
    p["groups"] = [REG + "=/" + str(i) + "a" * 490 for i in range(26)]
    with pytest.raises(ValueError, match="size"):
        a.template(p)


def test_wrong_identity(monkeypatch):
    session = Mock()
    session._session.full_config = {"profiles": {}}
    monkeypatch.setattr(a.boto3, "Session", Mock(return_value=session))
    for who in [
        {"Account": ACCOUNT, "Arn": "arn:aws:iam::" + ACCOUNT + ":root"},
        {"Account": ACCOUNT, "Arn": ROLE},
        {"Account": "000000000000", "Arn": ROLE},
    ]:
        session.client.return_value.get_caller_identity.return_value = who
        with pytest.raises(ValueError):
            a.identity("test", ACCOUNT, REG, "reader")


def test_install_guard(tmp_path, monkeypatch):
    p, cf = generate(tmp_path)
    out = tmp_path / "bundle"
    args = a.parser().parse_args(
        ["install", "--bundle", str(out), "--confirm", "invalid", "--profile", "admin"]
    )
    identity = Mock()
    monkeypatch.setattr(a, "identity", identity)
    with pytest.raises(ValueError):
        a.install(args)
    identity.assert_not_called()
    args.confirm = a.digest([p, cf])
    client = identity.return_value.client.return_value
    client.create_stack.return_value = {"StackId": "test-stack"}
    a.install(args)
    params = client.create_stack.call_args.kwargs
    validate_parameters(
        params,
        botocore.session.Session()
        .get_service_model("cloudformation")
        .operation_model("CreateStack")
        .input_shape,
    )
    assert set(cf["Resources"]) == {"Reader"} and params["TemplateBody"] == a.compact(
        cf
    )
    assert params["Capabilities"] == ["CAPABILITY_NAMED_IAM"]
    assert a.load(out / "stack.json")["stack"] == "test-stack"
    (out / "reader.cfn.json").write_text("{}")
    with pytest.raises(ValueError):
        a.install(args)
    client.create_stack.assert_called_once()


def test_expired(tmp_path):
    p, _ = generate(tmp_path)
    p["expires"] = "2020-01-01T00:00:00Z"
    with pytest.raises(ValueError):
        a.template(p)


def test_probes(tmp_path):
    p, cf = generate(tmp_path, "--targets", str(EXAMPLE))
    session = botocore.session.Session()
    actions = set()

    class Fake:
        def client(self, svc, **kw):
            model = session.get_service_model(svc)

            class Client:
                def __getattr__(self, op):
                    def call(**params):
                        name = "".join(s.title() for s in op.split("_"))
                        if name == "DescribeDbInstances":
                            name = "DescribeDBInstances"
                        validate_parameters(
                            params, model.operation_model(name).input_shape
                        )
                        actions.add(
                            svc + ":" + {"ListObjectsV2": "ListBucket"}.get(name, name)
                        )
                        if op == "get_object":
                            assert params["Range"] == "bytes=0-0"
                            return {"Body": io.BytesIO(b"x")}
                        if op == "list_objects_v2":
                            return {
                                "Contents": [
                                    {
                                        "Key": params["Prefix"] + "abc.json.gz",
                                        "Size": 50,
                                        "StorageClass": "STANDARD",
                                        "ETag": "abc",
                                    }
                                ]
                            }
                        return {
                            "trailList": [
                                {
                                    "HomeRegion": REG,
                                    "TrailARN": "arn:aws:cloudtrail:eu-north-1:123456789012:trail/test",
                                }
                            ],
                            "DetectorIds": ["d" * 32],
                            "FindingIds": ["a" * 32],
                            "resourceIdentifiers": [{"resourceId": "i-abc"}],
                            "clusters": ["abc"],
                            "events": [{"message": "sensitive fixture"}],
                            "ResponseMetadata": {"RequestId": "request"},
                        }

                    return call

            return Client()

    rows = a.probe(p, Fake(), True)
    assert not any(x["status"].startswith("ERROR") for x in rows), rows
    assert actions == set(grants(cf)["RegionalAPIs"]["Action"]) | {
        "logs:FilterLogEvents",
        "s3:ListBucket",
        "s3:GetObject",
    }
    assert "sensitive fixture" not in a.dump(rows)
    assert len([x for x in rows if x["operation"] == "s3.get_object"]) == 3


def test_no_implicit_get(tmp_path):
    p, _ = generate(tmp_path, "--source", "logs", "--s3", S3)
    session = Mock()
    session.client.return_value.list_objects_v2.return_value = {
        "Contents": [
            {
                "Key": S3.split("example-evidence/")[1] + "x.json.gz",
                "Size": 200,
                "StorageClass": "STANDARD",
            }
        ]
    }
    rows = a.probe(p, session)
    session.client.return_value.get_object.assert_not_called()
    assert rows[-1]["status"].startswith("NOT_TESTED")


def test_denial(tmp_path):
    p, _ = generate(tmp_path, "--source", "audit")
    session = Mock()
    session.client.return_value.lookup_events.side_effect = a.ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "private message"}},
        "LookupEvents",
    )
    rows = a.probe(p, session)
    assert rows[0][
        "status"
    ] == "ERROR:AccessDenied" and "private message" not in a.dump(rows)


def test_real_collector_configs(tmp_path):
    planning = pytest.importorskip("awsir.planning")
    p, cf = generate(tmp_path, "--targets", str(EXAMPLE), "--region", "us-east-1")
    kinds = set()
    for f in (tmp_path / "bundle").glob("job-*.json"):
        cfg = planning.Scope.model_validate(planning.yaml.safe_load(f.read_text()))
        cfg.resolve(None)
        assert cfg.profile == a.role(p)
        assert not cfg.role_arn
        if cfg.s3_prefix:
            assert len(cfg.region) == len(cfg.source) == 1
        kinds.update(cfg.source)
    assert kinds == set(a.BASE + a.DISCOVERY) | {"logs", "archive", "digest"}
    assert all("us-east-1" not in x for x in grants(cf)["ApprovedGroups"]["Resource"])
    mapped = planning.yaml.safe_load(
        Path(planning.__file__).with_name("permissions.yaml").read_text()
    )
    assert set(mapped) == kinds
    assert {x for xs in mapped.values() for x in xs} <= set(
        grants(cf)["RegionalAPIs"]["Action"]
    ) | {"logs:FilterLogEvents", "s3:ListBucket", "s3:GetObject"}
