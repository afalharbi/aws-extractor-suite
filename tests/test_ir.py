import json
import socket
import gzip
import io
import shutil
from pathlib import Path
from datetime import datetime, UTC, timedelta
from collections import Counter
import boto3
import pytest
from botocore.stub import Stubber
from botocore.exceptions import ClientError
from typer.testing import CliRunner
from awsir import cli
from awsir.auth import pages
from awsir.planning import Scope

T = datetime.now(UTC).replace(microsecond=0) - timedelta(hours=2)
acct = "123456789012"
R = "us-east-1"


class Fake:
    region = R
    who = operator = dict(
        Account=acct, Arn="arn:aws:iam::123456789012:user/test", UserId="test"
    )

    def __init__(self):
        self.calls = []
        self.responses = []

    def call(self, s, r, op, **kw):
        self.calls.append((r, op, kw))
        result = self.responses.pop(0)
        if isinstance(result, Exception):
            raise result
        return result


@pytest.fixture(autouse=True)
def fake(monkeypatch, tmp_path):
    for key in list(__import__("os").environ):
        if key.startswith("AWS_"):
            monkeypatch.delenv(key)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "none"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "none"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setattr(socket.socket, "connect", lambda *a: pytest.fail("network"))
    f = Fake()
    monkeypatch.setattr(cli, "connect", lambda c: f)
    return f


def cmd(*args, code=0):
    res = CliRunner().invoke(cli.app, list(map(str, args)) + ["--json"])
    assert res.exit_code == code, (res.output[:500], res.exception)
    return res


def collect(tmp, *args, code=0):
    cmd(
        "collect",
        "--case",
        "case",
        "--output",
        tmp,
        "--start",
        T.isoformat(),
        "--end",
        (T + timedelta(hours=1)).isoformat(),
        *args,
        code=code,
    )
    return tmp / "case"


def event(i):
    return dict(
        EventId=str(i % 5),
        EventTime=T,
        CloudTrailEvent=json.dumps({"i": i, "x": ["ع"]}, ensure_ascii=False),
    )


def test_population(tmp_path, fake):
    rows = [event(i) for i in range(12050)]
    fake.responses = [dict(Events=[], NextToken="empty")] + [
        dict(
            Events=rows[i : i + 50],
            **({"NextToken": str(i)} if i + 50 < len(rows) else {}),
        )
        for i in range(0, len(rows), 50)
    ]
    root = collect(tmp_path, "--compress")
    with gzip.open(next(root.rglob("events.ndjson.gz")), "rt", encoding="utf8") as f:
        assert Counter(json.loads(x)["CloudTrailEvent"] for x in f) == Counter(
            x["CloudTrailEvent"] for x in rows
        )
    cmd("verify", "--path", root)
    assert all(k["MaxResults"] == 50 for r, op, k in fake.calls)


def test_gap_retry(tmp_path, fake):
    fake.responses = [
        dict(Events=[event(1)]),
        ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "SECRET"}}, "LookupEvents"
        ),
    ]
    root = collect(tmp_path, "--region", R, "--region", "us-west-2", code=2)
    assert "SECRET" not in (root / "manifest.json").read_text()
    cmd("verify", "--case-path", root)
    fake.responses = [dict(Events=[])]
    cmd("retry-failed", "--path", root)
    assert [x[0] for x in fake.calls] == [R, "us-west-2", "us-west-2"]
    next(root.rglob("events.ndjson")).write_text("tamper")
    cmd("verify", "--path", root, code=6)


def test_deep(tmp_path, fake):
    fake.responses = [
        dict(Events=[event(1), event(2)]),
        dict(Events=[event(1), event(1)]),
    ]
    root = collect(tmp_path)
    cmd("reconcile", "--path", root, "--deep-verify", code=2)
    assert (
        json.loads((root / "manifest.json").read_bytes())["attempts"][-1]["comparison"][
            "missing"
        ]
        == 1
    )


def test_cycle():
    with pytest.raises(ValueError):
        list(pages(lambda **k: {"NextToken": "loop"}, "Events"))


@pytest.mark.parametrize(
    "name", ["..", "CON", "Aux", "x/y", "D:", "LPT2", "a.", " space"]
)
def test_scope(name):
    with pytest.raises(ValueError):
        Scope(case_id=name).resolve(None)


def test_logs(tmp_path, fake):
    c = boto3.client(
        "logs", region_name=R, aws_access_key_id="fake", aws_secret_access_key="fake"
    )
    with Stubber(c) as stub:
        stub.add_response("filter_log_events", {"events": [], "nextToken": "x"})
        stub.add_response(
            "filter_log_events",
            {
                "events": [
                    {
                        "timestamp": int(T.timestamp() * 1000),
                        "message": "原本",
                        "eventId": "1",
                    }
                ]
            },
        )
        fake.call = lambda s, r, op, **kw: getattr(c, op)(**kw)
        root = collect(tmp_path, "logs", "--log-group-name", "/test")
        stub.assert_no_pending_responses()
        assert "原本" in next(root.rglob("events.ndjson")).read_text(encoding="utf8")


def test_dry(tmp_path, fake):
    root = collect(tmp_path, "--dry-run")
    assert not fake.calls
    fake.responses = [dict(Events=[])]
    cmd("resume", "--path", root)
    fake.who = dict(fake.who, Arn="other")
    cmd("resume", "--path", root, code=3)
    (root / "plan.json").write_text("{}")
    cmd("verify", "--path", root, code=6)


def test_archive(tmp_path, fake):
    prefix = f"AWSLogs/{acct}/CloudTrail/{R}/"
    blob = gzip.compress(
        json.dumps(
            dict(
                Records=[
                    dict(awsRegion=R, recipientAccountId=acct, eventTime=T.isoformat())
                ]
            )
        ).encode()
    )
    fake.responses = [
        dict(
            Contents=[
                dict(
                    Key=prefix + T.strftime("%Y/%m/%d/") + "sample.json.gz",
                    Size=len(blob),
                    ETag="etag",
                )
            ]
        ),
        dict(Body=io.BytesIO(blob)),
        dict(Contents=[]),
    ]
    root = collect(
        tmp_path, "--source", "archive", "--s3-prefix", "s3://logs/" + prefix, code=2
    )
    assert next(root.glob("evidence/**/originals/*")).read_bytes() == blob
    assert next(root.rglob("records.ndjson")).is_file()


def test_smoke(tmp_path, fake):
    fake.responses = [
        dict(Events=[event(1), dict(event(2), EventTime=T + timedelta(hours=1))])
    ]
    root = collect(tmp_path, "--format", "json", "--analyst", "<script>")
    assert len(json.loads(next(root.rglob("view.json")).read_bytes())) == 1
    assert "<script>" not in (root / "collection_summary.html").read_text(
        encoding="utf8"
    )
    target = Path("build/測試")
    if not target.exists():
        shutil.copytree(root, target)


@pytest.mark.parametrize(
    "source,responses",
    [
        (
            "guardduty",
            [
                dict(DetectorIds=["id"]),
                dict(FindingIds=["a"]),
                dict(
                    Findings=[
                        dict(Id="a", Region=R, AccountId=acct, UpdatedAt=T.isoformat())
                    ]
                ),
            ],
        ),
        (
            "securityhub",
            [
                dict(
                    Findings=[
                        dict(Region=R, AwsAccountId=acct, UpdatedAt=T.isoformat())
                    ]
                )
            ],
        ),
        (
            "config",
            [
                dict(resourceIdentifiers=[dict(resourceId="r")]),
                dict(configurationItems=[dict(configurationItemCaptureTime=T)]),
            ],
        ),
        (
            "eks",
            [
                dict(clusters=["demo"]),
                dict(
                    cluster=dict(
                        logging=dict(
                            clusterLogging=[dict(enabled=True, types=["audit"])]
                        )
                    )
                ),
                dict(events=[dict(timestamp=int(T.timestamp() * 1000))]),
            ],
        ),
        (
            "vpc",
            [
                dict(
                    FlowLogs=[
                        dict(LogDestinationType="cloud-watch-logs", LogGroupName="test")
                    ]
                ),
                dict(events=[dict(timestamp=int(T.timestamp() * 1000))]),
            ],
        ),
        (
            "resolver",
            [
                dict(
                    ResolverQueryLogConfigs=[
                        dict(
                            Id="q",
                            DestinationArn=f"arn:aws:logs:{R}:{acct}:log-group:test",
                        )
                    ]
                ),
                dict(events=[dict(timestamp=int(T.timestamp() * 1000))]),
            ],
        ),
        (
            "rds",
            [
                dict(
                    DBInstances=[
                        dict(
                            EnabledCloudwatchLogsExports=["audit"],
                            DBInstanceIdentifier="db",
                        )
                    ]
                ),
                dict(events=[dict(timestamp=int(T.timestamp() * 1000))]),
            ],
        ),
    ],
)
def test_service(tmp_path, fake, source, responses):
    fake.responses = responses.copy()
    root = collect(
        tmp_path,
        "--source",
        source,
        *(["--resource-type", "AWS::EC2::Instance"] if source == "config" else []),
    )
    assert next(root.rglob("events.ndjson")).is_file()
    assert not fake.responses
    cmd("verify", "--path", root)


def test_missing_finding(tmp_path, fake):
    fake.responses = [
        dict(DetectorIds=["id"]),
        dict(FindingIds=["missing"]),
        dict(Findings=[]),
    ]
    collect(tmp_path, "--source", "guardduty", code=2)


def test_unsupported(tmp_path, fake):
    root = collect(tmp_path, "--source", "waf", code=2)
    assert "UNSUPPORTED" in (root / "manifest.json").read_text()


def test_no_space(tmp_path, fake, monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr(shutil, "disk_usage", lambda path: SimpleNamespace(free=1))
    collect(tmp_path, code=5)
    assert not fake.calls


def test_discovery_denied(tmp_path, fake):
    fake.responses = [
        ClientError({"Error": {"Code": "AccessDenied"}}, "DescribeFlowLogs"),
        dict(events=[]),
    ]
    root = collect(tmp_path, "--source", "vpc", "--log-group-name", "approved", code=2)
    assert "AccessDenied" in (root / "plan.json").read_text()
    assert fake.calls[-1][1] == "filter_log_events"


def test_invalid_cli(tmp_path, fake):
    collect(tmp_path, "--days", "1", code=4)


def test_truncated():
    with pytest.raises(ValueError):
        list(pages(lambda **k: {"IsTruncated": True}, "Contents"))


def test_extra_file(tmp_path, fake):
    fake.responses = [dict(Events=[])]
    root = collect(tmp_path)
    (root / "evidence" / "unexpected").write_text("x")
    cmd("verify", "--path", root, code=6)


def test_bad_gzip(tmp_path, fake):
    prefix = f"AWSLogs/{acct}/CloudTrail/{R}/"
    fake.responses = [
        dict(
            Contents=[
                dict(
                    Key=prefix + T.strftime("%Y/%m/%d/") + "bad.json.gz",
                    Size=3,
                    ETag="x",
                )
            ]
        ),
        dict(Body=io.BytesIO(b"bad")),
        dict(Contents=[]),
    ]
    root = collect(
        tmp_path, "--source", "archive", "--s3-prefix", "s3://logs/" + prefix, code=2
    )
    assert "UNPARSED" in (root / "manifest.json").read_text()
    assert next(root.glob("evidence/**/originals/*")).read_bytes() == b"bad"


@pytest.mark.parametrize("point", ["midpage", "before", "after"])
def test_process_exit(tmp_path, fake, point):
    import subprocess
    import sys
    import os

    root = collect(tmp_path, "--dry-run")
    script = """
from pathlib import Path
import socket,os,json,sys
from datetime import datetime
from awsir.state import run
root=Path(sys.argv[1])
point=sys.argv[2]
socket.socket.connect=lambda *args:os._exit(90)
p=json.loads((root/'plan.json').read_bytes())
class Client:
 who=operator=p['identity']
 def call(self,s,r,op,**kwargs):
  if 'NextToken' in kwargs: os._exit(71)
  return dict(Events=[dict(EventTime=datetime.fromisoformat(p['scope']['start']),EventId='1',CloudTrailEvent='{}')],**({'NextToken':'x'} if point=='midpage' else {}))
rename=Path.rename
def abrupt(self,target):
 if point=='before':os._exit(71)
 rename(self,target)
 os._exit(71)
Path.rename=abrupt
run(root,Client(),'resume',lambda x:None)
"""
    env = dict(os.environ, PYTHONPATH=str(Path("src").absolute()))
    proc = subprocess.run(
        [sys.executable, "-c", script, str(root), point], env=env, timeout=30
    )
    assert proc.returncode == 71
    fake.responses = [dict(Events=[event(1)])]
    cmd("resume", "--path", root)
    cmd("verify", "--path", root)
    files = list((root / "evidence").rglob("events.ndjson"))
    assert len(files) == 1 and len(files[0].read_bytes().splitlines()) == 1
    assert (
        len(json.loads((root / "manifest.json").read_bytes())["current_primary_files"])
        == 1
    )


def test_expired_token(tmp_path, fake):
    from awsir.auth import AuthError

    fake.responses = [AuthError("ExpiredToken")]
    root = collect(tmp_path, code=3)
    fake.responses = [dict(Events=[])]
    cmd("resume", "--path", root)


@pytest.mark.parametrize(
    "code",
    [
        "KMS.AccessDeniedException",
        "PreconditionFailed",
        "NoSuchKey",
        "InvalidObjectState",
    ],
)
def test_s3_read_failure(tmp_path, fake, code):
    prefix = f"AWSLogs/{acct}/CloudTrail/{R}/"
    key = prefix + T.strftime("%Y/%m/%d/") + "a.json.gz"
    fake.responses = [
        dict(Contents=[dict(Key=key, Size=5, ETag="expected")]),
        ClientError({"Error": {"Code": code}}, "GetObject"),
        dict(Contents=[]),
    ]
    root = collect(
        tmp_path, "--source", "archive", "--s3-prefix", "s3://logs/" + prefix, code=2
    )
    assert fake.calls[1][2]["IfMatch"] == "expected"
    assert code in next(root.rglob("inventory.ndjson")).read_text()
    cmd("verify", "--path", root)
