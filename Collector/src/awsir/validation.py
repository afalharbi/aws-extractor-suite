import json
import subprocess
import re
from .auth import AuthError
from .planning import instant
from .output import save, dump


def validate(root, plan, aws, trail, exe):
    if not exe.is_absolute() or exe.name.lower() != "aws.exe" or not exe.is_file():
        raise ValueError("Supply an approved AWS CLI v2 path")
    candidates = [x for x in plan["metadata"] if x.get("TrailARN") == trail]
    if not candidates or plan["identity"] != aws.who or plan["scope"]["role_arn"]:
        raise AuthError()
    region = candidates[0]["HomeRegion"]

    def invoke(*args):
        proc = subprocess.run([str(exe), *args], capture_output=True, shell=False)
        if proc.returncode:
            raise ValueError("Validation unavailable")
        return proc.stdout.decode("utf8")

    if not invoke("--version").startswith("aws-cli/2."):
        raise ValueError()
    args = ["--region", region, "--no-cli-pager"]
    if plan["scope"]["profile"]:
        args += ["--profile", plan["scope"]["profile"]]
    caller = json.loads(invoke("sts", "get-caller-identity", "--output", "json", *args))
    if any(caller[k] != v for k, v in aws.who.items()):
        raise AuthError()
    start, end = plan["scope"]["start"], plan["delivery_end"]
    if instant(start) >= instant(end):
        raise ValueError()
    if candidates[0].get("IsOrganizationTrail"):
        args += ["--account-id", caller["Account"]]
    result = invoke(
        "cloudtrail",
        "validate-logs",
        "--trail-arn",
        trail,
        "--start-time",
        start,
        "--end-time",
        end,
        *args,
    )
    lines = [
        line.strip()
        for line in result.splitlines()
        if re.fullmatch(r"[\d,]+/[\d,]+ (digest|log) files? valid\.?", line.strip())
    ]
    report = dict(
        trail=trail,
        start=start,
        end=end,
        identity=caller["Arn"],
        summary=lines,
        status="REVIEW_REQUIRED" if lines else "UNKNOWN",
    )
    from uuid import uuid4

    save(root / "checks" / f"validation-{uuid4().hex}.json", dump(report))
    return report
