import json
import sys
from pathlib import Path

import typer
import yaml
from botocore.exceptions import BotoCoreError, ClientError
from filelock import FileLock
from rich.console import Console

from . import VERSION
from .auth import AWS, AuthError
from .output import dump
from .planning import Scope, discover, listing
from .state import Integrity, check, create, recover, run

app = typer.Typer(
    add_completion=False,
    pretty_exceptions_enable=False,
    help="AWSIR · Read-only AWS evidence acquisition",
)


@app.command()
def version():
    import botocore.session

    session = botocore.session.Session()
    for name in (
        "sts",
        "cloudtrail",
        "logs",
        "ec2",
        "s3",
        "securityhub",
        "guardduty",
        "route53resolver",
        "config",
        "eks",
        "rds",
        "sso",
        "sso-oidc",
    ):
        session.get_service_model(name)
    print("AWSIR", VERSION)


def connect(c):
    try:
        values = [c.sso_start_url, c.sso_region, c.sso_account, c.sso_role]
        if any(values) and (not all(values) or c.profile):
            raise ValueError()
        from .signin import signin

        credentials = signin(*values) if all(values) else None
        return AWS(
            c.profile,
            c.region[0] if c.region else None,
            c.role_arn,
            c.timeout,
            c.retries,
            credentials,
        )
    except (ClientError, BotoCoreError) as e:
        raise AuthError() from e


def emit(obj, machine=False):
    if machine:
        print(dump(obj))
    else:
        Console(markup=False, highlight=False).print(
            json.dumps(obj, indent=2, ensure_ascii=False)
        )


def protect(fn):
    from functools import wraps

    @wraps(fn)
    def guarded(*args, **kw):
        try:
            return fn(*args, **kw)
        except typer.Exit:
            raise
        except KeyboardInterrupt:
            raise typer.Exit(130)
        except Exception as e:
            code = (
                6
                if isinstance(e, Integrity)
                else 3
                if isinstance(e, AuthError)
                else 4
                if isinstance(
                    e, (ValueError, yaml.YAMLError, FileExistsError, OverflowError)
                )
                else 2
                if isinstance(e, (ClientError, BotoCoreError))
                else 5
            )
            msg = {
                2: "AWS read failed",
                3: "Verify profile, renew the session and confirm the role",
                4: "Check scope, dates, config and case ID",
                5: "Check disk, permissions and case lock",
                6: "Integrity failure. Preserve this copy and check custody records",
            }[code]
            print(type(e).__name__, msg, file=sys.stderr)
            raise typer.Exit(code)

    return guarded


@app.command()
@protect
def auth(
    action: str,
    sso_start_url: str = None,
    sso_region: str = None,
    sso_account: str = None,
    sso_role: str = None,
    profile: str = None,
    region: str = None,
    role_arn: str = None,
    json_output: bool = typer.Option(False, "--json"),
):
    if action == "logout":
        emit({"sessions": "No tool-owned cache"}, json_output)
        return
    if action not in ("status", "validate", "refresh", "login"):
        raise ValueError()
    if action == "login" and not sso_start_url:
        raise ValueError("Use an authenticated profile")
    emit(
        connect(
            Scope(
                profile=profile,
                role_arn=role_arn,
                region=[region] if region else [],
                sso_start_url=sso_start_url,
                sso_region=sso_region,
                sso_account=sso_account,
                sso_role=sso_role,
            )
        ).who,
        json_output,
    )


@app.command("list")
@protect
def show(
    kind: str,
    profile: str = None,
    region: str = None,
    all_regions: bool = False,
    role_arn: str = None,
    json_output: bool = typer.Option(False, "--json"),
):
    if all_regions and kind != "sources":
        raise ValueError()
    aws = (
        connect(
            Scope(profile=profile, role_arn=role_arn, region=[region] if region else [])
        )
        if kind not in ("sources", "permissions")
        else None
    )
    emit(listing(aws, kind, aws.region if aws else None), json_output)


@app.command("preflight")
@app.command("plan")
@app.command("collect")
@protect
def start(
    ctx: typer.Context,
    sso_start_url: str = None,
    sso_region: str = None,
    sso_account: str = None,
    sso_role: str = None,
    mode: str = typer.Argument(None, help="audit, logs or all"),
    case_id: str = typer.Option(None, "--case-id", "--case"),
    profile: str = None,
    role_arn: str = None,
    region: list[str] = typer.Option(None),
    all_regions: bool = False,
    source: list[str] = typer.Option(None),
    exclude_source: list[str] = typer.Option(None),
    trail_arn: list[str] = typer.Option(None),
    log_group_name: list[str] = typer.Option(None),
    log_group_arn: list[str] = typer.Option(None),
    s3_prefix: list[str] = typer.Option(None),
    resource_type: list[str] = typer.Option(None),
    preset: str = None,
    analyst: str = None,
    config: Path = None,
    hours: int = None,
    days: int = None,
    start: str = None,
    end: str = None,
    output: str = None,
    compress: bool = False,
    format: str = None,
    dry_run: bool = False,
    workers: int = None,
    timeout: int = None,
    retries: int = None,
    window_minutes: int = None,
    lookahead_hours: int = None,
    finding_time: str = None,
    no_color: bool = False,
    quiet: bool = False,
    verbose: bool = False,
    json_output: bool = typer.Option(False, "--json"),
):
    opts = yaml.safe_load(config.read_text(encoding="utf8")) if config else {}
    if not isinstance(opts, dict) or mode not in (None, "all", "audit", "logs"):
        raise ValueError()
    if mode or source or preset:
        for k in ("source", "preset"):
            opts.pop(k, None)
    if region or all_regions:
        for k in ("region", "all_regions"):
            opts.pop(k, None)
    if hours or days or start or end:
        for k in ("hours", "days", "start", "end"):
            opts.pop(k, None)
    opts.update(
        {
            k: v
            for k, v in ctx.params.items()
            if k in Scope.model_fields
            and ctx.get_parameter_source(k).name == "COMMANDLINE"
        }
    )
    c = Scope.model_validate(opts)
    c.resolve(mode)
    root = Path(c.output).absolute() / c.case_id
    if root.exists() and ctx.info_name != "preflight":
        raise FileExistsError()
    aws = connect(c)
    p = discover(aws, c)

    def progress(x):
        if not quiet:
            print(dump(x), file=sys.stderr)

    progress(
        dict(
            account=aws.who["Account"],
            sources=c.source,
            regions=sorted(set(j["region"] for j in p["jobs"])),
            warning="Excluded Regions and global activity may be missed. Discovery reads metadata only.",
        )
    )
    if ctx.info_name == "preflight":
        emit(p, json_output)
        return
    root.mkdir(parents=True)
    with FileLock(str(root / ".lock"), timeout=0):
        create(root, p)
        if dry_run or ctx.info_name == "plan":
            emit(dict(path=str(root), plan=p), json_output)
            return
        summary = run(root, aws, "collect", progress)
        emit(summary, json_output)
        if summary["gaps"]:
            raise typer.Exit(2)


@app.command("resume")
@app.command("retry-failed")
@app.command("reconcile")
@app.command("verify")
@app.command("status")
@protect
def existing(
    ctx: typer.Context,
    path: Path = typer.Option(..., "--path", "--case-path"),
    profile: str = None,
    deep_verify: bool = False,
    quiet: bool = False,
    json_output: bool = typer.Option(False, "--json"),
):
    mode = ctx.info_name
    if not path.is_dir() or path.is_symlink() or path.is_junction():
        raise Integrity()
    if deep_verify and mode != "reconcile":
        raise ValueError()
    with FileLock(str(path / ".lock"), timeout=0):
        local = mode in ("status", "verify")
        if not local:
            if any(x.is_symlink() or x.is_junction() for x in path.rglob("*")):
                raise Integrity()
            recover(path)
        p, h = check(path, local)
        if local:
            current = {x["id"]: x["status"] for x in h}
            outcomes = [current.get(i, "PENDING") for i in range(len(p["jobs"]))]
            emit(
                dict(
                    integrity="PASS",
                    coverage=outcomes,
                    gaps=sum(s not in ("COMPLETE", "NO_EVENTS") for s in outcomes),
                    authenticity="NOT_CHECKED",
                ),
                json_output,
            )
            return
        c = Scope.model_validate(p["scope"])
        if profile:
            c.profile = profile
        result = run(
            path,
            connect(c),
            mode,
            lambda x: None if quiet else print(dump(x), file=sys.stderr),
            deep_verify,
        )
        emit(result, json_output)
        if result["gaps"]:
            raise typer.Exit(2)


@app.command("validate-trail")
@protect
def validation(
    path: Path = typer.Option(..., "--path", "--case-path"),
    trail_arn: str = typer.Option(...),
    aws_cli: Path = typer.Option(...),
):
    from .validation import validate

    p, _ = check(path)
    if not aws_cli.is_file():
        raise ValueError()
    emit(
        validate(path, p, connect(Scope.model_validate(p["scope"])), trail_arn, aws_cli)
    )
    raise typer.Exit(2)


def main():
    for out in (sys.stdout, sys.stderr):
        if hasattr(out, "reconfigure"):
            out.reconfigure(encoding="utf8")

    try:
        app()
    except SystemExit as e:
        if e.code == 1:
            raise SystemExit(130)
        raise
