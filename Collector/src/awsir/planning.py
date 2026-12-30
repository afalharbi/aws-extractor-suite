import re
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path, PureWindowsPath
from typing import Literal

import yaml
from botocore.exceptions import ClientError
from pydantic import BaseModel, ConfigDict, Field

from .auth import pages

presets = yaml.safe_load(Path(__file__).with_name("presets.yaml").read_text())


def now():
    return datetime.now(UTC).replace(microsecond=0)


def instant(s):
    t = datetime.fromisoformat(s)
    if not t.tzinfo:
        raise ValueError("Offset required")
    return t.astimezone(UTC)


class Scope(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    case_id: str = Field(
        default_factory=lambda: now().strftime("IR-%Y%m%d-%H%M%S"),
        pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,39}$",
    )
    analyst: str = "unspecified"
    output: str = "evidence"
    sso_start_url: str | None = None
    sso_region: str | None = None
    sso_account: str | None = None
    sso_role: str | None = None
    profile: str | None = None
    role_arn: str | None = None
    preset: str | None = None
    source: list[str] = []
    exclude_source: list[str] = []
    region: list[str] = []
    all_regions: bool = False
    log_group_name: list[str] = []
    log_group_arn: list[str] = []
    s3_prefix: list[str] = []
    trail_arn: list[str] = []
    resource_type: list[str] = []
    start: str | None = None
    end: str | None = None
    days: int | None = Field(None, gt=0)
    hours: int | None = Field(None, gt=0)
    window_minutes: int = Field(1440, gt=0)
    timeout: int = Field(30, gt=0)
    retries: int = Field(3, ge=0, le=10)
    workers: Literal[1] = 1
    compress: bool = False
    format: Literal["ndjson", "csv", "json"] = "ndjson"
    lookahead_hours: int = Field(24, ge=0)
    finding_time: Literal["updated", "created"] = "updated"

    def resolve(self, mode):
        if (
            PureWindowsPath(self.case_id).is_reserved()
            or self.region
            and self.all_regions
        ):
            raise ValueError("Invalid scope")
        if (
            sum(map(bool, [mode, self.preset, self.source])) > 1
            or sum(map(bool, [self.start, self.hours, self.days])) > 1
            or bool(self.start) != bool(self.end)
        ):
            raise ValueError("Conflicting scope")
        if mode == "all":
            mode = None
            self.preset = "full"
        if self.preset and self.preset not in presets:
            raise ValueError("Unknown preset")
        chosen = [mode] if mode else self.source or presets[self.preset or "quick"]
        if set(chosen + self.exclude_source) - set(presets["full"]):
            raise ValueError("Unknown source")
        self.source = list(
            dict.fromkeys(x for x in chosen if x not in self.exclude_source)
        )
        if any(not re.fullmatch(r"[a-zA-Z0-9_./#-]+", g) for g in self.log_group_name):
            raise ValueError("Invalid group name")
        if any(
            not re.fullmatch(
                r"arn:[a-z0-9-]+:logs:[a-z0-9-]+:[0-9]{12}:log-group:[a-zA-Z0-9_./#-]+(:\*)?",
                g,
            )
            for g in self.log_group_arn
        ):
            raise ValueError("Invalid group ARN")
        if self.s3_prefix and self.trail_arn:
            raise ValueError("Choose explicit prefixes or trail discovery")
        if not self.source:
            raise ValueError("Empty scope")
        for prefix in self.s3_prefix:
            if (
                not re.fullmatch(
                    r"s3://[a-z0-9.-]{3,63}/[A-Za-z0-9_.=+-][A-Za-z0-9_./=+-]*/", prefix
                )
                or ".." in prefix
            ):
                raise ValueError("Expected approved log prefix ending in slash")
        if self.s3_prefix and (self.all_regions or len(self.region) > 1):
            raise ValueError("One storage Region per explicit prefix case")
        b = instant(self.end) if self.end else now()
        a = (
            instant(self.start)
            if self.start
            else b - timedelta(hours=self.hours or (self.days or 1) * 24)
        )
        if a >= b or a.microsecond or b.microsecond or b > now():
            raise ValueError("Use past whole seconds")
        self.start, self.end = a.isoformat(), b.isoformat()


def regions(aws):
    return sorted(
        r["RegionName"]
        for r in aws.call("ec2", aws.region, "describe_regions")["Regions"]
    )


def discover(aws, c):
    account = aws.who["Account"]
    rs = (
        regions(aws) if c.all_regions else list(dict.fromkeys(c.region or [aws.region]))
    )
    if not rs:
        raise ValueError("No enabled Regions")
    jobs = []
    observed = now()
    a, b = instant(c.start), instant(c.end)
    meta = []
    from .destinations import groups

    shared = {}
    observed_arns = set()
    log_sources = {"logs", "vpc", "resolver", "eks", "rds"}
    if any(
        g.split(":")[4] != account or g.split(":")[3] not in rs for g in c.log_group_arn
    ):
        raise ValueError("Unapproved group")
    if len(rs) > 1 and c.log_group_arn:
        raise ValueError("Use one Region for ARNs")
    if c.s3_prefix and "logs" in c.source and set(c.source) & {"archive", "digest"}:
        raise ValueError("Separate raw and CloudTrail prefix cases")
    for r in rs:
        if not re.fullmatch("[a-z]{2}(-[a-z0-9]+)+-[0-9]+", r):
            raise ValueError("Invalid Region")
        trails = {}
        if set(c.source) & {"archive", "digest"} and (not c.s3_prefix or c.trail_arn):
            try:
                for t in aws.call(
                    "cloudtrail", r, "describe_trails", includeShadowTrails=True
                )["trailList"]:
                    arn = t["TrailARN"]
                    if c.trail_arn and arn not in c.trail_arn:
                        continue
                    trails[arn] = t
                    if arn in observed_arns:
                        continue
                    observed_arns.add(arn)
                    for op, param in [
                        ("get_trail_status", "Name"),
                        ("get_event_selectors", "TrailName"),
                    ]:
                        home = t["HomeRegion"]
                        if home not in rs:
                            meta.append(
                                dict(
                                    trail=arn,
                                    operation=op,
                                    error="HOME_REGION_EXCLUDED",
                                )
                            )
                            continue
                        try:
                            info = aws.call("cloudtrail", home, op, **{param: arn})
                            meta.append(
                                dict(
                                    trail=arn,
                                    operation=op,
                                    logging=info.get("IsLogging"),
                                    delivery_error=bool(
                                        info.get("LatestDeliveryError")
                                    ),
                                    selectors=info.get(
                                        "EventSelectors",
                                        info.get("AdvancedEventSelectors"),
                                    ),
                                )
                            )
                        except ClientError as exc:
                            meta.append(
                                dict(
                                    trail=arn,
                                    operation=op,
                                    error=exc.response["Error"]["Code"],
                                )
                            )
                    meta.append(
                        {
                            k: t.get(k)
                            for k in (
                                "TrailARN",
                                "HomeRegion",
                                "IsMultiRegionTrail",
                                "IsOrganizationTrail",
                                "S3BucketName",
                                "S3KeyPrefix",
                                "LogFileValidationEnabled",
                            )
                        }
                    )
            except ClientError as e:
                meta.append(
                    dict(
                        region=r,
                        error=e.response["Error"]["Code"],
                        operation="DescribeTrails",
                    )
                )
        for s in c.source:
            locs = [""]
            if s == "logs":
                locs = c.log_group_name.copy()
                for arn in c.log_group_arn:
                    if arn.split(":")[3:5] != [r, account]:
                        raise ValueError("Group outside scope")
                    locs.append(arn.removesuffix(":*"))
                locs += c.s3_prefix
            if s in log_sources - {"logs"}:
                locs = groups(aws, r, s, c, meta)
            if s == "config":
                locs = c.resource_type
            if s in ("archive", "digest"):
                locs = (
                    []
                    if c.trail_arn
                    else [
                        p
                        for p in c.s3_prefix
                        if ("CloudTrail-Digest/" in p) == (s == "digest")
                    ]
                )
                for t in trails.values():
                    if (
                        t.get("IsOrganizationTrail")
                        or t["TrailARN"].split(":")[4] != account
                    ):
                        locs.append("UNRESOLVED")
                        continue
                    base = t.get("S3KeyPrefix", "").strip("/")
                    folder = "CloudTrail-Digest" if s == "digest" else "CloudTrail"
                    locs.append(
                        "s3://"
                        + t["S3BucketName"]
                        + "/"
                        + (base + "/" if base else "")
                        + f"AWSLogs/{account}/{folder}/{r}/"
                    )
                if set(c.trail_arn) - trails.keys():
                    locs.append("UNRESOLVED")
            for loc in dict.fromkeys(locs or ["UNRESOLVED"]):
                if (
                    s in log_sources
                    and loc != "UNRESOLVED"
                    and not loc.startswith("s3://")
                ):
                    key = (r, loc.split(":log-group:")[-1])
                    if key in shared:
                        for job in shared[key]:
                            job["families"].append(s)
                        continue
                    shared[key] = []
                left = a
                while left < b:
                    right = (
                        min(b, left + timedelta(minutes=c.window_minutes))
                        if s in log_sources | {"audit"} and not loc.startswith("s3://")
                        else b
                    )
                    jobs.append(
                        dict(
                            region=r,
                            source=s,
                            locator=loc,
                            start=left.isoformat(),
                            end=right.isoformat(),
                        )
                    )
                    if (
                        s in log_sources
                        and loc != "UNRESOLVED"
                        and not loc.startswith("s3://")
                    ):
                        jobs[-1]["families"] = [s]
                        shared[key].append(jobs[-1])
                    left = right
    return dict(
        scope=c.model_dump(),
        identity=aws.who,
        operator=aws.operator,
        observed=observed.isoformat(),
        delivery_end=min(observed, b + timedelta(hours=c.lookahead_hours)).isoformat(),
        jobs=jobs,
        metadata=meta,
    )


def listing(aws, kind, r):
    if kind == "regions":
        return regions(aws)
    if kind == "accounts":
        return [aws.who["Account"]]
    if kind == "trails":
        return [
            x["TrailARN"]
            for x in aws.call(
                "cloudtrail", r, "describe_trails", includeShadowTrails=True
            )["trailList"]
        ]
    if kind == "log-groups":
        return [
            {k: x.get(k) for k in ("logGroupName", "retentionInDays")}
            for x in pages(
                partial(aws.call, "logs", r, "describe_log_groups"),
                "logGroups",
                "nextToken",
            )
        ]
    if kind == "sources":
        return presets
    if kind == "permissions":
        return yaml.safe_load(Path(__file__).with_name("permissions.yaml").read_text())
    raise ValueError("Unknown list")
