import gzip
import hashlib
import json
from datetime import timedelta
from functools import partial

import ijson
from botocore.exceptions import BotoCoreError, ClientError

from .auth import pages
from .planning import instant, now


def acquire(aws, p, j, w):
    s, r, loc = j["source"], j["region"], j["locator"]
    a, b = instant(j["start"]), instant(j["end"])
    account = aws.who["Account"]

    def many(service, op, field, token="NextToken", **kw):
        return pages(partial(aws.call, service, r, op), field, token, **kw)

    if loc == "UNRESOLVED":
        w.gap("UNKNOWN")
        return
    if loc.startswith("s3://") and s in ("archive", "digest", "logs"):
        return archive(aws, p, j, w)
    if s == "audit":
        cutoff = now() - timedelta(days=90) + timedelta(seconds=1)
        if a < cutoff:
            w.gap("OUTSIDE_RETENTION")
            a = cutoff
        if b <= a:
            return
        for e in many(
            "cloudtrail",
            "lookup_events",
            "Events",
            StartTime=a,
            EndTime=b,
            MaxResults=50,
        ):
            t = e.get("EventTime")
            if t and t.tzinfo and not a <= t < b:
                continue
            if not t or not t.tzinfo:
                w.gap("UNKNOWN_TIME")
            w.event(e)
            try:
                w.derived(json.loads(e["CloudTrailEvent"]), w.count)
            except (KeyError, ValueError, TypeError):
                w.gap("UNPARSED")
    elif s in {"logs", "vpc", "resolver", "eks", "rds"}:
        group = {
            "logGroupIdentifier" if loc.startswith("arn:") else "logGroupName": loc
        }
        for e in many(
            "logs",
            "filter_log_events",
            "events",
            "nextToken",
            **group,
            startTime=int(a.timestamp() * 1000),
            endTime=int(b.timestamp() * 1000) - 1,
        ):
            if "timestamp" not in e:
                w.gap("UNKNOWN_TIME")
            elif not a.timestamp() * 1000 <= e["timestamp"] < b.timestamp() * 1000:
                continue
            w.event(e)
    elif s == "guardduty":
        detectors = list(many(s, "list_detectors", "DetectorIds"))
        if not detectors:
            w.gap("NOT_ENABLED")
        field = p["scope"]["finding_time"] + "At"
        criteria = {
            "Criterion": {
                "accountId": {"Eq": [account]},
                field: {
                    "Gte": int(a.timestamp() * 1000),
                    "Lt": int(b.timestamp() * 1000),
                },
            }
        }
        for d in detectors:
            batch = []

            def fetch(ids):
                found = aws.call(s, r, "get_findings", DetectorId=d, FindingIds=ids)[
                    "Findings"
                ]
                if sorted(ids) != sorted(x["Id"] for x in found):
                    w.gap("MISSING_FINDING")
                for x in found:
                    if x["AccountId"] != account or x["Region"] != r:
                        w.gap("SCOPE")
                        continue
                    if not a <= instant(x[field[0].upper() + field[1:]]) < b:
                        w.gap("CHANGED")
                        continue
                    w.event(x)

            for fid in many(
                s, "list_findings", "FindingIds", DetectorId=d, FindingCriteria=criteria
            ):
                batch.append(fid)
                if len(batch) == 50:
                    fetch(batch)
                    batch = []
            if batch:
                fetch(batch)
    elif s == "securityhub":
        field = p["scope"]["finding_time"].title() + "At"
        filters = {
            k: [dict(Value=v, Comparison="EQUALS")]
            for k, v in [("AwsAccountId", account), ("Region", r)]
        }
        filters[field] = [dict(Start=a.isoformat(), End=b.isoformat())]
        for x in many(s, "get_findings", "Findings", Filters=filters):
            if x["AwsAccountId"] != account or x["Region"] != r:
                w.gap("SCOPE")
                continue
            if a <= instant(x[field]) < b:
                w.event(x)
    elif s == "config":
        for resource in many(
            s,
            "list_discovered_resources",
            "resourceIdentifiers",
            "nextToken",
            resourceType=loc,
            includeDeletedResources=True,
        ):
            for x in many(
                s,
                "get_resource_config_history",
                "configurationItems",
                "nextToken",
                resourceType=loc,
                resourceId=resource["resourceId"],
                earlierTime=a,
                laterTime=b,
            ):
                if a <= x["configurationItemCaptureTime"] < b:
                    w.event(x)
    else:
        w.gap("UNSUPPORTED")


def archive(aws, p, j, w):
    bucket, prefix = j["locator"][5:].split("/", 1)
    r = j["region"]
    a, b = instant(j["start"]), instant(j["end"])
    end = instant(p["delivery_end"])
    cloud = j["source"] != "logs"
    if cloud:
        account = p["identity"]["Account"]
        folder = "CloudTrail" if j["source"] == "archive" else "CloudTrail-Digest"
        if not prefix.endswith(
            f"AWSLogs/{account}/{folder}/{r}/"
        ) and not prefix.endswith(f"/{account}/{folder}/{r}/"):
            w.gap("UNAPPROVED_PATH")
            return
        w.gap("BOUNDED_DELIVERY")

        def partitions():
            day = a.date()
            while day <= end.date():
                yield prefix + day.strftime("%Y/%m/%d/")
                day += timedelta(days=1)
    else:

        def partitions():
            return [prefix]

        w.gap("RAW_ONLY_ALL_DELIVERIES")
    for part in partitions():
        for item in pages(
            partial(aws.call, "s3", r, "list_objects_v2"),
            "Contents",
            "NextContinuationToken",
            "ContinuationToken",
            Bucket=bucket,
            Prefix=part,
        ):
            key = item["Key"]
            if (
                not key.startswith(part)
                or any(x in key for x in ("../", "\\", "\x00"))
                or key.startswith("/")
            ):
                w.gap("UNSAFE_KEY")
                continue
            if cloud and not key.endswith(".json.gz"):
                w.gap("UNKNOWN_FORMAT")
                continue
            path = w.root / "originals" / hashlib.sha256(key.encode()).hexdigest()
            path.parent.mkdir(exist_ok=True)
            info = dict(bucket=bucket, inventory=item, status="UNREADABLE")
            try:
                obj = aws.call(
                    "s3",
                    r,
                    "get_object",
                    Bucket=bucket,
                    Key=key,
                    IfMatch=item["ETag"],
                    ChecksumMode="ENABLED",
                )
                info.update(
                    {
                        k: v
                        for k, v in obj.items()
                        if k.startswith("Checksum")
                        or k
                        in (
                            "VersionId",
                            "ETag",
                            "StorageClass",
                            "LastModified",
                            "ContentLength",
                        )
                    }
                )
                info["request"] = obj.get("ResponseMetadata", {}).get("RequestId")
                with obj["Body"] as body, path.open("xb") as out:
                    while chunk := body.read(1024 * 1024):
                        out.write(chunk)
                if path.stat().st_size != item["Size"]:
                    w.gap("SHORT_READ")
                    info["status"] = "SHORT_READ"
                    continue
                info.update(status="DOWNLOADED", original=path.name)
                w.count += 1
            except (ClientError, BotoCoreError) as e:
                w.failure(e)
                if isinstance(e, ClientError):
                    info["status"] = e.response["Error"]["Code"]
                continue
            finally:
                w.inventory(info)
            if j["source"] == "archive":
                try:
                    with gzip.open(path) as f:
                        for i, x in enumerate(
                            ijson.items(f, "Records.item", use_float=True)
                        ):
                            if (
                                x.get("recipientAccountId") != account
                                or x.get("awsRegion") != r
                            ):
                                w.gap("SCOPE")
                                continue
                            if a <= instant(x["eventTime"]) < b:
                                w.derived(x, i, path.name)
                except (
                    OSError,
                    EOFError,
                    ijson.JSONError,
                    ValueError,
                    KeyError,
                    TypeError,
                ):
                    w.gap("UNPARSED")
    if j["source"] == "digest" and not w.count:
        w.gap("MISSING_DIGEST")
