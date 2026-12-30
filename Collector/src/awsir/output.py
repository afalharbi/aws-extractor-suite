import base64
import csv
import gzip
import hashlib
import html
import json
from contextlib import ExitStack
from datetime import UTC, datetime

import boto3
import botocore
from botocore.exceptions import ClientError

from . import VERSION


def encode(x):
    if isinstance(x, datetime):
        return x.astimezone(UTC).isoformat()
    if isinstance(x, bytes):
        return base64.b64encode(x).decode()
    raise TypeError()


def dump(x):
    return json.dumps(x, default=encode, ensure_ascii=False, sort_keys=True)


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def save(path, text):
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(text, encoding="utf8")
    temp.replace(path)


class Writer(ExitStack):
    def __init__(self, root, scope, job):
        super().__init__()
        self.root = root
        self.job = job
        self.count = 0
        self.gaps = []
        self.handles = {}
        self.suffix = ".gz" if scope["compress"] else ""
        self.fmt = scope["format"]

    def gap(self, reason):
        if reason not in self.gaps:
            self.gaps.append(reason)

    def failure(self, e):
        if isinstance(e, ClientError):
            self.gap(
                dict(
                    operation=e.operation_name,
                    code=e.response["Error"]["Code"],
                    request=e.response.get("ResponseMetadata", {}).get("RequestId"),
                )
            )
        else:
            self.gap(type(e).__name__)

    def stream(self, name):
        if name not in self.handles:
            path = self.root / name
            path.parent.mkdir(exist_ok=True, parents=True)
            f = (gzip.open if name.endswith(".gz") else open)(
                path, "xt", encoding="utf8", newline=""
            )
            self.handles[name] = self.enter_context(f)
        return self.handles[name]

    def line(self, name, x):
        self.stream(name).write(dump(x) + "\n")

    def event(self, x):
        self.line("events.ndjson" + self.suffix, x)
        self.count += 1
        self.line(
            "provenance.ndjson", dict(line=self.count, locator=self.job["locator"])
        )
        if self.fmt == "csv":
            csv.writer(self.stream("derived/view.csv")).writerow([dump(x)])
        if self.fmt == "json":
            f = self.stream("derived/view.json")
            if self.count == 1:
                self.callback(f.write, "]")
            f.write(("[" if self.count == 1 else ",") + dump(x))

    def inventory(self, x):
        self.line("inventory.ndjson", x)

    def derived(self, x, index, original=None):
        self.line("derived/records.ndjson", x)
        self.line(
            "derived/provenance.ndjson",
            dict(index=index, original=original or "events.ndjson" + self.suffix),
        )


def inspect_file(path, root):
    item = dict(
        path=path.relative_to(root).as_posix(),
        size=path.stat().st_size,
        sha256=digest(path),
    )
    if ".ndjson" in path.name:
        with (gzip.open if path.suffix == ".gz" else open)(
            path, "rt", encoding="utf8"
        ) as f:
            item["rows"] = sum(1 for line in f if json.loads(line) is not None or line)
    return item


def report(root, p, history, integrity):
    latest = {x["id"]: x for x in history}
    jobs = [
        latest.get(i, dict(id=i, job=j, status="PENDING"))
        for i, j in enumerate(p["jobs"])
    ]
    gaps = [x for x in jobs if x["status"] not in ("COMPLETE", "NO_EVENTS")]
    summary = dict(
        case=p["scope"]["case_id"],
        integrity=integrity,
        coverage="GAPS" if gaps else "TRAVERSED",
        authenticity="NOT_CHECKED",
        expected=None,
        gaps=len(gaps),
        jobs=[{k: v for k, v in x.items() if k != "files"} for x in jobs],
        path=str(root),
        recovery=f'awsir.exe retry-failed --path "{root}"',
    )
    manifest = dict(
        version=VERSION,
        boto3=boto3.__version__,
        botocore=botocore.__version__,
        plan=p,
        plan_sha256=digest(root / "plan.json"),
        attempts=history,
        current_primary_files=[],
        current_derived_ndjson=[],
    )
    for x in latest.values():
        for entry in x["files"]:
            name = entry["path"]
            if "/originals/" in name or "/events.ndjson" in name:
                manifest["current_primary_files"].append(name)
            if name.endswith("/records.ndjson"):
                manifest["current_derived_ndjson"].append(name)
    doc = (
        '<!doctype html><meta charset="utf-8"><title>AWSIR</title><style>body{font:16px system-ui;margin:4%;color:#17324a}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#eff5f7;padding:1em}</style><h1>AWSIR · '
        + html.escape(summary["case"])
        + "</h1><h2>"
        + summary["coverage"]
        + "</h2><pre>"
        + html.escape(json.dumps(summary, indent=2, ensure_ascii=False))
        + "</pre>"
    )
    files = {
        "manifest.json": dump(manifest),
        "collection_summary.json": dump(summary),
        "collection_summary.html": doc,
        "hashes.sha256": "".join(
            f"{f['sha256']}  {f['path']}\n" for x in history for f in x["files"]
        ),
        "errors.ndjson": "".join(
            dump(x) + "\n" for x in summary["jobs"] if x.get("gaps")
        ),
        "collection.log": "".join(
            f"{x['time']} {x['id']} {x['status']}\n" for x in history
        ),
    }
    for name, data in files.items():
        save(root / name, data)
        if name.startswith(("manifest", "collection_summary")):
            save(root / "checks" / f"{len(history)}-{name}", data)
    return summary
