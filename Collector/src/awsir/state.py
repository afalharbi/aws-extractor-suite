import gzip
import hashlib
import json
import shutil
import sqlite3
import uuid
from contextlib import closing

import yaml
from botocore.exceptions import BotoCoreError, ClientError

from .auth import AuthError, stable
from .output import Writer, digest, dump, inspect_file, report, save
from .planning import Scope, now
from .sources import acquire


class Integrity(Exception):
    pass


def create(root, p):
    for sub in ("checks", "checkpoints", "discovery", "evidence"):
        (root / sub).mkdir()
    save(root / "plan.json", dump(p))
    save(root / "collection_config.yaml", yaml.safe_dump(p["scope"]))
    save(root / "discovery" / "metadata.json", dump(p["metadata"]))
    with closing(sqlite3.connect(root / "state.sqlite")) as db, db:
        db.execute("create table baseline(path primary key,hash)")
        db.execute("create table attempts(n integer primary key,data)")
        db.executemany(
            "insert into baseline values (?,?)",
            [
                (n, digest(root / n))
                for n in (
                    "plan.json",
                    "collection_config.yaml",
                    "discovery/metadata.json",
                )
            ],
        )
    report(root, p, [], "PENDING")


def check(root, verify=True):
    try:
        if not (root / "state.sqlite").is_file():
            raise Integrity()
        if any(x.is_symlink() or x.is_junction() for x in root.rglob("*")):
            raise Integrity()
        with closing(sqlite3.connect(root / "state.sqlite")) as db:
            if db.execute("pragma integrity_check").fetchone()[0] != "ok":
                raise Integrity()
            base = dict(db.execute("select * from baseline"))
            if len(base) != 3 or "plan.json" not in base:
                raise Integrity()
            for n, h in base.items():
                if (
                    n
                    not in (
                        "plan.json",
                        "collection_config.yaml",
                        "discovery/metadata.json",
                    )
                    or digest(root / n) != h
                ):
                    raise Integrity()
            p = json.loads((root / "plan.json").read_bytes())
            Scope.model_validate(p["scope"])
            history = [
                json.loads(row[0])
                for row in db.execute("select data from attempts order by n")
            ]
        expected = {f["path"]: f for x in history for f in x["files"]}
        actual = {
            x.relative_to(root).as_posix(): x
            for x in (root / "evidence").rglob("*")
            if x.is_file()
        }
        if expected.keys() != actual.keys():
            raise Integrity()
        for n, path in actual.items():
            if inspect_file(path, root) != expected[n]:
                raise Integrity()
        if verify:
            expected_hashes = "".join(
                f"{f['sha256']}  {f['path']}\n" for x in history for f in x["files"]
            )
            if (root / "hashes.sha256").read_text(encoding="utf8") != expected_hashes:
                raise Integrity()
        if verify or (root / "checks" / f"{len(history)}-manifest.json").exists():
            m = json.loads((root / "manifest.json").read_bytes())
            if (
                m["attempts"] != history
                or m["plan"] != p
                or m["plan_sha256"] != base["plan.json"]
            ):
                raise Integrity()
            if digest(root / "manifest.json") != digest(
                root / "checks" / f"{len(history)}-manifest.json"
            ):
                raise Integrity()
        return p, history
    except Exception as e:
        raise Integrity() from e


def compare(root, old, new):
    with closing(sqlite3.connect("")) as db:
        db.execute(
            "create table records(k text primary key,a integer default 0,b integer default 0)"
        )
        for col, attempt in zip("ab", [old, new]):
            for f in attempt["files"]:
                if "/events.ndjson" not in f["path"] and not f["path"].endswith(
                    "inventory.ndjson"
                ):
                    continue
                with (gzip.open if f["path"].endswith(".gz") else open)(
                    root / f["path"], "rb"
                ) as stream:
                    for line in stream:
                        row = json.loads(line)
                        row.pop("request", None) if "inventory" in row else None
                        k = hashlib.sha256(dump(row).encode()).hexdigest()
                        db.execute(
                            f"insert into records(k,{col}) values (?,1) on conflict(k) do update set {col}={col}+1",
                            (k,),
                        )
        return dict(
            zip(
                ["missing", "extra", "repeated"],
                db.execute(
                    "select total(max(a-b,0)),total(max(b-a,0)),total(max(b-1,0)) from records"
                ).fetchone(),
            )
        )


def run(root, aws, mode, progress, deep=False):
    p, history = check(root, False)
    import re

    for j in p["jobs"]:
        if (
            j["source"] not in Scope.model_validate(p["scope"]).source
            or not re.fullmatch("[a-z0-9-]+", j["source"])
            or not re.fullmatch("[a-z]{2}(-[a-z0-9]+)+-[0-9]+", j["region"])
        ):
            raise Integrity()
    if stable(aws.who) != stable(p["identity"]) or stable(aws.operator) != stable(
        p["operator"]
    ):
        raise AuthError()
    latest = {x["id"]: x for x in history}
    for i, j in enumerate(p["jobs"]):
        old = latest.get(i)
        if old and (
            mode == "resume"
            or mode == "retry-failed"
            and old["status"] in ("COMPLETE", "NO_EVENTS")
        ):
            continue
        progress(dict(index=i + 1, total=len(p["jobs"]), **j))
        if shutil.disk_usage(root).free < 10485760:
            raise OSError()
        uid = uuid.uuid4().hex[:12]
        stage = root / "checkpoints" / uid
        stage.mkdir()
        dest = (
            root
            / "evidence"
            / aws.who["Account"]
            / j["region"]
            / j["source"]
            / str(i)
            / uid
        )
        dest.parent.mkdir(parents=True, exist_ok=True)
        with Writer(stage, p["scope"], j) as w:
            try:
                acquire(aws, p, j, w)
            except (ClientError, BotoCoreError, ValueError, KeyError, TypeError) as e:
                w.failure(e)
        status = "COMPLETE" if w.count else "NO_EVENTS"
        if w.gaps:
            reason = w.gaps[0]
            status = (
                "PARTIAL"
                if w.count
                else (
                    "ACCESS_DENIED"
                    if "Denied" in str(reason)
                    else reason
                    if reason
                    in ["NOT_ENABLED", "UNKNOWN", "UNSUPPORTED", "OUTSIDE_RETENTION"]
                    else "FAILED"
                )
            )
        entry = dict(
            id=i,
            job=j,
            attempt=uid,
            status=status,
            gaps=w.gaps,
            count=w.count,
            time=now().isoformat(),
            session=aws.who,
        )
        if getattr(aws, "requests", None):
            save(
                stage / "requests.ndjson", "".join(dump(x) + "\n" for x in aws.requests)
            )
            aws.requests.clear()
        files = [inspect_file(f, stage) for f in stage.rglob("*") if f.is_file()]
        for f in files:
            f["path"] = (dest.relative_to(root) / f["path"]).as_posix()
        entry["files"] = files
        entry["bytes"] = sum(f["size"] for f in files)
        save(root / "checkpoints" / "pending.json", dump(entry))
        stage.rename(dest)
        if old and mode == "reconcile" and deep:
            delta = compare(root, old, entry)
            entry["comparison"] = delta
            if delta["missing"] or delta["extra"]:
                entry["status"] = "PARTIAL"
                w.gap("DISCREPANCY")
        with closing(sqlite3.connect(root / "state.sqlite")) as db, db:
            db.execute("insert into attempts(data) values (?)", (dump(entry),))
        (root / "checkpoints" / "pending.json").unlink()
        history.append(entry)
        progress({k: entry[k] for k in ["count", "bytes", "status", "gaps"]})
    check(root, False)
    summary = report(root, p, history, "PASS")
    check(root)
    return summary


def recover(root):
    pending = root / "checkpoints" / "pending.json"
    if not pending.exists():
        return
    data = json.loads(pending.read_bytes())
    with closing(sqlite3.connect(root / "state.sqlite")) as db:
        if any(
            json.loads(x[0])["attempt"] == data["attempt"]
            for x in db.execute("select data from attempts")
        ):
            pending.unlink()
            return
    for path in (root / "evidence").glob("*/*/*/*/*"):
        if (
            path.name == data["attempt"]
            and path.is_dir()
            and not path.is_symlink()
            and path.resolve().is_relative_to(root.resolve())
        ):
            path.rename(root / "checkpoints" / ("interrupted-" + path.name))
    pending.unlink()
