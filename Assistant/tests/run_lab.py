"""Run directly in a new process. No live mode, no inherited cloud profiles."""

import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def block(event, args):
    if event in {
        "socket.connect",
        "socket.sendto",
        "socket.getaddrinfo",
        "socket.gethostbyname",
        "socket.sendmsg",
    }:
        raise RuntimeError("Lab blocked network operation " + event)


def collector(app, *args, expected=0):
    from typer.testing import CliRunner

    result = CliRunner().invoke(app, [*map(str, args), "--json"])
    if result.exit_code != expected:
        raise AssertionError(
            f"Collector {args[0]} exited {result.exit_code}, expected {expected}. {result.output}"
        ) from result.exception


def population():
    rows = [
        {
            "id": f"event-{i:02}",
            "second": i % 2,
            "detail": {"message": "Synthetic activity تحقيق", "values": [None, i]},
        }
        for i in range(50)
    ]
    rows.append(rows[0].copy())
    rows.append({"id": "end-boundary", "second": 2})
    return rows


def validate_files(app, case, rows, extract):
    collector(app, "verify", "--path", case)
    manifest = json.loads((case / "manifest.json").read_bytes())
    actual = []
    for entry in manifest["current_primary_files"]:
        filename = (case / entry).resolve()
        require(filename.is_relative_to(case.resolve()), "Unexpected manifest path")
        for line in filename.read_bytes().splitlines():
            actual.append(extract(json.loads(line)))

    def counts(items):
        return Counter(json.dumps(x, sort_keys=True) for x in items)

    require(counts(actual) == counts(rows[:-1]), "Missing, extra or changed payloads")
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "tamper-test"
        shutil.copytree(case, copy)
        collector(app, "verify", "--path", copy)
        target = copy / manifest["current_primary_files"][0]
        data = target.read_bytes()
        require(b"Synthetic" in data, "Missing fixture marker")
        target.write_bytes(data.replace(b"Synthetic", b"synthetic", 1))
        collector(app, "verify", "--path", copy, expected=6)
    return len(actual)


def fingerprint(case):
    return {
        str(f.relative_to(case)): hashlib.sha256(f.read_bytes()).hexdigest()
        for f in case.rglob("*")
        if f.is_file()
    }


def run():
    require(__debug__, "Do not run tests under python -O")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="New private lab results directory")
    opts = parser.parse_args()
    folder = (
        opts.out
        or ROOT / "lab-results" / datetime.now(UTC).strftime("%Y%m%d-%H%M%S-%f")
    ).resolve()
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    sys.addaudithook(block)
    for k in tuple(os.environ):
        if (
            k.upper().startswith(("AWS_", "OCI_", "OES_", "BOTO_", "AWSIR_"))
            or k.upper() == "SSLKEYLOGFILE"
        ):
            del os.environ[k]
    os.environ["AWS_EC2_METADATA_DISABLED"] = "true"
    sys.path[:0] = [
        str(ROOT / "Assistant"),
        str(ROOT / "Collector" / "src"),
        str(ROOT / "Collector" / "tests"),
    ]
    summary = {"offline": True, "live_resources": False, "status": "FAIL", "checks": []}
    (folder / "input.json").write_text(
        json.dumps(population(), ensure_ascii=False, indent=2), encoding="utf-8"
    )
    os.chdir(folder)
    try:
        with tempfile.TemporaryDirectory(prefix="synthetic-lab-") as tmp:
            private = Path(tmp)
            os.environ.update(
                AWS_CONFIG_FILE=str(private / "config"),
                AWS_SHARED_CREDENTIALS_FILE=str(private / "credentials"),
                BOTO_CONFIG=str(private / "boto"),
                HOME=str(private),
                USERPROFILE=str(private),
            )
            from scenario import exercise

            exercise(folder, private, summary)
        summary["checks"].append("temporary credentials removed")
        summary["status"] = "PASS"
    finally:
        summary["finished_utc"] = datetime.now(UTC).isoformat()
        (folder / "result.json").write_text(
            json.dumps(summary, indent=2), encoding="utf-8"
        )
        print(summary["status"], folder / "result.json")


if __name__ == "__main__":
    sys.modules["run_lab"] = sys.modules[__name__]
    run()
