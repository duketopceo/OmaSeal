"""Fail closed before building or publishing a tagged OmaSeal CLI release."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any


REQUIRED_JOBS = {
    "test", "test-arm64", "build-macos",
    "build (amd64, x86_64)", "build (arm64, aarch64)",
}
ARCHIVES = {
    f"omaseal-{platform}-{arch}.tar.gz"
    for platform in ("linux", "darwin") for arch in ("x86_64", "aarch64")
}


def api(path: str) -> dict[str, Any]:
    repo = os.environ["GITHUB_REPOSITORY"]
    return json.loads(subprocess.check_output(["gh", "api", f"repos/{repo}/{path}"]))


def successful(data: dict[str, Any], key: str) -> list[dict[str, Any]]:
    records = data[key]
    # Never accept a partial page: an omitted result could be a failure.
    if not records or data["total_count"] != len(records):
        sys.exit(f"Incomplete or missing CI {key}")
    for record in records:
        if record["status"] != "completed" or record["conclusion"] != "success":
            sys.exit(f"CI {key} not successful: {record['id']}")
    return records


def check_ci(repo: str, sha: str, tag: str) -> None:
    target = api(f"git/ref/tags/{tag}")["object"]
    if target["type"] == "tag":
        target = api(f"git/tags/{target['sha']}")["object"]
    if target["type"] != "commit" or target["sha"] != sha:
        sys.exit("Tag does not point to the checked-out commit")
    if api(f"compare/{sha}...main")["merge_base_commit"]["sha"] != sha:
        sys.exit("Tagged commit is no longer on main")
    runs = api(f"actions/workflows/ci.yml/runs?branch=main&event=push&head_sha={sha}&per_page=100")
    for run in successful(runs, "workflow_runs"):
        if (run["path"] != ".github/workflows/ci.yml" or run["event"] != "push"
                or run["head_branch"] != "main" or run["head_sha"] != sha
                or run["head_repository"]["full_name"] != repo):
            sys.exit("CI did not run on this repository's exact main push")
        jobs = api(f"actions/runs/{run['id']}/jobs?filter=latest&per_page=100")
        names = {job["name"] for job in successful(jobs, "jobs")}
        if missing := REQUIRED_JOBS - names:
            sys.exit(f"Missing CI jobs: {sorted(missing)}")


def local_digests(dist: Path) -> dict[str, str]:
    files = {path.name for path in dist.iterdir()}
    required = ARCHIVES | {"sha256sums.txt"}
    if not required <= files or files - required - {"sha256sums.txt.asc"}:
        sys.exit("Unexpected or missing release files")
    hashes = {name: hashlib.sha256((dist / name).read_bytes()).hexdigest() for name in files}
    lines = (dist / "sha256sums.txt").read_text().splitlines()
    if sorted(lines) != sorted(f"{hashes[name]}  {name}" for name in ARCHIVES):
        sys.exit("Checksum manifest does not match the four archives")
    return {name: f"sha256:{value}" for name, value in hashes.items()}


def check_draft(release_id: int, sha: str, tag: str, dist: Path) -> None:
    expected = local_digests(dist)
    for attempt in range(5):
        release = api(f"releases/{release_id}")
        if (release["id"] != release_id or release["draft"] is not True
                or release["target_commitish"] != sha or release["tag_name"] != tag):
            sys.exit("Unexpected draft identity or state")
        assets = release["assets"]
        actual = {asset["name"]: asset.get("digest") for asset in assets}
        if (len(assets) == len(expected) and actual == expected
                and all(asset["state"] == "uploaded" for asset in assets)):
            return
        if attempt < 4:
            time.sleep(2)
    sys.exit("Draft asset set or GitHub digests differ from the local release")


if __name__ == "__main__":
    commit = os.environ["GITHUB_SHA"]
    version = os.environ["GITHUB_REF_NAME"]
    if sys.argv[1:] == ["draft"]:
        check_draft(int(os.environ["RELEASE_ID"]), commit, version, Path("dist"))
    elif sys.argv[1:] != ["ci"]:
        sys.exit("Expected ci or draft")
    check_ci(os.environ["GITHUB_REPOSITORY"], commit, version)
