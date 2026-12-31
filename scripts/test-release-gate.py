"""Offline CI and release API fixtures. Never reaches GitHub."""

from copy import deepcopy
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("gate", Path(__file__).with_name("release-gate.py"))
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
REPO, SHA, TAG = "owner/repo", "a" * 40, "v1.2.3"
PASS = {"status": "completed", "conclusion": "success", "id": 7}
RUN = {**PASS, "path": ".github/workflows/ci.yml", "event": "push",
       "head_branch": "main", "head_sha": SHA, "head_repository": {"full_name": REPO}}
JOBS = [{**PASS, "name": name} for name in (
    "test", "test-arm64", "build-macos", "build (amd64, x86_64)", "build (arm64, aarch64)",
)]


class ReleaseGate(unittest.TestCase):
    def check(self, runs: list, jobs: list, target: str = SHA, base: str = SHA) -> None:
        responses = {
            f"git/ref/tags/{TAG}": {"object": {"type": "tag", "sha": "tagid"}},
            "git/tags/tagid": {"object": {"type": "commit", "sha": target}},
            f"compare/{SHA}...main": {"merge_base_commit": {"sha": base}},
            f"actions/workflows/ci.yml/runs?branch=main&event=push&head_sha={SHA}&per_page=100":
                {"workflow_runs": runs, "total_count": len(runs)},
            "actions/runs/7/jobs?filter=latest&per_page=100":
                {"jobs": jobs, "total_count": len(jobs)},
        }
        with patch.object(gate, "api", side_effect=responses.__getitem__):
            gate.check_ci(REPO, SHA, TAG)

    def test_exact_main_push(self) -> None:
        self.check([RUN], JOBS)
        for change in ({"head_sha": "wrong"}, {"head_branch": "feature"},
                       {"event": "pull_request"}, {"path": "other.yml"},
                       {"head_repository": {"full_name": "other/repo"}}):
            with self.subTest(change=change), self.assertRaises(SystemExit):
                self.check([{**RUN, **change}], JOBS)
        with self.assertRaises(SystemExit):
            self.check([RUN], JOBS, target="moved")
        with self.assertRaises(SystemExit):
            self.check([RUN], JOBS, base="unrelated")

    def test_missing_results(self) -> None:
        with self.assertRaises(SystemExit):
            self.check([], JOBS)
        for index in range(len(JOBS)):
            with self.assertRaises(SystemExit):
                self.check([RUN], JOBS[:index] + JOBS[index + 1:])
        with self.assertRaises(SystemExit):
            gate.successful({"total_count": 2, "jobs": [PASS]}, "jobs")

    def test_no_green_fallback(self) -> None:
        for outcome in ("skipped", "failure", "cancelled", "neutral", "timed_out", None):
            result = {"status": "completed" if outcome else "in_progress", "conclusion": outcome}
            with self.subTest(result=result), self.assertRaises(SystemExit):
                self.check([RUN, {**RUN, **result}], JOBS)
            with self.subTest(result=result), self.assertRaises(SystemExit):
                self.check([RUN], JOBS + [{**PASS, "name": "additional", **result}])

    def test_draft(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch.object(gate.time, "sleep"):
            dist = Path(tmp)
            digest = hashlib.sha256(b"archive").hexdigest()
            for name in gate.ARCHIVES:
                (dist / name).write_bytes(b"archive")
            sums = dist / "sha256sums.txt"
            sums.write_text("".join(f"{digest}  {name}\n" for name in gate.ARCHIVES))
            (dist / "sha256sums.txt.asc").write_bytes(b"signature")
            assets = [{"name": p.name, "state": "uploaded",
                       "digest": "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()}
                      for p in dist.iterdir()]
            draft = {"id": 42, "target_commitish": SHA, "tag_name": TAG,
                     "draft": True, "assets": assets}
            with patch.object(gate, "api", return_value=draft):
                gate.check_draft(42, SHA, TAG, dist)
            for change in ({"draft": False}, {"tag_name": "wrong"}, {"target_commitish": "main"},
                           {"id": 1}, {"assets": assets[1:]}, {"assets": assets + [assets[0]]}):
                with patch.object(gate, "api", return_value={**draft, **change}), self.assertRaises(SystemExit):
                    gate.check_draft(42, SHA, TAG, dist)
            for index in range(len(assets)):
                broken = deepcopy(draft)
                broken["assets"][index]["digest"] = None
                with patch.object(gate, "api", return_value=broken), self.assertRaises(SystemExit):
                    gate.check_draft(42, SHA, TAG, dist)
            sums.write_text("")
            with self.assertRaises(SystemExit):
                gate.local_digests(dist)


if __name__ == "__main__":
    unittest.main()
