"""Unit tests for the drop-in SWE-bench three-stage witness collector hook (T17-29)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cactus.governance.swebench_witness_hook import SwebenchWitnessCollector, verify_witness_file
from scripts.benchmark_v4_witness_hook import run_benchmark


class TestV4SwebenchHook(unittest.TestCase):
    def test_collector_lifecycle_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cactus_hook_test_") as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            (repo / "tests").mkdir()
            (repo / "tests/test_app.py").write_text("assert True\n", encoding="utf-8")
            sh = repo / "run.sh"
            sh.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            os.chmod(sh, 0o755)

            cand_patch = (
                "diff --git a/app.py b/app.py\n"
                "--- a/app.py\n"
                "+++ b/app.py\n"
                "@@ -1 +1 @@\n"
                "-x = 1\n"
                "+x = 2\n"
            )
            test_patch = (
                "diff --git a/tests/test_app.py b/tests/test_app.py\n"
                "--- a/tests/test_app.py\n"
                "+++ b/tests/test_app.py\n"
                "@@ -1 +1 @@\n"
                "-assert True\n"
                "+assert 2 == 2\n"
            )
            out_w = Path(tmp) / "patch_witness.json"
            col = SwebenchWitnessCollector(task_id="demo__hook-1", repo_dir=repo)
            col.record_base()
            (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
            col.record_candidate_patch(cand_patch)
            (repo / "tests/test_app.py").write_text("assert 2 == 2\n", encoding="utf-8")
            col.record_test_overlay(test_patch=test_patch)
            res = col.finalize(report_bytes=b'{"demo__hook-1":{"resolved":true}}\n', output_path=out_w)

            self.assertEqual(res["witness"]["schema_version"], "3.0")
            self.assertTrue(res["witness"]["posix_mode_aware"])
            self.assertGreater(res["witness_bytes"], 500)
            self.assertLess(res["witness_bytes"], 4096)

            ver = verify_witness_file(out_w, expected_joint_sha256=res["witness"]["joint_witness_sha256"])
            self.assertTrue(ver["valid"])

            # Tampering with eval_tree_sha256 must fail joint_witness_sha256 check
            tampered = json.loads(out_w.read_text(encoding="utf-8"))
            tampered["eval_tree_sha256"] = "0" * 64
            out_w.write_text(json.dumps(tampered), encoding="utf-8")
            ver_bad = verify_witness_file(out_w)
            self.assertFalse(ver_bad["valid"])
            self.assertIn("joint_witness_sha256_mismatch", ver_bad["errors"])

    def test_benchmark_runs_cleanly_in_milliseconds(self) -> None:
        rep = run_benchmark(iterations=3)
        self.assertTrue(rep["summary"]["all_verified"])
        self.assertEqual(rep["summary"]["profiles_count"], 3)
        self.assertLess(rep["summary"]["max_profile_median_ms"], 500.0)


if __name__ == "__main__":
    unittest.main()
