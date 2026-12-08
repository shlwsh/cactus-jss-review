"""Benchmark end-to-end latency and byte overhead of the drop-in SWE-bench witness hook (T17-29).

Measures real POSIX tree snapshots and schema v3.0 witness generation across deterministic
multi-file working trees (10, 50, and 150 source/test/script/symlink files) and outputs:
  - experiments/derived/emse_v4_hook_benchmark.json
  - experiments/derived/emse_v4_hook_benchmark.csv
"""
from __future__ import annotations

import argparse
import csv
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import statistics
import subprocess
import tempfile
from typing import Any

from cactus.governance.swebench_witness_hook import SwebenchWitnessCollector, verify_witness_file

ROOT = Path(__file__).resolve().parents[1]


def _populate_repo(repo: Path, n_files: int) -> None:
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "tests").mkdir(parents=True, exist_ok=True)
    for i in range(n_files):
        p = repo / "src" / f"mod_{i:03d}.py"
        p.write_text(f"# module {i}\ndef func_{i}(x):\n    return x + {i}\n" * 6, encoding="utf-8")
    (repo / "src/target.py").write_text("VALUE = 1\n", encoding="utf-8")
    (repo / "tests/test_target.py").write_text("def test_v():\n    assert True\n", encoding="utf-8")
    script = repo / "run_eval.sh"
    script.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    os.chmod(script, 0o755)
    os.symlink("src/target.py", repo / "target_link.py")


def run_benchmark(iterations: int = 10) -> dict[str, Any]:
    cand_patch = (
        "diff --git a/src/target.py b/src/target.py\n"
        "--- a/src/target.py\n"
        "+++ b/src/target.py\n"
        "@@ -1 +1 @@\n"
        "-VALUE = 1\n"
        "+VALUE = 2\n"
    )
    test_patch = (
        "diff --git a/tests/test_target.py b/tests/test_target.py\n"
        "--- a/tests/test_target.py\n"
        "+++ b/tests/test_target.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def test_v():\n"
        "-    assert True\n"
        "+    assert 2 == 2\n"
    )
    report_bytes = b'{"demo__bench-1": {"resolved": true}}\n'

    profiles = [
        ("small_10_files", 10),
        ("medium_50_files", 50),
        ("large_150_files", 150),
    ]
    rows: list[dict[str, Any]] = []
    all_ms: list[float] = []
    all_bytes: list[int] = []

    for label, n_files in profiles:
        timings: list[float] = []
        sizes: list[int] = []
        for idx in range(iterations):
            with tempfile.TemporaryDirectory(prefix=f"cactus_hook_bench_{label}_") as tmp:
                repo = Path(tmp) / "repo"
                repo.mkdir()
                _populate_repo(repo, n_files)
                out_w = Path(tmp) / "patch_witness.json"

                col = SwebenchWitnessCollector(task_id=f"demo__bench-{idx}", repo_dir=repo)
                col.record_base()
                (repo / "src/target.py").write_text("VALUE = 2\n", encoding="utf-8")
                col.record_candidate_patch(cand_patch)
                (repo / "tests/test_target.py").write_text("def test_v():\n    assert 2 == 2\n", encoding="utf-8")
                col.record_test_overlay(test_patch=test_patch)
                res = col.finalize(report_bytes=report_bytes, output_path=out_w)
                ver = verify_witness_file(out_w, expected_joint_sha256=res["witness"]["joint_witness_sha256"])
                if not ver["valid"]:
                    raise RuntimeError(f"Benchmark witness verification failed: {ver}")
                timings.append(float(res["total_elapsed_ms"]))
                sizes.append(int(res["witness_bytes"]))
        all_ms.extend(timings)
        all_bytes.extend(sizes)
        s_timings = sorted(timings)
        p95 = s_timings[min(len(s_timings) - 1, int(round(0.95 * (len(s_timings) - 1))))]
        rows.append({
            "profile": label,
            "repo_file_count": n_files + 4,
            "iterations": iterations,
            "mean_ms": round(statistics.mean(timings), 2),
            "median_ms": round(statistics.median(timings), 2),
            "p95_ms": round(p95, 2),
            "witness_bytes": sizes[0],
        })

    return {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "task_id": "T17-29",
        "summary": {
            "profiles_count": len(rows),
            "iterations_per_profile": iterations,
            "overall_mean_ms": round(statistics.mean(all_ms), 2),
            "overall_median_ms": round(statistics.median(all_ms), 2),
            "max_profile_median_ms": max(r["median_ms"] for r in rows),
            "witness_json_bytes": all_bytes[0],
            "all_verified": True,
        },
        "profiles": rows,
    }


def write_outputs(report: dict[str, Any], out_dir: Path) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    jpath = out_dir / "emse_v4_hook_benchmark.json"
    cpath = out_dir / "emse_v4_hook_benchmark.csv"
    jpath.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    with cpath.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["profile", "repo_file_count", "iterations", "mean_ms", "median_ms", "p95_ms", "witness_bytes"])
        w.writeheader()
        w.writerows(report["profiles"])
    return {"json": jpath, "csv": cpath}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=10)
    parser.add_argument("--out-dir", type=Path, default=ROOT / "experiments/derived")
    args = parser.parse_args()
    report = run_benchmark(iterations=args.iterations)
    paths = write_outputs(report, args.out_dir.resolve())
    print(json.dumps({"summary": report["summary"], "outputs": {k: str(v) for k, v in paths.items()}}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
