"""Drop-in zero-intrusion three-stage witness collector hook for SWE-bench evaluation containers (T17-29).

Mounts alongside any repository-level benchmark harness lifecycle:
    1. `record_base()`            -> hashes POSIX mode-aware base working tree `T_base`
    2. `record_candidate_patch()` -> hashes candidate patch + post-apply working tree `T_cand`
    3. `record_test_overlay()`    -> records `Delta_test_overlay` + hashes evaluation tree `T_eval`
    4. `finalize(report_path)`    -> binds `report_sha256` and emits `schema_version: "3.0"` joint witness JSON

Zero modifications to the underlying SWE-bench test runner or Docker image are required.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import time
from typing import Any

from cactus.governance.admission_v2 import (
    APPLY_METHODS,
    HEX64_RE,
    WITNESS_TIER_W2,
    build_three_stage_witness_v3,
    canonical_patch_sha256,
    extract_diff_touched_paths,
    hash_posix_file_tree,
    legacy_rstrip_patch_sha256,
    snapshot_posix_directory,
)
from cactus.governance.canonical import canonical_json


def capture_stage_snapshot(repo_dir: Path) -> dict[str, Any]:
    """Snapshot a Git working tree with full POSIX file modes and symlinks."""
    started = time.perf_counter()
    snap = snapshot_posix_directory(repo_dir)
    tree_sha = hash_posix_file_tree(snap)
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    file_count = sum(1 for v in snap.values() if v["kind"] == "file")
    exec_count = sum(1 for v in snap.values() if v["kind"] == "file" and v["mode"] == "100755")
    symlink_count = sum(1 for v in snap.values() if v["kind"] == "symlink")
    return {
        "tree_sha256": tree_sha,
        "entry_count": len(snap),
        "file_count": file_count,
        "executable_count": exec_count,
        "symlink_count": symlink_count,
        "elapsed_ms": round(elapsed_ms, 3),
    }


class SwebenchWitnessCollector:
    """Stateful lifecycle collector producing a schema v3.0 three-stage witness JSON."""

    def __init__(
        self,
        task_id: str,
        repo_dir: Path,
        *,
        apply_method: str = "git-apply-strict",
        apply_config: tuple[str, ...] = ("--whitespace=nowarn",),
        witness_origin: str = "swebench_dropin_witness_hook_v3",
    ) -> None:
        if apply_method not in APPLY_METHODS:
            raise ValueError(f"Unsupported apply_method: {apply_method!r}")
        self.task_id = task_id
        self.repo_dir = repo_dir.resolve()
        self.apply_method = apply_method
        self.apply_config = list(apply_config)
        self.witness_origin = witness_origin

        self.base_tree_sha256: str | None = None
        self.cand_tree_sha256: str | None = None
        self.eval_tree_sha256: str | None = None
        self.raw_patch_sha256: str | None = None
        self.transport_patch_sha256: str | None = None
        self.legacy_rstrip_sha256: str | None = None
        self.cand_touched_paths: list[str] = []
        self.test_overlay_paths: list[str] = []
        self.test_overlay_intersection: list[str] = []
        self.stage_timings_ms: dict[str, float] = {}

    def record_base(self) -> dict[str, Any]:
        snap = capture_stage_snapshot(self.repo_dir)
        self.base_tree_sha256 = snap["tree_sha256"]
        self.stage_timings_ms["base_ms"] = snap["elapsed_ms"]
        return snap

    def record_candidate_patch(self, patch_text: str) -> dict[str, Any]:
        t0 = time.perf_counter()
        self.raw_patch_sha256 = hashlib.sha256(patch_text.encode("utf-8")).hexdigest()
        self.transport_patch_sha256 = canonical_patch_sha256(patch_text)
        self.legacy_rstrip_sha256 = legacy_rstrip_patch_sha256(patch_text)
        self.cand_touched_paths = extract_diff_touched_paths(patch_text)
        snap = capture_stage_snapshot(self.repo_dir)
        self.cand_tree_sha256 = snap["tree_sha256"]
        self.stage_timings_ms["cand_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
        return snap

    def record_test_overlay(
        self,
        *,
        test_patch: str | None = None,
        test_overlay_paths: list[str] | tuple[str, ...] | None = None,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        paths = set(test_overlay_paths or ())
        if test_patch:
            paths |= set(extract_diff_touched_paths(test_patch))
        self.test_overlay_paths = sorted(paths)
        self.test_overlay_intersection = sorted(set(self.cand_touched_paths) & set(self.test_overlay_paths))
        snap = capture_stage_snapshot(self.repo_dir)
        self.eval_tree_sha256 = snap["tree_sha256"]
        self.stage_timings_ms["eval_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
        return snap

    def finalize(
        self,
        *,
        report_path: Path | None = None,
        report_bytes: bytes | None = None,
        output_path: Path | None = None,
        witness_tier: str = WITNESS_TIER_W2,
    ) -> dict[str, Any]:
        if not self.base_tree_sha256 or not self.cand_tree_sha256 or not self.raw_patch_sha256 or not self.transport_patch_sha256:
            raise RuntimeError("Collector requires record_base() and record_candidate_patch() before finalize()")
        eval_sha = self.eval_tree_sha256 or self.cand_tree_sha256

        t0 = time.perf_counter()
        rep_sha: str | None = None
        if report_bytes is not None:
            rep_sha = hashlib.sha256(report_bytes).hexdigest()
        elif report_path is not None and report_path.is_file():
            rep_sha = hashlib.sha256(report_path.read_bytes()).hexdigest()

        witness = build_three_stage_witness_v3(
            task_id=self.task_id,
            base_tree_sha256=self.base_tree_sha256,
            apply_method=self.apply_method,
            apply_config=self.apply_config,
            raw_patch_sha256=self.raw_patch_sha256,
            transport_patch_sha256=self.transport_patch_sha256,
            cand_tree_sha256=self.cand_tree_sha256,
            eval_tree_sha256=eval_sha,
            test_overlay_paths=self.test_overlay_paths,
            test_overlay_intersection=self.test_overlay_intersection,
            report_sha256=rep_sha,
            posix_mode_aware=True,
            legacy_rstrip_sha256=self.legacy_rstrip_sha256,
            witness_tier=witness_tier,
            witness_origin=self.witness_origin,
        )
        encoded = (json.dumps(witness, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        if output_path is not None:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_bytes(encoded)
        self.stage_timings_ms["finalize_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
        total_ms = round(sum(self.stage_timings_ms.values()), 3)
        return {
            "witness": witness,
            "witness_bytes": len(encoded),
            "stage_timings_ms": dict(self.stage_timings_ms),
            "total_elapsed_ms": total_ms,
        }


def verify_witness_file(
    witness_path: Path,
    *,
    expected_joint_sha256: str | None = None,
) -> dict[str, Any]:
    """Verify schema v3.0 structural integrity and joint_witness_sha256 commitment."""
    obj = json.loads(witness_path.read_text(encoding="utf-8"))
    errors: list[str] = []
    if obj.get("schema_version") != "3.0":
        errors.append(f"unexpected_schema_version:{obj.get('schema_version')}")
    for key in (
        "base_tree_sha256",
        "raw_patch_sha256",
        "transport_patch_sha256",
        "cand_tree_sha256",
        "eval_tree_sha256",
        "joint_witness_sha256",
    ):
        val = obj.get(key)
        if not isinstance(val, str) or not HEX64_RE.match(val.lower()):
            errors.append(f"invalid_hash_field:{key}")
    claimed = str(obj.get("joint_witness_sha256") or "").lower()
    core = {k: v for k, v in obj.items() if k != "joint_witness_sha256"}
    recomputed = hashlib.sha256(canonical_json(core).encode("utf-8")).hexdigest()
    if claimed != recomputed:
        errors.append("joint_witness_sha256_mismatch")
    if expected_joint_sha256 is not None and claimed != expected_joint_sha256.strip().lower():
        errors.append("external_anchor_mismatch")
    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "joint_witness_sha256": claimed,
        "witness_tier": obj.get("witness_tier"),
        "task_id": obj.get("task_id"),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ver = sub.add_parser("verify", help="Verify a schema v3.0 witness JSON file")
    p_ver.add_argument("witness_path", type=Path)
    p_ver.add_argument("--expected-joint-sha256", type=str, default=None)

    p_col = sub.add_parser("snapshot", help="Capture a single POSIX mode-aware tree snapshot of a working directory")
    p_col.add_argument("repo_dir", type=Path)

    args = parser.parse_args(argv)
    if args.cmd == "verify":
        res = verify_witness_file(args.witness_path, expected_joint_sha256=args.expected_joint_sha256)
        print(json.dumps(res, indent=2))
        return 0 if res["valid"] else 1
    res = capture_stage_snapshot(args.repo_dir)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
