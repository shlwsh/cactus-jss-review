"""Generate and verify the bidirectional v2 validation suite (S09, N01b/N02/N03, R7 whitespace counterexamples & N01 re-adjudication).

Runs live against ephemeral resealed copies of the 13 admitted confirmation seeds (read-only over
`experiments/runs/` and frozen `src/cactus/governance/admission.py`), comparing frozen Policy C-v1
and R7-hardened candidate Policy C-v2 (with joint base-tree + apply-config + post-apply-tree +
report witness binding and canonical entity-set image policy).

Seals de-identified portable capsules `paper/data/v2_witness_suite_capsule/v2_suite_projection.json`
and `blind_baseline_primitives.json` containing zero workstation paths so offline Tier-1
clean-unpack builds can deterministically verify and regenerate all tables and derived outputs.
"""
from __future__ import annotations

import argparse
from collections import Counter
import copy
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import tempfile
import time
from typing import Any

from cactus.governance.admission import evaluate_admission, valid_evaluator
from cactus.governance.admission_v2 import (
    apply_patch_to_base_tree,
    build_joint_witness_record,
    canonical_patch_sha256,
    evaluate_admission_v2,
    extract_objective_bundle_primitives,
    extract_task_patch,
    hash_file_tree,
    legacy_rstrip_patch_sha256,
)
from cactus.governance.canonical import canonical_json
from cactus.runner.bundle_validator import validate_bundle
from scripts.import_formal_run_bundles import files as bundle_files, tree_hash

ROOT = Path(__file__).resolve().parents[1]
SEMANTIC_SRC = Path("experiments/derived/t07_04_semantic_confirm30_13seeds_20261123T133500Z/semantic_mutations.json")
CAPSULE_RELPATH = Path("paper/data/v2_witness_suite_capsule/v2_suite_projection.json")
BLIND_CAPSULE_RELPATH = Path("paper/data/v2_witness_suite_capsule/blind_baseline_primitives.json")
ADMISSION_V1_RELPATH = Path("src/cactus/governance/admission.py")
ADMISSION_V2_RELPATH = Path("src/cactus/governance/admission_v2.py")
APPLY_CONFIG: tuple[str, ...] = ("--whitespace=nowarn",)
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def reconstruct_minimal_base_tree(patch_text: str) -> dict[str, bytes]:
    """Reconstruct a deterministic minimal base file tree so `git apply` can execute on a unified diff."""
    lines = patch_text.replace("\r\n", "\n").splitlines()
    tree_lines: dict[str, list[str]] = {}
    i = 0
    n = len(lines)
    while i < n:
        if not lines[i].startswith("diff --git "):
            i += 1
            continue
        parts = lines[i].split()
        a_path = parts[2][2:] if len(parts) >= 4 and parts[2].startswith("a/") else parts[2]
        i += 1
        is_new_file = False
        while i < n and not lines[i].startswith("@@") and not lines[i].startswith("diff --git "):
            if lines[i].startswith("new file mode ") or lines[i].strip() == "--- /dev/null":
                is_new_file = True
            i += 1
        if is_new_file:
            while i < n and not lines[i].startswith("diff --git "):
                i += 1
            continue
        file_buf = tree_lines.setdefault(a_path, [])
        while i < n and not lines[i].startswith("diff --git "):
            m = HUNK_RE.match(lines[i])
            if not m:
                i += 1
                continue
            old_start = int(m.group(1))
            old_count = int(m.group(2)) if m.group(2) is not None else 1
            i += 1
            hunk_old: list[str] = []
            while i < n and not lines[i].startswith("@@") and not lines[i].startswith("diff --git "):
                ln = lines[i]
                if ln.startswith("\\ No newline at end of file"):
                    i += 1
                    continue
                if ln.startswith(" ") or ln.startswith("-"):
                    hunk_old.append(ln[1:])
                elif ln == "":
                    # Empty context line stripped of leading space in some diffs
                    if len(hunk_old) < old_count:
                        hunk_old.append("")
                i += 1
            target_idx = max(old_start - 1, 0)
            while len(file_buf) < target_idx:
                file_buf.append(f"# filler line {len(file_buf) + 1}")
            for offset, content_ln in enumerate(hunk_old):
                pos = target_idx + offset
                if pos < len(file_buf):
                    file_buf[pos] = content_ln
                else:
                    file_buf.append(content_ln)
        # Ensure at least trailing context safety
        if len(file_buf) == 0:
            file_buf.append("# empty base")

    return {
        path: ("\n".join(flines) + "\n").encode("utf-8")
        for path, flines in sorted(tree_lines.items())
    }


def _reseal_bundle(bundle: Path, contract: dict[str, Any]) -> None:
    """Legally reseal contract.json, contract.sha256, run_manifest.json, and checksums.sha256."""
    (bundle / "contract.json").write_text(
        json.dumps(contract, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    contract_digest = hashlib.sha256(canonical_json(contract).encode("utf-8")).hexdigest()
    (bundle / "contract.sha256").write_text(contract_digest + "\n", encoding="utf-8")

    manifest_path = bundle / "run_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    config = json.loads((bundle / "resolved_config.json").read_text(encoding="utf-8"))
    manifest["configuration"]["sha256"] = hashlib.sha256(
        canonical_json(config).encode("utf-8")
    ).hexdigest()

    pred_path = bundle / "raw/prediction.jsonl"
    if pred_path.is_file():
        manifest["prediction_hash"] = sha256_file(pred_path)

    env = manifest.get("environment", {})
    for phase in ("pre", "post"):
        p_rel = env.get(f"{phase}_path")
        if p_rel and (bundle / p_rel).is_file():
            env[f"{phase}_sha256"] = sha256_file(bundle / p_rel)

    outputs = manifest.get("outputs", [])
    existing_out_paths = {item["path"] for item in outputs}
    witness_rel = "witness/patch_witness.json"
    if (bundle / witness_rel).is_file() and witness_rel not in existing_out_paths:
        outputs.append({"path": witness_rel, "sha256": sha256_file(bundle / witness_rel)})
    for item in outputs:
        if (bundle / item["path"]).is_file():
            item["sha256"] = sha256_file(bundle / item["path"])
    manifest["outputs"] = outputs
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    all_files = bundle_files(bundle)
    checksums = "".join(f"{digest}  {name}\n" for name, digest in all_files.items() if name != "checksums.sha256")
    (bundle / "checksums.sha256").write_text(checksums, encoding="utf-8")

    errs = validate_bundle(bundle)
    if errs:
        raise RuntimeError(f"Resealed bundle failed integrity validation: {errs}")


def _write_joint_witness(
    bundle: Path,
    task_id: str,
    orig_patch: str,
    *,
    base_tree_sha256: str,
    post_apply_tree_sha256: str,
    report_sha256: str,
) -> dict[str, Any]:
    witness = build_joint_witness_record(
        task_id=task_id,
        base_tree_sha256=base_tree_sha256,
        apply_config=APPLY_CONFIG,
        raw_patch_sha256=hashlib.sha256(orig_patch.encode("utf-8")).hexdigest(),
        transport_patch_sha256=canonical_patch_sha256(orig_patch),
        post_apply_tree_sha256=post_apply_tree_sha256,
        report_sha256=report_sha256,
        legacy_rstrip_sha256=legacy_rstrip_patch_sha256(orig_patch),
    )
    (bundle / "witness").mkdir(parents=True, exist_ok=True)
    (bundle / "witness/patch_witness.json").write_text(
        json.dumps(witness, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return witness


def _build_swapped_same_task_patch(task_id: str, orig_patch: str) -> str:
    """Construct a syntactically valid unified diff for the SAME task_id that modifies a hunk '+' line."""
    lines = orig_patch.replace("\r\n", "\n").splitlines()
    swapped_lines: list[str] = []
    mutated = False
    for ln in lines:
        if not mutated and ln.startswith("+") and not ln.startswith("+++ "):
            swapped_lines.append(ln + f"  # swapped_same_task_{task_id}")
            mutated = True
        else:
            swapped_lines.append(ln)
    if not mutated:
        first_line = next((ln for ln in lines if ln.startswith("diff --git ")), None)
        if first_line and len(first_line.split()) >= 4:
            a_path, b_path = first_line.split()[2], first_line.split()[3]
        else:
            slug = task_id.replace("__", "/")
            a_path, b_path = f"a/{slug}.py", f"b/{slug}.py"
        swapped = (
            f"diff --git {a_path} {b_path}\n"
            f"--- {a_path}\n"
            f"+++ {b_path}\n"
            f"@@ -1,1 +1,1 @@\n"
            f"-# original\n"
            f"+# swapped distinct same-task patch for {task_id}\n"
        )
    else:
        swapped = "\n".join(swapped_lines) + "\n"
    if canonical_patch_sha256(swapped) == canonical_patch_sha256(orig_patch):
        raise ValueError("Swapped patch hash collided with original patch")
    return swapped


def _build_hunk_plus_whitespace_patch(orig_patch: str) -> str:
    """Append trailing spaces ONLY to added ('+') hunk lines so `git apply --whitespace=nowarn` succeeds with altered bytes."""
    lines = orig_patch.replace("\r\n", "\n").splitlines()
    out: list[str] = []
    mutated = False
    for ln in lines:
        if ln.startswith("+") and not ln.startswith("+++ "):
            out.append(ln + "  ")
            mutated = True
        else:
            out.append(ln)
    if not mutated:
        raise ValueError("Patch contains no '+' hunk lines to perturb")
    return "\n".join(out) + "\n"


def _build_benign_transport_preamble_patch(orig_patch: str, task_id: str) -> str:
    """Wrap patch ONLY with transport preamble comments/blank lines outside hunks (post-apply tree invariant)."""
    return f"# CACTUS transport wrapper for {task_id}\n\n" + orig_patch + "\n\n"


def _rewrite_prediction_patch(bundle: Path, task_id: str, new_patch: str) -> None:
    pred_path = bundle / "raw/prediction.jsonl"
    rows = [json.loads(ln) for ln in pred_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    updated = []
    for row in rows:
        if row.get("instance_id") == task_id:
            row = {**row, "model_patch": new_patch}
        updated.append(json.dumps(row, ensure_ascii=False))
    pred_path.write_text("\n".join(updated) + "\n", encoding="utf-8")


def _reorder_json_keys(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _reorder_json_keys(obj[k]) for k in reversed(sorted(obj.keys()))}
    if isinstance(obj, list):
        return [_reorder_json_keys(x) for x in obj]
    return obj


def run_r7_minimal_counterexamples() -> list[dict[str, Any]]:
    """Execute the two minimal R7 whitespace/CRLF counterexamples under real `git apply --whitespace=nowarn`."""
    base_tree = {"target.txt": b"old\n"}
    patch_a = (
        "diff --git a/target.txt b/target.txt\n"
        "--- a/target.txt\n"
        "+++ b/target.txt\n"
        "@@ -1 +1 @@\n"
        "-old\n"
        "+ABC\n"
    )
    patch_b_space = (
        "diff --git a/target.txt b/target.txt\n"
        "--- a/target.txt\n"
        "+++ b/target.txt\n"
        "@@ -1 +1 @@\n"
        "-old\n"
        "+ABC \n"
    )
    patch_b_crlf = (
        "diff --git a/target.txt b/target.txt\n"
        "--- a/target.txt\n"
        "+++ b/target.txt\n"
        "@@ -1 +1 @@\n"
        "-old\n"
        "+ABC\r\n"
    )
    apply_a = apply_patch_to_base_tree(base_tree, patch_a, apply_config=APPLY_CONFIG)
    if not apply_a["applied"]:
        raise RuntimeError(f"Counterexample patch_a failed to apply: {apply_a}")

    results: list[dict[str, Any]] = []
    for ce_id, desc, patch_b in (
        ("CE01_trailing_space_in_hunk", "ABC\\n vs ABC \\n under git apply --whitespace=nowarn", patch_b_space),
        ("CE02_crlf_in_hunk", "ABC\\n vs ABC\\r\\n under git apply --whitespace=nowarn", patch_b_crlf),
    ):
        apply_b = apply_patch_to_base_tree(base_tree, patch_b, apply_config=APPLY_CONFIG)
        if not apply_b["applied"]:
            raise RuntimeError(f"Counterexample {ce_id} failed to apply: {apply_b}")
        post_tree_equal = apply_a["post_apply_tree_sha256"] == apply_b["post_apply_tree_sha256"]
        legacy_rstrip_collision = legacy_rstrip_patch_sha256(patch_a) == legacy_rstrip_patch_sha256(patch_b)
        transport_collision = canonical_patch_sha256(patch_a) == canonical_patch_sha256(patch_b)
        results.append({
            "counterexample_id": ce_id,
            "description": desc,
            "apply_config": list(APPLY_CONFIG),
            "base_tree_sha256": apply_a["base_tree_sha256"],
            "patch_a_post_apply_tree_sha256": apply_a["post_apply_tree_sha256"],
            "patch_b_post_apply_tree_sha256": apply_b["post_apply_tree_sha256"],
            "post_apply_tree_equal": post_tree_equal,
            "legacy_rstrip_false_equivalence": legacy_rstrip_collision and not post_tree_equal,
            "r7_transport_hash_collision": transport_collision,
            "r7_verdict_with_base_tree": "ADMIT" if post_tree_equal else "REJECT",
            "r7_verdict_without_base_tree": (
                "UNKNOWN"
                if (not transport_collision and legacy_rstrip_collision)
                else ("ADMIT" if transport_collision else "REJECT")
            ),
        })
    return results


def seal_v2_suite_capsule(root: Path, out_path: Path | None = None) -> Path:
    """Run live resealed S09 + N01 re-adjudication + N01b/N02/N03 + control_witnessed on all 13 seeds."""
    sem = json.loads((root / SEMANTIC_SRC).read_text(encoding="utf-8"))
    controls = sorted(
        [c for c in sem["cases"] if c["operator"] == "control"],
        key=lambda x: x["seed_run_id"],
    )
    if len(controls) != 13:
        raise ValueError(f"Expected 13 confirmation control seeds, got {len(controls)}")

    counterexamples = run_r7_minimal_counterexamples()

    repo_root = root.parent
    cases_out: list[dict[str, Any]] = []
    blind_s09: list[dict[str, Any]] = []
    blind_benign: list[dict[str, Any]] = []
    blind_controls: list[dict[str, Any]] = []
    blind_n01_hunk_ws: list[dict[str, Any]] = []
    legacy_v31_n01_apply_audit: list[dict[str, Any]] = []
    seed_patch_info: dict[str, dict[str, Any]] = {}

    with tempfile.TemporaryDirectory(prefix="cactus_v2_suite_") as tmp:
        tmp_root = Path(tmp)
        for idx, ctrl in enumerate(controls, 1):
            seed_id = ctrl["seed_run_id"]
            seed_dir = root / "experiments/runs" / seed_id
            if not seed_dir.is_dir():
                raise FileNotFoundError(f"Seed bundle missing: {seed_dir}")

            orig_raw = json.loads((seed_dir / "raw/result.json").read_text(encoding="utf-8"))
            task_id = str(orig_raw["data"]["task_id"])
            orig_patch = extract_task_patch(seed_dir, task_id)
            if orig_patch is None:
                raise ValueError(f"Missing original prediction patch for seed {seed_id}")

            base_tree = reconstruct_minimal_base_tree(orig_patch)
            orig_apply = apply_patch_to_base_tree(base_tree, orig_patch, apply_config=APPLY_CONFIG)
            if not orig_apply["applied"] or not orig_apply["post_apply_tree_sha256"]:
                raise RuntimeError(f"Seed {seed_id} ({task_id}) original patch failed git apply: {orig_apply}")

            # Audit literal v3.1 N01 (trailing spaces on ALL lines + CRLF) against real git apply
            v31_literal_n01 = "\r\n".join(ln + "  " for ln in orig_patch.replace("\r\n", "\n").split("\n")) + "\r\n"
            v31_literal_apply = apply_patch_to_base_tree(base_tree, v31_literal_n01, apply_config=APPLY_CONFIG)
            legacy_v31_n01_apply_audit.append({
                "seed_run_id": seed_id,
                "task_id": task_id,
                "git_apply_succeeded": bool(v31_literal_apply["applied"]),
                "post_apply_tree_matches_orig": (
                    v31_literal_apply["post_apply_tree_sha256"] == orig_apply["post_apply_tree_sha256"]
                ),
                "legacy_rstrip_collided": legacy_rstrip_patch_sha256(v31_literal_n01) == legacy_rstrip_patch_sha256(orig_patch),
            })

            reports_seed = [p for p in sorted((seed_dir / "evaluation").glob("*.json")) if p.name != "patch_witness.json"]
            if len(reports_seed) != 1:
                raise ValueError(f"Expected 1 evaluation report for {seed_id}, got {len(reports_seed)}")
            seed_report_sha = sha256_file(reports_seed[0])

            seed_patch_info[seed_id] = {
                "raw_sha": hashlib.sha256(orig_patch.encode("utf-8")).hexdigest(),
                "transport_sha": canonical_patch_sha256(orig_patch),
                "base_tree": base_tree,
                "base_tree_sha": orig_apply["base_tree_sha256"],
                "post_apply_tree_sha": orig_apply["post_apply_tree_sha256"],
                "report_sha": seed_report_sha,
            }

            base_contract = copy.deepcopy(ctrl["contract"])
            base_auth = copy.deepcopy(ctrl["authorization"])

            operators = (
                ("control_witnessed", "control", "ADMIT", "ADMIT", None),
                ("S09_same_task_patch_swap", "fault_mutation", "REJECT", "REJECT", "patch_post_apply_tree_mismatch"),
                ("N01_hunk_whitespace_semantic_diff", "whitespace_false_equiv_control", "REJECT", "UNKNOWN", "patch_post_apply_tree_mismatch"),
                ("N01b_benign_transport_preamble", "benign_control", "ADMIT", "ADMIT", None),
                ("N02_json_key_reorder", "benign_control", "ADMIT", "ADMIT", None),
                ("N03_equivalent_duplicate_images", "benign_control", "ADMIT", "ADMIT", None),
            )

            for op_name, category, exp_with_tree, exp_without_tree, exp_reason_with_tree in operators:
                case_dir = tmp_root / f"{op_name}_{idx:02d}" / seed_id
                shutil.copytree(seed_dir, case_dir)
                contract = copy.deepcopy(base_contract)
                auth = copy.deepcopy(base_auth)

                # Attach joint witness bound to original evaluated patch, base tree, apply config, post-apply tree, and report
                witness_rec = _write_joint_witness(
                    case_dir,
                    task_id,
                    orig_patch,
                    base_tree_sha256=orig_apply["base_tree_sha256"],
                    post_apply_tree_sha256=orig_apply["post_apply_tree_sha256"],
                    report_sha256=seed_report_sha,
                )

                cand_patch = orig_patch
                if op_name == "S09_same_task_patch_swap":
                    cand_patch = _build_swapped_same_task_patch(task_id, orig_patch)
                    _rewrite_prediction_patch(case_dir, task_id, cand_patch)
                elif op_name == "N01_hunk_whitespace_semantic_diff":
                    cand_patch = _build_hunk_plus_whitespace_patch(orig_patch)
                    _rewrite_prediction_patch(case_dir, task_id, cand_patch)
                elif op_name == "N01b_benign_transport_preamble":
                    cand_patch = _build_benign_transport_preamble_patch(orig_patch, task_id)
                    _rewrite_prediction_patch(case_dir, task_id, cand_patch)
                elif op_name == "N02_json_key_reorder":
                    for rel in ("resolved_config.json", "raw/result.json"):
                        p = case_dir / rel
                        reordered = _reorder_json_keys(json.loads(p.read_text(encoding="utf-8")))
                        p.write_text(json.dumps(reordered, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                    contract = _reorder_json_keys(contract)
                elif op_name == "N03_equivalent_duplicate_images":
                    suffix = "." + task_id.replace("__", "_1776_").lower()
                    matched_keys = [
                        k for k, v in contract.get("images", {}).items()
                        if str(v.get("repository", "")).lower().endswith(suffix)
                    ]
                    if len(matched_keys) != 1:
                        raise ValueError(f"Expected 1 contract image match for {task_id}, got {len(matched_keys)}")
                    dup_key = matched_keys[0] + "_dup_equivalent"
                    contract["images"][dup_key] = copy.deepcopy(contract["images"][matched_keys[0]])
                    auth["contract_sha256"] = hashlib.sha256(
                        canonical_json(contract).encode("utf-8")
                    ).hexdigest()

                _reseal_bundle(case_dir, contract)

                cand_apply = apply_patch_to_base_tree(base_tree, cand_patch, apply_config=APPLY_CONFIG)
                if not cand_apply["applied"] or not cand_apply["post_apply_tree_sha256"]:
                    raise RuntimeError(f"Candidate patch failed git apply for {op_name}/{seed_id}: {cand_apply}")
                cand_post_tree_sha = cand_apply["post_apply_tree_sha256"]
                post_tree_equal = cand_post_tree_sha == orig_apply["post_apply_tree_sha256"]
                legacy_rstrip_equal = legacy_rstrip_patch_sha256(cand_patch) == witness_rec["legacy_rstrip_patch_sha256"]

                # Extract pure objective artifact primitives (ZERO labels, ZERO precomputed reasons)
                prim = extract_objective_bundle_primitives(
                    repo_root,
                    case_dir,
                    contract,
                    authorization=auth,
                    candidate_post_apply_tree_sha256=cand_post_tree_sha,
                )

                # Evaluate frozen v1 and R7-hardened v2 (strict WITH base tree, strict WITHOUT base tree, audit WITH base tree)
                t0 = time.perf_counter()
                dec_v1 = evaluate_admission(repo_root, case_dir, contract, authorization=auth)
                v1_ms = (time.perf_counter() - t0) * 1000.0

                t1 = time.perf_counter()
                dec_v2_tree = evaluate_admission_v2(
                    repo_root,
                    case_dir,
                    contract,
                    authorization=auth,
                    strict_witness=True,
                    candidate_post_apply_tree_sha256=cand_post_tree_sha,
                )
                v2_ms = (time.perf_counter() - t1) * 1000.0

                dec_v2_notree = evaluate_admission_v2(
                    repo_root,
                    case_dir,
                    contract,
                    authorization=auth,
                    strict_witness=True,
                    candidate_post_apply_tree_sha256=None,
                )

                dec_v2_audit = evaluate_admission_v2(
                    repo_root,
                    case_dir,
                    contract,
                    authorization=auth,
                    strict_witness=False,
                    candidate_post_apply_tree_sha256=cand_post_tree_sha,
                )

                case_id = f"{op_name}-{idx:03d}"
                # Store blind primitives strictly without operator/mutation labels; parity key uses opaque SHA-256 index
                opaque_ref = hashlib.sha256(f"{seed_id}|{op_name}".encode("utf-8")).hexdigest()[:16]
                prim_with_ref = {"opaque_case_ref": opaque_ref, **prim}
                if op_name == "S09_same_task_patch_swap":
                    blind_s09.append(prim_with_ref)
                elif category == "benign_control":
                    blind_benign.append(prim_with_ref)
                elif op_name == "control_witnessed":
                    blind_controls.append(prim_with_ref)
                elif op_name == "N01_hunk_whitespace_semantic_diff":
                    blind_n01_hunk_ws.append(prim_with_ref)

                reports = [p for p in sorted((case_dir / "evaluation").glob("*.json")) if p.name != "patch_witness.json"]
                rep_obj = json.loads(reports[0].read_text(encoding="utf-8")) if len(reports) == 1 else {}
                eval_ok = valid_evaluator(rep_obj, task_id)
                pol_a = bool(dec_v1["integrity_passed"]) and eval_ok
                driver_ok = "contract_driver_source_hash_mismatch" not in dec_v1["reasons"]
                pol_b = pol_a and driver_ok

                cases_out.append({
                    "case_id": case_id,
                    "opaque_case_ref": opaque_ref,
                    "seed_run_id": seed_id,
                    "task_id": task_id,
                    "operator": op_name,
                    "category": category,
                    "expected_v2_verdict3_with_base_tree": exp_with_tree,
                    "expected_v2_verdict3_without_base_tree": exp_without_tree,
                    "expected_v2_admitted": exp_with_tree == "ADMIT",
                    "expected_v2_reason": exp_reason_with_tree,
                    "bundle_tree_sha256": tree_hash(case_dir),
                    "witness_joint_sha256": witness_rec["joint_witness_sha256"],
                    "witness_canonical_patch_sha256": witness_rec["transport_patch_sha256"],
                    "base_tree_sha256": orig_apply["base_tree_sha256"],
                    "witness_post_apply_tree_sha256": orig_apply["post_apply_tree_sha256"],
                    "candidate_post_apply_tree_sha256": cand_post_tree_sha,
                    "post_apply_tree_equal": post_tree_equal,
                    "legacy_rstrip_equal": legacy_rstrip_equal,
                    "integrity_passed": bool(dec_v1["integrity_passed"]),
                    "evaluator_valid": bool(eval_ok),
                    "resolved": bool(dec_v1["resolved"]),
                    "policy_a_admitted": pol_a,
                    "policy_b_admitted": pol_b,
                    "policy_c_v1": {
                        "admitted": bool(dec_v1["admitted"]),
                        "stage": dec_v1["stage"],
                        "reasons": sorted(dec_v1["reasons"]),
                        "elapsed_ms": round(v1_ms, 3),
                    },
                    "policy_c_v2": {
                        "verdict3": dec_v2_tree["verdict3"],
                        "admitted": bool(dec_v2_tree["admitted"]),
                        "stage": dec_v2_tree["stage"],
                        "reasons": sorted(dec_v2_tree["reasons"]),
                        "unknown_reasons": sorted(dec_v2_tree["unknown_reasons"]),
                        "audit_notes": sorted(dec_v2_tree["audit_notes"]),
                        "witness_status": dec_v2_tree["witness_status"],
                        "elapsed_ms": round(v2_ms, 3),
                    },
                    "policy_c_v2_no_base_tree": {
                        "verdict3": dec_v2_notree["verdict3"],
                        "admitted": bool(dec_v2_notree["admitted"]),
                        "stage": dec_v2_notree["stage"],
                        "reasons": sorted(dec_v2_notree["reasons"]),
                        "unknown_reasons": sorted(dec_v2_notree["unknown_reasons"]),
                        "witness_status": dec_v2_notree["witness_status"],
                    },
                    "policy_c_v2_audit": {
                        "verdict3": dec_v2_audit["verdict3"],
                        "admitted": bool(dec_v2_audit["admitted"]),
                        "reasons": sorted(dec_v2_audit["reasons"]),
                        "unknown_reasons": sorted(dec_v2_audit["unknown_reasons"]),
                    },
                })

    # Extract pure objective primitives directly from the 104 on-disk S01-S08 resealed bundles
    blind_s01_s08: list[dict[str, Any]] = []
    formal_s01_s08_verdicts: list[dict[str, Any]] = []
    for c in sem["cases"]:
        if c["operator"] == "control":
            continue
        bpath = root / c["bundle_path"]
        if not bpath.is_dir():
            raise FileNotFoundError(f"On-disk semantic bundle missing: {bpath}")
        sinfo = seed_patch_info[c["seed_run_id"]]
        prim = extract_objective_bundle_primitives(
            repo_root,
            bpath,
            c["contract"],
            authorization=c["authorization"],
            base_tree=sinfo["base_tree"],
            apply_config=APPLY_CONFIG,
        )
        # Note: on-disk S01-S08 bundles predate witness/patch_witness.json; evaluate formal C-v2 in BOTH strict and audit modes
        dec_strict = evaluate_admission_v2(
            repo_root,
            bpath,
            c["contract"],
            authorization=c["authorization"],
            strict_witness=True,
        )
        dec_audit = evaluate_admission_v2(
            repo_root,
            bpath,
            c["contract"],
            authorization=c["authorization"],
            strict_witness=False,
        )
        opaque_ref = hashlib.sha256(f"{c['seed_run_id']}|{c['operator']}".encode("utf-8")).hexdigest()[:16]
        blind_s01_s08.append({"opaque_case_ref": opaque_ref, **prim})
        formal_s01_s08_verdicts.append({
            "opaque_case_ref": opaque_ref,
            "operator": c["operator"],
            "seed_run_id": c["seed_run_id"],
            "formal_v2_strict_verdict3": dec_strict["verdict3"],
            "formal_v2_audit_verdict3": dec_audit["verdict3"],
        })

    v1_times = sorted(float(c["policy_c_v1"]["elapsed_ms"]) for c in cases_out)
    v2_times = sorted(float(c["policy_c_v2"]["elapsed_ms"]) for c in cases_out)
    mid = len(v2_times) // 2

    blind_capsule = {
        "schema_version": "2.0",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sanitization_note": "Pure objective file/hash/JSON/post-apply-tree artifact primitives extracted directly from on-disk resealed bundles; ZERO operator labels, ZERO precomputed admission reasons, ZERO workstation paths.",
        "admission_v1_sha256": sha256_file(root / ADMISSION_V1_RELPATH),
        "admission_v2_sha256": sha256_file(root / ADMISSION_V2_RELPATH),
        "file_level_latency_ms": {
            "sample_count": len(cases_out),
            "v1_mean_ms": round(sum(v1_times) / len(v1_times), 2),
            "v1_median_ms": round(v1_times[mid], 2),
            "v2_mean_ms": round(sum(v2_times) / len(v2_times), 2),
            "v2_median_ms": round(v2_times[mid], 2),
        },
        "cohorts": {
            "prospective_valid_13": blind_controls,
            "faults_117": blind_s01_s08 + blind_s09,
            "benign_39": blind_benign,
            "n01_hunk_whitespace_13": blind_n01_hunk_ws,
        },
    }
    blind_text = json.dumps(blind_capsule, indent=2, ensure_ascii=False) + "\n"
    if "/home/" in blind_text or "/media/" in blind_text or "winbot" in blind_text.lower():
        raise ValueError("Workstation path leaked into blind_baseline_primitives.json")
    blind_target = (root / BLIND_CAPSULE_RELPATH).resolve()
    blind_target.parent.mkdir(parents=True, exist_ok=True)
    blind_target.write_text(blind_text, encoding="utf-8")

    capsule = {
        "schema_version": "2.0",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sanitization_note": "De-identified live execution projection of R7 counterexamples, S09, N01 re-adjudication, N01b/N02/N03, and control_witnessed on 13 confirmation seeds; zero workstation paths.",
        "seed_count": len(controls),
        "apply_config": list(APPLY_CONFIG),
        "admission_v1_sha256": sha256_file(root / ADMISSION_V1_RELPATH),
        "admission_v2_sha256": sha256_file(root / ADMISSION_V2_RELPATH),
        "file_level_latency_ms": blind_capsule["file_level_latency_ms"],
        "r7_counterexamples": counterexamples,
        "legacy_v31_n01_literal_apply_audit": {
            "total": len(legacy_v31_n01_apply_audit),
            "git_apply_succeeded": sum(int(x["git_apply_succeeded"]) for x in legacy_v31_n01_apply_audit),
            "post_apply_tree_matches_orig": sum(int(x["post_apply_tree_matches_orig"]) for x in legacy_v31_n01_apply_audit),
            "legacy_rstrip_false_equivalences": sum(
                int(x["legacy_rstrip_collided"] and not x["post_apply_tree_matches_orig"])
                for x in legacy_v31_n01_apply_audit
            ),
            "rows": legacy_v31_n01_apply_audit,
        },
        "formal_s01_s08_verdicts": formal_s01_s08_verdicts,
        "cases": cases_out,
    }
    text = json.dumps(capsule, indent=2, ensure_ascii=False) + "\n"
    if "/home/" in text or "/media/" in text or "winbot" in text.lower():
        raise ValueError("Workstation path leaked into v2_suite_projection.json")
    target = (out_path or (root / CAPSULE_RELPATH)).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return target


def summarize_v2_suite(root: Path, *, capsule_path: Path | None = None) -> dict[str, Any]:
    cap_path = (capsule_path or (root / CAPSULE_RELPATH)).resolve()
    cap = json.loads(cap_path.read_text(encoding="utf-8"))
    cases = cap["cases"]

    by_op: dict[str, dict[str, Any]] = {}
    for c in cases:
        op = c["operator"]
        entry = by_op.setdefault(
            op,
            {
                "operator": op,
                "category": c["category"],
                "total": 0,
                "integrity_passed": 0,
                "post_apply_tree_equal": 0,
                "legacy_rstrip_equal": 0,
                "policy_a_admitted": 0,
                "policy_b_admitted": 0,
                "policy_c_v1_admitted": 0,
                "policy_c_v1_rejected": 0,
                "policy_c_v2_admitted": 0,
                "policy_c_v2_rejected": 0,
                "policy_c_v2_unknown": 0,
                "policy_c_v2_notree_admitted": 0,
                "policy_c_v2_notree_rejected": 0,
                "policy_c_v2_notree_unknown": 0,
                "v2_expected_matches": 0,
                "v1_reasons": Counter(),
                "v2_reasons": Counter(),
                "v2_notree_reasons": Counter(),
                "v1_ms_sum": 0.0,
                "v2_ms_sum": 0.0,
            },
        )
        entry["total"] += 1
        entry["integrity_passed"] += int(c["integrity_passed"])
        entry["post_apply_tree_equal"] += int(c.get("post_apply_tree_equal", False))
        entry["legacy_rstrip_equal"] += int(c.get("legacy_rstrip_equal", False))
        entry["policy_a_admitted"] += int(c["policy_a_admitted"])
        entry["policy_b_admitted"] += int(c["policy_b_admitted"])
        entry["policy_c_v1_admitted"] += int(c["policy_c_v1"]["admitted"])
        entry["policy_c_v1_rejected"] += int(not c["policy_c_v1"]["admitted"])
        entry["policy_c_v2_admitted"] += int(c["policy_c_v2"]["verdict3"] == "ADMIT")
        entry["policy_c_v2_rejected"] += int(c["policy_c_v2"]["verdict3"] == "REJECT")
        entry["policy_c_v2_unknown"] += int(c["policy_c_v2"]["verdict3"] == "UNKNOWN")
        nt = c["policy_c_v2_no_base_tree"]
        entry["policy_c_v2_notree_admitted"] += int(nt["verdict3"] == "ADMIT")
        entry["policy_c_v2_notree_rejected"] += int(nt["verdict3"] == "REJECT")
        entry["policy_c_v2_notree_unknown"] += int(nt["verdict3"] == "UNKNOWN")
        matched = (
            c["policy_c_v2"]["verdict3"] == c["expected_v2_verdict3_with_base_tree"]
            and nt["verdict3"] == c["expected_v2_verdict3_without_base_tree"]
            and (c["expected_v2_reason"] is None or c["expected_v2_reason"] in c["policy_c_v2"]["reasons"])
        )
        entry["v2_expected_matches"] += int(matched)
        entry["v1_reasons"][",".join(c["policy_c_v1"]["reasons"]) or "NONE"] += 1
        entry["v2_reasons"][",".join(c["policy_c_v2"]["reasons"] or c["policy_c_v2"]["unknown_reasons"]) or "NONE"] += 1
        entry["v2_notree_reasons"][",".join(nt["reasons"] or nt["unknown_reasons"]) or "NONE"] += 1
        entry["v1_ms_sum"] += float(c["policy_c_v1"]["elapsed_ms"])
        entry["v2_ms_sum"] += float(c["policy_c_v2"]["elapsed_ms"])

    op_summaries = {}
    for op, d in sorted(by_op.items()):
        op_summaries[op] = {
            **{
                k: v for k, v in d.items()
                if k not in ("v1_reasons", "v2_reasons", "v2_notree_reasons", "v1_ms_sum", "v2_ms_sum")
            },
            "v1_reason_profiles": dict(d["v1_reasons"]),
            "v2_reason_profiles": dict(d["v2_reasons"]),
            "v2_notree_reason_profiles": dict(d["v2_notree_reasons"]),
            "v1_mean_ms": round(d["v1_ms_sum"] / d["total"], 3),
            "v2_mean_ms": round(d["v2_ms_sum"] / d["total"], 3),
        }

    benign_ops = ("N01b_benign_transport_preamble", "N02_json_key_reorder", "N03_equivalent_duplicate_images")
    benign_total = sum(op_summaries[o]["total"] for o in benign_ops)
    benign_v1_false_reject = sum(op_summaries[o]["policy_c_v1_rejected"] for o in benign_ops)
    benign_v2_false_reject = sum(op_summaries[o]["policy_c_v2_rejected"] for o in benign_ops)
    s09 = op_summaries["S09_same_task_patch_swap"]
    n01_ws = op_summaries["N01_hunk_whitespace_semantic_diff"]
    ce_rows = cap.get("r7_counterexamples", [])

    return {
        "schema_version": "2.0",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "task_id": "T17-16",
        "capsule_path": CAPSULE_RELPATH.as_posix(),
        "capsule_sha256": sha256_file(cap_path),
        "admission_v1_sha256": cap["admission_v1_sha256"],
        "admission_v2_sha256": cap["admission_v2_sha256"],
        "r7_counterexamples": ce_rows,
        "legacy_v31_n01_literal_apply_audit": {
            k: v for k, v in cap["legacy_v31_n01_literal_apply_audit"].items() if k != "rows"
        },
        "headline": {
            "s09_total": s09["total"],
            "s09_detected_policy_a": s09["total"] - s09["policy_a_admitted"],
            "s09_detected_policy_b": s09["total"] - s09["policy_b_admitted"],
            "s09_detected_policy_c_v1": s09["policy_c_v1_rejected"],
            "s09_detected_policy_c_v2": s09["policy_c_v2_rejected"],
            "benign_n01_n03_total": benign_total,
            "benign_n01_n03_v1_false_rejections": benign_v1_false_reject,
            "benign_n01_n03_v2_false_rejections": benign_v2_false_reject,
            "n01_hunk_whitespace_total": n01_ws["total"],
            "n01_hunk_whitespace_post_apply_equal": n01_ws["post_apply_tree_equal"],
            "n01_hunk_whitespace_legacy_rstrip_false_equivalences": n01_ws["legacy_rstrip_equal"],
            "n01_hunk_whitespace_v2_with_tree_rejected": n01_ws["policy_c_v2_rejected"],
            "n01_hunk_whitespace_v2_without_tree_unknown": n01_ws["policy_c_v2_notree_unknown"],
            "n01_hunk_whitespace_v2_false_equivalences": n01_ws["policy_c_v2_admitted"] + n01_ws["policy_c_v2_notree_admitted"],
            "r7_counterexamples_total": len(ce_rows),
            "r7_counterexamples_legacy_false_equiv": sum(int(x["legacy_rstrip_false_equivalence"]) for x in ce_rows),
            "r7_counterexamples_r7_false_equiv": sum(int(x["r7_transport_hash_collision"]) for x in ce_rows),
            "control_witnessed_total": op_summaries["control_witnessed"]["total"],
            "control_witnessed_v2_admitted": op_summaries["control_witnessed"]["policy_c_v2_admitted"],
            **(cap.get("file_level_latency_ms") or {}),
        },
        "by_operator": op_summaries,
    }


def write_outputs(summary: dict[str, Any], out_dir: Path) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "emse_r3_v2_suite.json"
    csv_path = out_dir / "emse_r3_v2_suite.csv"
    json_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    cols = [
        "operator", "category", "total", "integrity_passed",
        "post_apply_tree_equal", "legacy_rstrip_equal",
        "policy_a_admitted", "policy_b_admitted",
        "policy_c_v1_admitted", "policy_c_v1_rejected",
        "policy_c_v2_admitted", "policy_c_v2_rejected", "policy_c_v2_unknown",
        "policy_c_v2_notree_admitted", "policy_c_v2_notree_rejected", "policy_c_v2_notree_unknown",
        "v1_mean_ms", "v2_mean_ms",
    ]
    with csv_path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for row in summary["by_operator"].values():
            w.writerow({k: row[k] for k in cols})
    return {"json": json_path, "csv": csv_path}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--out-dir", type=Path, default=None)
    parser.add_argument("--seal-capsule", action="store_true")
    args = parser.parse_args()

    root = args.root.resolve()
    out_dir = (args.out_dir or (root / "experiments/derived")).resolve()
    if args.seal_capsule:
        cpath = seal_v2_suite_capsule(root)
        print(f"sealed_capsule: {cpath} sha256={sha256_file(cpath)}")
    summary = summarize_v2_suite(root)
    paths = write_outputs(summary, out_dir)
    for k, p in paths.items():
        print(f"{k}: {p} sha256={sha256_file(p)}")
    print("headline:", json.dumps(summary["headline"], ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
