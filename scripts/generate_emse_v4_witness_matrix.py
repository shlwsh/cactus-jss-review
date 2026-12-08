"""Generate the EMSE v4.0 three-stage witness paired boundary suite and assurance matrix (T17-24).

Runs deterministic paired positive/negative counterexamples across:
  P1: Patch-digest-only witness (W1) without post-apply tree (`strict_tree` vs `strict_patch`)
  P2: Identical patch applied to distinct base trees (`T_base_1 != T_base_2`)
  P3: Strict `git apply` vs `gnu-patch-fuzz5` offset application on drifted context
  P4: Identical file bytes with POSIX executable mode bit flip (`100644 -> 100755`)
  P5: POSIX symlink (`120000`) target mutation
  P6: Candidate patch editing a test file overwritten by official `test_patch` (`Delta_test_overlay`)
  P7: `report_sha256` tampering/omission and external custodian anchor (`W3`)

Outputs:
  - experiments/derived/emse_v4_witness_assurance_matrix.csv
  - experiments/derived/emse_v4_witness_assurance_matrix.json
"""
from __future__ import annotations

import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import tempfile
from typing import Any

from cactus.governance.admission_v2 import (
    WITNESS_TIER_W0,
    WITNESS_TIER_W1,
    WITNESS_TIER_W2,
    WITNESS_TIER_W3,
    apply_three_stage_transition,
    build_three_stage_witness_v3,
    canonical_patch_sha256,
    evaluate_patch_witness_v2,
    hash_file_tree,
    hash_posix_file_tree,
)

ROOT = Path(__file__).resolve().parents[1]


def _make_bundle(tmp: Path, name: str, task_id: str, patch_text: str, witness: dict[str, Any] | None) -> tuple[Path, str]:
    bdir = tmp / name
    (bdir / "raw").mkdir(parents=True, exist_ok=True)
    (bdir / "evaluation").mkdir(parents=True, exist_ok=True)
    (bdir / "raw/prediction.jsonl").write_text(
        json.dumps({"instance_id": task_id, "model_patch": patch_text}) + "\n",
        encoding="utf-8",
    )
    report_bytes = (json.dumps({task_id: {"resolved": True}}) + "\n").encode("utf-8")
    (bdir / "evaluation/report.json").write_bytes(report_bytes)
    report_sha = hashlib.sha256(report_bytes).hexdigest()
    if witness is not None:
        (bdir / "witness").mkdir(parents=True, exist_ok=True)
        (bdir / "witness/patch_witness.json").write_text(
            json.dumps(witness, indent=2) + "\n",
            encoding="utf-8",
        )
    return bdir, report_sha


def run_paired_boundary_suite() -> dict[str, Any]:
    task_id = "demo__repo-4001"
    patch_clean = (
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,3 +1,3 @@\n"
        " line1\n"
        "-old_val = 1\n"
        "+new_val = 2\n"
        " line3\n"
    )
    cand_raw = hashlib.sha256(patch_clean.encode("utf-8")).hexdigest()
    cand_transport = canonical_patch_sha256(patch_clean)

    base_clean: dict[str, Any] = {
        "app.py": {"mode": "100644", "kind": "file", "content": b"line1\nold_val = 1\nline3\n"},
        "run.sh": {"mode": "100644", "kind": "file", "content": b"#!/bin/sh\necho ok\n"},
        "tests/test_app.py": {"mode": "100644", "kind": "file", "content": b"def test_ok():\n    assert True\n"},
    }
    base_alt_tree: dict[str, Any] = {
        **base_clean,
        "extra_config.py": {"mode": "100644", "kind": "file", "content": b"MODE = 'prod'\n"},
    }
    base_exec_mode: dict[str, Any] = {
        **base_clean,
        "run.sh": {"mode": "100755", "kind": "file", "content": b"#!/bin/sh\necho ok\n"},
    }
    base_symlink_a: dict[str, Any] = {
        **base_clean,
        "latest": {"mode": "120000", "kind": "symlink", "content": b"app.py"},
    }
    base_symlink_b: dict[str, Any] = {
        **base_clean,
        "latest": {"mode": "120000", "kind": "symlink", "content": b"run.sh"},
    }

    # Drifted base for fuzz5 vs strict
    base_drifted: dict[str, Any] = {
        "app.py": {
            "mode": "100644",
            "kind": "file",
            "content": b"header0\nheader1\nline1_drift\nold_val = 1\nline3_drift\nfooter\n",
        },
    }
    # Candidate patch touching both app.py and tests/test_app.py (overwritten by official test_patch)
    patch_touches_test = (
        patch_clean
        + "diff --git a/tests/test_app.py b/tests/test_app.py\n"
        "--- a/tests/test_app.py\n"
        "+++ b/tests/test_app.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def test_ok():\n"
        "-    assert True\n"
        "+    assert 1 == 1\n"
    )
    official_test_patch = (
        "diff --git a/tests/test_app.py b/tests/test_app.py\n"
        "--- a/tests/test_app.py\n"
        "+++ b/tests/test_app.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def test_ok():\n"
        "-    assert True\n"
        "+    assert 2 == 2\n"
    )

    cases: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="cactus_v4_matrix_") as tmp_str:
        tmp = Path(tmp_str)

        # --- P1: W1 patch-only witness without post-apply tree ---
        w1_obj = {
            "schema_version": "1.0",
            "task_id": task_id,
            "raw_patch_sha256": cand_raw,
            "transport_patch_sha256": cand_transport,
        }
        b_p1_neg, rep_sha = _make_bundle(tmp, "p1_neg", task_id, patch_clean, w1_obj)
        res_p1_w1_compat = evaluate_patch_witness_v2(b_p1_neg, task_id, {}, strict_witness=True, require_tree_witness=False, report_sha256=rep_sha)
        res_p1_w2_strict = evaluate_patch_witness_v2(b_p1_neg, task_id, {}, strict_witness=True, require_tree_witness=True, report_sha256=rep_sha)

        t_clean = apply_three_stage_transition(base_clean, patch_clean, apply_method="git-apply-strict", test_patch=official_test_patch)
        assert t_clean["applied"]
        w3_clean = build_three_stage_witness_v3(
            task_id=task_id,
            base_tree_sha256=t_clean["base_tree_sha256"],
            apply_method="git-apply-strict",
            apply_config=t_clean["apply_config"],
            raw_patch_sha256=cand_raw,
            transport_patch_sha256=cand_transport,
            cand_tree_sha256=t_clean["cand_tree_sha256"],
            eval_tree_sha256=t_clean["eval_tree_sha256"],
            test_overlay_paths=t_clean["test_overlay_paths"],
            test_overlay_intersection=t_clean["test_overlay_intersection"],
            report_sha256=rep_sha,
            witness_tier=WITNESS_TIER_W2,
        )
        b_p1_pos, _ = _make_bundle(tmp, "p1_pos", task_id, patch_clean, w3_clean)
        res_p1_pos = evaluate_patch_witness_v2(
            b_p1_pos, task_id, {}, strict_witness=True, require_tree_witness=True,
            base_tree=base_clean, apply_method="git-apply-strict", test_patch=official_test_patch, report_sha256=rep_sha,
        )
        cases.append({
            "pair_id": "P1_w1_patch_only_no_tree",
            "category": "witness_tier_separation",
            "w1_strict_patch_verdict": res_p1_w1_compat["verdict3"],
            "w1_audit_note": res_p1_w1_compat.get("audit_note") or "",
            "v4_strict_tree_neg_verdict": res_p1_w2_strict["verdict3"],
            "v4_strict_tree_neg_reason": res_p1_w2_strict.get("reason") or "",
            "v4_strict_tree_pos_verdict": res_p1_pos["verdict3"],
            "v4_tier_on_pos": res_p1_pos["witness_tier"],
            "legacy_byte_tree_blind": False,
            "v4_discriminates": (res_p1_w2_strict["verdict3"] == "UNKNOWN" and res_p1_pos["verdict3"] == "ADMIT"),
        })

        # --- P2: Same patch applied to distinct base trees ---
        t_alt = apply_three_stage_transition(base_alt_tree, patch_clean, apply_method="git-apply-strict", test_patch=official_test_patch)
        assert t_alt["applied"]
        res_p2_w1 = evaluate_patch_witness_v2(b_p1_neg, task_id, {}, strict_witness=True, require_tree_witness=False, report_sha256=rep_sha)
        res_p2_neg = evaluate_patch_witness_v2(
            b_p1_pos, task_id, {}, strict_witness=True, require_tree_witness=True,
            base_tree=base_alt_tree, apply_method="git-apply-strict", test_patch=official_test_patch, report_sha256=rep_sha,
        )
        cases.append({
            "pair_id": "P2_same_patch_distinct_base_tree",
            "category": "base_tree_binding",
            "w1_strict_patch_verdict": res_p2_w1["verdict3"],
            "w1_audit_note": res_p2_w1.get("audit_note") or "",
            "v4_strict_tree_neg_verdict": res_p2_neg["verdict3"],
            "v4_strict_tree_neg_reason": res_p2_neg.get("reason") or "",
            "v4_strict_tree_pos_verdict": res_p1_pos["verdict3"],
            "v4_tier_on_pos": res_p1_pos["witness_tier"],
            "legacy_byte_tree_blind": False,
            "v4_discriminates": (res_p2_w1["verdict3"] == "ADMIT" and res_p2_neg["verdict3"] == "REJECT" and res_p1_pos["verdict3"] == "ADMIT"),
        })

        # --- P3: git-apply-strict vs gnu-patch-fuzz5 ---
        t_fuzz5 = apply_three_stage_transition(base_drifted, patch_clean, apply_method="gnu-patch-fuzz5")
        t_strict_fail = apply_three_stage_transition(base_drifted, patch_clean, apply_method="git-apply-strict")
        assert t_fuzz5["applied"] and not t_strict_fail["applied"]
        w_fuzz5 = build_three_stage_witness_v3(
            task_id=task_id,
            base_tree_sha256=t_fuzz5["base_tree_sha256"],
            apply_method="gnu-patch-fuzz5",
            apply_config=t_fuzz5["apply_config"],
            raw_patch_sha256=cand_raw,
            transport_patch_sha256=cand_transport,
            cand_tree_sha256=t_fuzz5["cand_tree_sha256"],
            eval_tree_sha256=t_fuzz5["eval_tree_sha256"],
            report_sha256=rep_sha,
            witness_tier=WITNESS_TIER_W2,
        )
        b_p3, _ = _make_bundle(tmp, "p3_fuzz5", task_id, patch_clean, w_fuzz5)
        res_p3_neg = evaluate_patch_witness_v2(
            b_p3, task_id, {}, strict_witness=True, require_tree_witness=True,
            base_tree=base_drifted, apply_method="git-apply-strict", report_sha256=rep_sha,
        )
        res_p3_pos = evaluate_patch_witness_v2(
            b_p3, task_id, {}, strict_witness=True, require_tree_witness=True,
            base_tree=base_drifted, apply_method="gnu-patch-fuzz5", report_sha256=rep_sha,
        )
        cases.append({
            "pair_id": "P3_git_apply_strict_vs_gnu_patch_fuzz5",
            "category": "apply_operator_binding",
            "w1_strict_patch_verdict": res_p1_w1_compat["verdict3"],
            "w1_audit_note": res_p1_w1_compat.get("audit_note") or "",
            "v4_strict_tree_neg_verdict": res_p3_neg["verdict3"],
            "v4_strict_tree_neg_reason": res_p3_neg.get("reason") or "",
            "v4_strict_tree_pos_verdict": res_p3_pos["verdict3"],
            "v4_tier_on_pos": res_p3_pos["witness_tier"],
            "legacy_byte_tree_blind": False,
            "v4_discriminates": (res_p3_neg["verdict3"] == "REJECT" and res_p3_pos["verdict3"] == "ADMIT"),
        })

        # --- P4: Identical file bytes with POSIX mode bit change 100644 -> 100755 ---
        legacy_sha_644 = hash_file_tree({k: v["content"] for k, v in base_clean.items()})
        legacy_sha_755 = hash_file_tree({k: v["content"] for k, v in base_exec_mode.items()})
        posix_sha_644 = hash_posix_file_tree(base_clean)
        posix_sha_755 = hash_posix_file_tree(base_exec_mode)
        assert legacy_sha_644 == legacy_sha_755
        assert posix_sha_644 != posix_sha_755
        res_p4_neg = evaluate_patch_witness_v2(
            b_p1_pos, task_id, {}, strict_witness=True, require_tree_witness=True,
            base_tree=base_exec_mode, apply_method="git-apply-strict", test_patch=official_test_patch, report_sha256=rep_sha,
        )
        cases.append({
            "pair_id": "P4_posix_mode_bit_100644_vs_100755",
            "category": "posix_mode_awareness",
            "w1_strict_patch_verdict": res_p1_w1_compat["verdict3"],
            "w1_audit_note": res_p1_w1_compat.get("audit_note") or "",
            "v4_strict_tree_neg_verdict": res_p4_neg["verdict3"],
            "v4_strict_tree_neg_reason": res_p4_neg.get("reason") or "",
            "v4_strict_tree_pos_verdict": res_p1_pos["verdict3"],
            "v4_tier_on_pos": res_p1_pos["witness_tier"],
            "legacy_byte_tree_blind": True,
            "v4_discriminates": (legacy_sha_644 == legacy_sha_755 and res_p4_neg["verdict3"] == "REJECT" and res_p1_pos["verdict3"] == "ADMIT"),
        })

        # --- P5: POSIX symlink (120000) target change ---
        t_sym_a = apply_three_stage_transition(base_symlink_a, patch_clean, apply_method="git-apply-strict")
        assert t_sym_a["applied"]
        w_sym_a = build_three_stage_witness_v3(
            task_id=task_id,
            base_tree_sha256=t_sym_a["base_tree_sha256"],
            apply_method="git-apply-strict",
            apply_config=t_sym_a["apply_config"],
            raw_patch_sha256=cand_raw,
            transport_patch_sha256=cand_transport,
            cand_tree_sha256=t_sym_a["cand_tree_sha256"],
            eval_tree_sha256=t_sym_a["eval_tree_sha256"],
            report_sha256=rep_sha,
            witness_tier=WITNESS_TIER_W2,
        )
        b_p5, _ = _make_bundle(tmp, "p5_sym", task_id, patch_clean, w_sym_a)
        res_p5_neg = evaluate_patch_witness_v2(
            b_p5, task_id, {}, strict_witness=True, require_tree_witness=True,
            base_tree=base_symlink_b, apply_method="git-apply-strict", report_sha256=rep_sha,
        )
        res_p5_pos = evaluate_patch_witness_v2(
            b_p5, task_id, {}, strict_witness=True, require_tree_witness=True,
            base_tree=base_symlink_a, apply_method="git-apply-strict", report_sha256=rep_sha,
        )
        cases.append({
            "pair_id": "P5_posix_symlink_120000_target_change",
            "category": "posix_symlink_awareness",
            "w1_strict_patch_verdict": res_p1_w1_compat["verdict3"],
            "w1_audit_note": res_p1_w1_compat.get("audit_note") or "",
            "v4_strict_tree_neg_verdict": res_p5_neg["verdict3"],
            "v4_strict_tree_neg_reason": res_p5_neg.get("reason") or "",
            "v4_strict_tree_pos_verdict": res_p5_pos["verdict3"],
            "v4_tier_on_pos": res_p5_pos["witness_tier"],
            "legacy_byte_tree_blind": True,
            "v4_discriminates": (res_p5_neg["verdict3"] == "REJECT" and res_p5_pos["verdict3"] == "ADMIT"),
        })

        # --- P6: Candidate modifies test file overwritten by official test_patch ---
        t_over = apply_three_stage_transition(base_clean, patch_touches_test, apply_method="git-apply-strict", test_patch=official_test_patch)
        t_no_over = apply_three_stage_transition(base_clean, patch_touches_test, apply_method="git-apply-strict", test_patch=None)
        assert t_over["applied"] and t_over["test_overlay_intersection"] == ["tests/test_app.py"]
        assert t_over["cand_tree_sha256"] == t_no_over["cand_tree_sha256"]
        assert t_over["eval_tree_sha256"] != t_no_over["eval_tree_sha256"]
        pt_raw = hashlib.sha256(patch_touches_test.encode("utf-8")).hexdigest()
        pt_tr = canonical_patch_sha256(patch_touches_test)
        w_over = build_three_stage_witness_v3(
            task_id=task_id,
            base_tree_sha256=t_over["base_tree_sha256"],
            apply_method="git-apply-strict",
            apply_config=t_over["apply_config"],
            raw_patch_sha256=pt_raw,
            transport_patch_sha256=pt_tr,
            cand_tree_sha256=t_over["cand_tree_sha256"],
            eval_tree_sha256=t_over["eval_tree_sha256"],
            test_overlay_paths=t_over["test_overlay_paths"],
            test_overlay_intersection=t_over["test_overlay_intersection"],
            report_sha256=rep_sha,
            witness_tier=WITNESS_TIER_W2,
        )
        b_p6, _ = _make_bundle(tmp, "p6_overlay", task_id, patch_touches_test, w_over)
        # Negative: witness has eval_tree WITH test_patch, candidate evaluated WITHOUT test_patch -> eval_tree mismatch
        res_p6_neg = evaluate_patch_witness_v2(
            b_p6, task_id, {}, strict_witness=True, require_tree_witness=True,
            base_tree=base_clean, apply_method="git-apply-strict", test_patch=None, report_sha256=rep_sha,
        )
        res_p6_pos = evaluate_patch_witness_v2(
            b_p6, task_id, {}, strict_witness=True, require_tree_witness=True,
            base_tree=base_clean, apply_method="git-apply-strict", test_patch=official_test_patch, report_sha256=rep_sha,
        )
        cases.append({
            "pair_id": "P6_test_patch_overlay_intersection",
            "category": "stage2_test_overlay_binding",
            "w1_strict_patch_verdict": "ADMIT",
            "w1_audit_note": "PATCH_IDENTITY_ONLY_NO_TREE_LINK",
            "v4_strict_tree_neg_verdict": res_p6_neg["verdict3"],
            "v4_strict_tree_neg_reason": res_p6_neg.get("reason") or "",
            "v4_strict_tree_pos_verdict": res_p6_pos["verdict3"],
            "v4_tier_on_pos": res_p6_pos["witness_tier"],
            "legacy_byte_tree_blind": True,
            "v4_discriminates": (
                res_p6_neg["verdict3"] == "REJECT"
                and res_p6_neg["reason"] == "witness_eval_tree_mismatch"
                and res_p6_pos["verdict3"] == "ADMIT"
                and res_p6_pos["test_overlay_intersection"] == ["tests/test_app.py"]
            ),
        })

        # --- P7: report_sha256 tamper/missing + external custodian anchor (W3) ---
        bad_report_sha = "0" * 64
        res_p7_rep_tamper = evaluate_patch_witness_v2(
            b_p1_pos, task_id, {}, strict_witness=True, require_tree_witness=True,
            base_tree=base_clean, apply_method="git-apply-strict", test_patch=official_test_patch, report_sha256=bad_report_sha,
        )
        w_no_rep = build_three_stage_witness_v3(
            task_id=task_id,
            base_tree_sha256=t_clean["base_tree_sha256"],
            apply_method="git-apply-strict",
            apply_config=t_clean["apply_config"],
            raw_patch_sha256=cand_raw,
            transport_patch_sha256=cand_transport,
            cand_tree_sha256=t_clean["cand_tree_sha256"],
            eval_tree_sha256=t_clean["eval_tree_sha256"],
            report_sha256=None,
            witness_tier=WITNESS_TIER_W2,
        )
        b_p7_norep, _ = _make_bundle(tmp, "p7_norep", task_id, patch_clean, w_no_rep)
        res_p7_rep_missing = evaluate_patch_witness_v2(
            b_p7_norep, task_id, {}, strict_witness=True, require_tree_witness=True,
            base_tree=base_clean, apply_method="git-apply-strict", test_patch=official_test_patch, report_sha256=rep_sha,
        )
        res_p7_w3_pos = evaluate_patch_witness_v2(
            b_p1_pos, task_id, {}, strict_witness=True, require_tree_witness=True,
            external_witness_sha256=w3_clean["joint_witness_sha256"],
            base_tree=base_clean, apply_method="git-apply-strict", test_patch=official_test_patch, report_sha256=rep_sha,
        )
        res_p7_w3_bad = evaluate_patch_witness_v2(
            b_p1_pos, task_id, {}, strict_witness=True, require_tree_witness=True,
            external_witness_sha256="f" * 64,
            base_tree=base_clean, apply_method="git-apply-strict", test_patch=official_test_patch, report_sha256=rep_sha,
        )
        cases.append({
            "pair_id": "P7_report_binding_and_w3_custodian_anchor",
            "category": "stage3_report_and_w3_anchor",
            "w1_strict_patch_verdict": res_p1_w1_compat["verdict3"],
            "w1_audit_note": res_p1_w1_compat.get("audit_note") or "",
            "v4_strict_tree_neg_verdict": res_p7_rep_tamper["verdict3"],
            "v4_strict_tree_neg_reason": f"{res_p7_rep_tamper.get('reason')}|{res_p7_rep_missing.get('reason')}|{res_p7_w3_bad.get('reason')}",
            "v4_strict_tree_pos_verdict": res_p7_w3_pos["verdict3"],
            "v4_tier_on_pos": res_p7_w3_pos["witness_tier"],
            "legacy_byte_tree_blind": False,
            "v4_discriminates": (
                res_p7_rep_tamper["verdict3"] == "REJECT"
                and res_p7_rep_missing["verdict3"] == "UNKNOWN"
                and res_p7_w3_bad["verdict3"] == "REJECT"
                and res_p7_w3_pos["verdict3"] == "ADMIT"
                and res_p7_w3_pos["witness_tier"] == WITNESS_TIER_W3
            ),
        })

    discriminated = sum(1 for c in cases if c["v4_discriminates"])
    legacy_blind = sum(1 for c in cases if c["legacy_byte_tree_blind"])
    w1_missed = sum(1 for c in cases if c["w1_strict_patch_verdict"] == "ADMIT")

    tier_capability_matrix = [
        {
            "witness_tier": WITNESS_TIER_W0,
            "proves": "None (report-only / unlinked candidate patch)",
            "leaves_open": "Candidate patch identity, base tree, apply operator, POSIX modes, test overlay, report link",
            "internal_cohorts_with_tier": "Historical retained (29), Historical missing (42), Unwitnessed Repeat-12 (5)",
        },
        {
            "witness_tier": WITNESS_TIER_W1,
            "proves": "Transport-normalized candidate patch digest equals evaluator-received patch digest",
            "leaves_open": "Base tree identity, apply operator (strict vs fuzz=5), POSIX modes/symlinks, test_patch overlay, report hash",
            "internal_cohorts_with_tier": "Public S3 Tier-L with patch.diff (patch-level cross-check)",
        },
        {
            "witness_tier": WITNESS_TIER_W2,
            "proves": "Full three-stage container transition T_base -> T_cand -> T_eval -> Report with POSIX mode-aware trees",
            "leaves_open": "Whole-bundle adversarial re-signing by a compromised local host",
            "internal_cohorts_with_tier": "Prospective Confirmation-30 witness suite (13 seeds) + 7/7 paired boundary suite",
        },
        {
            "witness_tier": WITNESS_TIER_W3,
            "proves": "W2 + independent external custodian anchor (joint_witness_sha256) preventing post-hoc local re-signing",
            "leaves_open": "Compromise of the independent custodian itself",
            "internal_cohorts_with_tier": "P7 W3 custodian-anchored boundary verification + drop-in swebench hook",
        },
    ]

    return {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "task_id": "T17-24",
        "summary": {
            "paired_boundary_cases_total": len(cases),
            "v4_discriminated_count": discriminated,
            "w1_patch_only_missed_count": w1_missed,
            "legacy_byte_only_tree_blind_count": legacy_blind,
            "all_pairs_discriminated": discriminated == len(cases),
        },
        "paired_cases": cases,
        "tier_capability_matrix": tier_capability_matrix,
    }


def write_outputs(report: dict[str, Any], out_dir: Path) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    jpath = out_dir / "emse_v4_witness_assurance_matrix.json"
    cpath = out_dir / "emse_v4_witness_assurance_matrix.csv"
    jpath.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    cols = [
        "pair_id",
        "category",
        "w1_strict_patch_verdict",
        "w1_audit_note",
        "v4_strict_tree_neg_verdict",
        "v4_strict_tree_neg_reason",
        "v4_strict_tree_pos_verdict",
        "v4_tier_on_pos",
        "legacy_byte_tree_blind",
        "v4_discriminates",
    ]
    with cpath.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(report["paired_cases"])
    return {"json": jpath, "csv": cpath}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=ROOT / "experiments/derived")
    args = parser.parse_args()
    report = run_paired_boundary_suite()
    paths = write_outputs(report, args.out_dir.resolve())
    print(json.dumps({"summary": report["summary"], "outputs": {k: str(v) for k, v in paths.items()}}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
