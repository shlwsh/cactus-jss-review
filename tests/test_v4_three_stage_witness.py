"""Unit tests for EMSE v4.0 three-stage container transition witness & POSIX mode tree (T17-24)."""
from __future__ import annotations

import hashlib
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cactus.governance.admission_v2 import (
    WITNESS_TIER_W2,
    WITNESS_TIER_W3,
    apply_three_stage_transition,
    hash_file_tree,
    hash_posix_file_tree,
)
from scripts.generate_emse_v4_witness_matrix import run_paired_boundary_suite


class TestV4ThreeStageWitness(unittest.TestCase):
    def test_posix_mode_and_symlink_awareness(self) -> None:
        base_644 = {"run.sh": {"mode": "100644", "kind": "file", "content": b"#!/bin/sh\necho hi\n"}}
        base_755 = {"run.sh": {"mode": "100755", "kind": "file", "content": b"#!/bin/sh\necho hi\n"}}
        # Legacy byte-only tree is blind to POSIX mode bits
        self.assertEqual(
            hash_file_tree({"run.sh": base_644["run.sh"]["content"]}),
            hash_file_tree({"run.sh": base_755["run.sh"]["content"]}),
        )
        # POSIX mode-aware tree distinguishes 100644 vs 100755 and 120000 symlink
        self.assertNotEqual(hash_posix_file_tree(base_644), hash_posix_file_tree(base_755))
        sym_a = {"link": {"mode": "120000", "kind": "symlink", "content": b"a.py"}}
        sym_b = {"link": {"mode": "120000", "kind": "symlink", "content": b"b.py"}}
        self.assertNotEqual(hash_posix_file_tree(sym_a), hash_posix_file_tree(sym_b))
        # Plain bytes adapter matches 100644 regular file
        self.assertEqual(
            hash_posix_file_tree({"run.sh": b"#!/bin/sh\necho hi\n"}),
            hash_posix_file_tree(base_644),
        )

    def test_all_seven_paired_boundary_cases_discriminated(self) -> None:
        report = run_paired_boundary_suite()
        summary = report["summary"]
        self.assertEqual(summary["paired_boundary_cases_total"], 7)
        self.assertEqual(summary["v4_discriminated_count"], 7)
        self.assertTrue(summary["all_pairs_discriminated"])
        self.assertEqual(summary["w1_patch_only_missed_count"], 7)
        self.assertEqual(summary["legacy_byte_only_tree_blind_count"], 3)

        by_id = {c["pair_id"]: c for c in report["paired_cases"]}
        self.assertEqual(by_id["P1_w1_patch_only_no_tree"]["v4_strict_tree_neg_verdict"], "UNKNOWN")
        self.assertEqual(by_id["P1_w1_patch_only_no_tree"]["v4_strict_tree_neg_reason"], "patch_only_witness_leaves_tree_open")
        self.assertEqual(by_id["P2_same_patch_distinct_base_tree"]["v4_strict_tree_neg_verdict"], "REJECT")
        self.assertEqual(by_id["P3_git_apply_strict_vs_gnu_patch_fuzz5"]["v4_strict_tree_neg_verdict"], "REJECT")
        self.assertEqual(by_id["P4_posix_mode_bit_100644_vs_100755"]["v4_strict_tree_neg_verdict"], "REJECT")
        self.assertEqual(by_id["P5_posix_symlink_120000_target_change"]["v4_strict_tree_neg_verdict"], "REJECT")
        self.assertEqual(by_id["P6_test_patch_overlay_intersection"]["v4_strict_tree_neg_reason"], "witness_eval_tree_mismatch")
        self.assertEqual(by_id["P7_report_binding_and_w3_custodian_anchor"]["v4_tier_on_pos"], WITNESS_TIER_W3)
        self.assertEqual(by_id["P1_w1_patch_only_no_tree"]["v4_tier_on_pos"], WITNESS_TIER_W2)

    def test_frozen_admission_v1_still_byte_identical(self) -> None:
        digest = hashlib.sha256((ROOT / "src/cactus/governance/admission.py").read_bytes()).hexdigest()
        self.assertEqual(digest, "38a92ad0889b9cca1fc5bfab627b204ef669a9622d710181b201594f52ac8dc8")


if __name__ == "__main__":
    unittest.main()
