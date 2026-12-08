"""Unit tests for T17-16: Kleene V3 algebra, R7 patch-identity counterexamples, joint post-apply-tree witness, S09 + N01 re-adjudication."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

IST_ROOT = Path(__file__).resolve().parents[1]
if str(IST_ROOT) not in sys.path:
    sys.path.insert(0, str(IST_ROOT))
if str(IST_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(IST_ROOT / "src"))

from cactus.governance.admission_v2 import (  # noqa: E402
    apply_patch_to_base_tree,
    build_joint_witness_record,
    canonical_patch_sha256,
    canonicalize_patch,
    cohort_resolved_bounds,
    evaluate_patch_witness_v2,
    kleene_and,
    legacy_rstrip_patch_sha256,
)
from scripts import generate_emse_r3_v2_suite as suite_mod  # noqa: E402

FROZEN_V1_SHA256 = "38a92ad0889b9cca1fc5bfab627b204ef669a9622d710181b201594f52ac8dc8"


class TestAdmissionV2AndS09(unittest.TestCase):
    def test_frozen_admission_v1_untouched_byte_for_byte(self) -> None:
        actual = hashlib.sha256((IST_ROOT / "src/cactus/governance/admission.py").read_bytes()).hexdigest()
        self.assertEqual(actual, FROZEN_V1_SHA256)

    def test_kleene_three_valued_conjunction_and_bounds(self) -> None:
        self.assertEqual(kleene_and(["ADMIT", "ADMIT"]), "ADMIT")
        self.assertEqual(kleene_and(["ADMIT", "UNKNOWN"]), "UNKNOWN")
        self.assertEqual(kleene_and(["ADMIT", "UNKNOWN", "REJECT"]), "REJECT")
        self.assertEqual(kleene_and(["UNKNOWN", "REJECT"]), "REJECT")

        bounds = cohort_resolved_bounds([
            ("ADMIT", True),
            ("ADMIT", False),
            ("UNKNOWN", None),
            ("UNKNOWN", True),
            ("UNKNOWN", False),
            ("REJECT", True),
        ])
        self.assertEqual(bounds["n"], 6)
        self.assertEqual(bounds["resolved_lower"], 1)
        self.assertEqual(bounds["resolved_upper"], 3)
        self.assertEqual(bounds["admitted_count"], 2)
        self.assertEqual(bounds["unknown_count"], 3)
        self.assertEqual(bounds["rejected_count"], 1)

    def test_r7_minimal_whitespace_and_crlf_counterexamples(self) -> None:
        base_tree = {"target.txt": b"old\n"}
        patch_a = (
            "diff --git a/target.txt b/target.txt\n"
            "--- a/target.txt\n"
            "+++ b/target.txt\n"
            "@@ -1 +1 @@\n"
            "-old\n"
            "+ABC\n"
        )
        patch_b_space = patch_a.replace("+ABC\n", "+ABC \n")
        patch_b_crlf = patch_a.replace("+ABC\n", "+ABC\r\n")
        benign_preamble = "# transport preamble\n\n" + patch_a + "\n\n"

        # Transport normalizer preserves exact hunk bytes while stripping only outer transport preamble/blank lines
        self.assertEqual(canonicalize_patch(patch_a), canonicalize_patch(benign_preamble))
        self.assertEqual(canonical_patch_sha256(patch_a), canonical_patch_sha256(benign_preamble))
        self.assertNotEqual(canonical_patch_sha256(patch_a), canonical_patch_sha256(patch_b_space))
        self.assertNotEqual(canonical_patch_sha256(patch_a), canonical_patch_sha256(patch_b_crlf))

        # Legacy rstrip falsely equated both counterexamples despite distinct git apply post-apply bytes
        res_a = apply_patch_to_base_tree(base_tree, patch_a)
        res_sp = apply_patch_to_base_tree(base_tree, patch_b_space)
        res_cr = apply_patch_to_base_tree(base_tree, patch_b_crlf)
        res_pre = apply_patch_to_base_tree(base_tree, benign_preamble)
        self.assertTrue(all(r["applied"] for r in (res_a, res_sp, res_cr, res_pre)))
        self.assertEqual(res_a["post_apply_tree_sha256"], res_pre["post_apply_tree_sha256"])
        self.assertNotEqual(res_a["post_apply_tree_sha256"], res_sp["post_apply_tree_sha256"])
        self.assertNotEqual(res_a["post_apply_tree_sha256"], res_cr["post_apply_tree_sha256"])
        self.assertEqual(legacy_rstrip_patch_sha256(patch_a), legacy_rstrip_patch_sha256(patch_b_space))
        self.assertEqual(legacy_rstrip_patch_sha256(patch_a), legacy_rstrip_patch_sha256(patch_b_crlf))

        # Live witness adjudication: REJECT with base tree, UNKNOWN without base tree, ADMIT for benign preamble
        rep_sha = hashlib.sha256(b'{"resolved_instances": 1}').hexdigest()
        joint = build_joint_witness_record(
            task_id="t_ce",
            base_tree_sha256=res_a["base_tree_sha256"],
            apply_config=("--whitespace=nowarn",),
            raw_patch_sha256=hashlib.sha256(patch_a.encode("utf-8")).hexdigest(),
            transport_patch_sha256=canonical_patch_sha256(patch_a),
            post_apply_tree_sha256=res_a["post_apply_tree_sha256"],
            report_sha256=rep_sha,
            legacy_rstrip_sha256=legacy_rstrip_patch_sha256(patch_a),
        )
        with tempfile.TemporaryDirectory() as tmp:
            b = Path(tmp)
            (b / "raw").mkdir()
            (b / "witness").mkdir()
            (b / "witness/patch_witness.json").write_text(json.dumps(joint), encoding="utf-8")

            for alt_patch in (patch_b_space, patch_b_crlf):
                (b / "raw/prediction.jsonl").write_text(
                    json.dumps({"instance_id": "t_ce", "model_patch": alt_patch}) + "\n", encoding="utf-8"
                )
                with_tree = evaluate_patch_witness_v2(
                    b, "t_ce", {}, strict_witness=True, base_tree=base_tree, report_sha256=rep_sha
                )
                self.assertEqual(with_tree["verdict3"], "REJECT")
                self.assertEqual(with_tree["reason"], "patch_post_apply_tree_mismatch")

                without_tree = evaluate_patch_witness_v2(
                    b, "t_ce", {}, strict_witness=True, base_tree=None, report_sha256=rep_sha
                )
                self.assertEqual(without_tree["verdict3"], "UNKNOWN")
                self.assertEqual(without_tree["reason"], "ambiguous_patch_whitespace_without_base_tree")

            (b / "raw/prediction.jsonl").write_text(
                json.dumps({"instance_id": "t_ce", "model_patch": benign_preamble}) + "\n", encoding="utf-8"
            )
            for bt in (base_tree, None):
                ok = evaluate_patch_witness_v2(b, "t_ce", {}, strict_witness=True, base_tree=bt, report_sha256=rep_sha)
                self.assertEqual(ok["verdict3"], "ADMIT")

    def test_v2_witness_capsule_s09_n01_readjudication_and_benign_specificity(self) -> None:
        cap_path = IST_ROOT / suite_mod.CAPSULE_RELPATH
        text = cap_path.read_text(encoding="utf-8")
        self.assertNotIn("/home/", text)
        self.assertNotIn("/media/", text)
        self.assertNotIn("winbot", text.lower())

        summary = suite_mod.summarize_v2_suite(IST_ROOT)
        h = summary["headline"]
        self.assertEqual(h["s09_total"], 13)
        self.assertEqual(h["s09_detected_policy_a"], 0)
        self.assertEqual(h["s09_detected_policy_b"], 0)
        self.assertEqual(h["s09_detected_policy_c_v1"], 0)
        self.assertEqual(h["s09_detected_policy_c_v2"], 13)

        self.assertEqual(h["r7_counterexamples_total"], 2)
        self.assertEqual(h["r7_counterexamples_legacy_false_equiv"], 2)
        self.assertEqual(h["r7_counterexamples_r7_false_equiv"], 0)

        # Re-adjudicated N01 hunk-whitespace: 0/13 post-apply equal, 13/13 legacy false equiv, 0/13 R7 false equiv
        self.assertEqual(h["n01_hunk_whitespace_total"], 13)
        self.assertEqual(h["n01_hunk_whitespace_post_apply_equal"], 0)
        self.assertEqual(h["n01_hunk_whitespace_legacy_rstrip_false_equivalences"], 13)
        self.assertEqual(h["n01_hunk_whitespace_v2_with_tree_rejected"], 13)
        self.assertEqual(h["n01_hunk_whitespace_v2_without_tree_unknown"], 13)
        self.assertEqual(h["n01_hunk_whitespace_v2_false_equivalences"], 0)

        # True benign controls (N01b transport preamble + N02 JSON key reorder + N03 equivalent dup images)
        self.assertEqual(h["benign_n01_n03_total"], 39)
        self.assertEqual(h["benign_n01_n03_v1_false_rejections"], 26)
        self.assertEqual(h["benign_n01_n03_v2_false_rejections"], 0)
        self.assertEqual(h["control_witnessed_total"], 13)
        self.assertEqual(h["control_witnessed_v2_admitted"], 13)

        s09 = summary["by_operator"]["S09_same_task_patch_swap"]
        self.assertEqual(s09["v2_reason_profiles"], {"patch_post_apply_tree_mismatch": 13})
        self.assertEqual(s09["v2_notree_reason_profiles"], {"patch_evaluation_witness_mismatch": 13})
        n03 = summary["by_operator"]["N03_equivalent_duplicate_images"]
        self.assertEqual(n03["v1_reason_profiles"], {"evaluator_image_contract_mismatch": 13})
        self.assertEqual(n03["v2_reason_profiles"], {"NONE": 13})

    def test_joint_witness_external_anchor_and_report_swap_detection(self) -> None:
        base_tree = {"x.py": b"a = 1\n"}
        base_patch = "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -1 +1 @@\n-a = 1\n+a = 2\n"
        forged_patch = "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -1 +1 @@\n-a = 1\n+a = 999\n"
        orig_apply = apply_patch_to_base_tree(base_tree, base_patch)
        forged_apply = apply_patch_to_base_tree(base_tree, forged_patch)
        rep_sha = hashlib.sha256(b'{"resolved_instances": 1}').hexdigest()
        swapped_rep_sha = hashlib.sha256(b'{"resolved_instances": 0}').hexdigest()

        true_joint = build_joint_witness_record(
            task_id="t1",
            base_tree_sha256=orig_apply["base_tree_sha256"],
            apply_config=("--whitespace=nowarn",),
            raw_patch_sha256=hashlib.sha256(base_patch.encode("utf-8")).hexdigest(),
            transport_patch_sha256=canonical_patch_sha256(base_patch),
            post_apply_tree_sha256=orig_apply["post_apply_tree_sha256"],
            report_sha256=rep_sha,
            legacy_rstrip_sha256=legacy_rstrip_patch_sha256(base_patch),
        )
        forged_joint = build_joint_witness_record(
            task_id="t1",
            base_tree_sha256=forged_apply["base_tree_sha256"],
            apply_config=("--whitespace=nowarn",),
            raw_patch_sha256=hashlib.sha256(forged_patch.encode("utf-8")).hexdigest(),
            transport_patch_sha256=canonical_patch_sha256(forged_patch),
            post_apply_tree_sha256=forged_apply["post_apply_tree_sha256"],
            report_sha256=rep_sha,
            legacy_rstrip_sha256=legacy_rstrip_patch_sha256(forged_patch),
        )

        with tempfile.TemporaryDirectory() as tmp:
            b = Path(tmp)
            (b / "raw").mkdir()
            (b / "witness").mkdir()
            # Adversary swaps BOTH prediction patch AND in-bundle joint witness
            (b / "raw/prediction.jsonl").write_text(
                json.dumps({"instance_id": "t1", "model_patch": forged_patch}) + "\n", encoding="utf-8"
            )
            (b / "witness/patch_witness.json").write_text(json.dumps(forged_joint), encoding="utf-8")

            # Custodian-held external joint witness anchor stops full-bundle forgery immediately
            anchored = evaluate_patch_witness_v2(
                b,
                "t1",
                {},
                strict_witness=True,
                external_witness_sha256=true_joint["joint_witness_sha256"],
                base_tree=base_tree,
                report_sha256=rep_sha,
            )
            self.assertEqual(anchored["verdict3"], "REJECT")
            self.assertEqual(anchored["reason"], "witness_anchor_mismatch")

            # Matching bundle + external joint anchor admits cleanly
            (b / "raw/prediction.jsonl").write_text(
                json.dumps({"instance_id": "t1", "model_patch": base_patch}) + "\n", encoding="utf-8"
            )
            (b / "witness/patch_witness.json").write_text(json.dumps(true_joint), encoding="utf-8")
            ok = evaluate_patch_witness_v2(
                b,
                "t1",
                {},
                strict_witness=True,
                external_witness_sha256=true_joint["joint_witness_sha256"],
                base_tree=base_tree,
                report_sha256=rep_sha,
            )
            self.assertEqual(ok["verdict3"], "ADMIT")
            self.assertIn("VERIFIED_EXTERNAL_JOINT_POST_APPLY_TREE", ok["witness_status"])

            # Swapping evaluation report file breaks joint witness report_sha256 binding
            rep_swap = evaluate_patch_witness_v2(
                b,
                "t1",
                {},
                strict_witness=True,
                external_witness_sha256=true_joint["joint_witness_sha256"],
                base_tree=base_tree,
                report_sha256=swapped_rep_sha,
            )
            self.assertEqual(rep_swap["verdict3"], "REJECT")
            self.assertEqual(rep_swap["reason"], "witness_report_sha256_mismatch")


if __name__ == "__main__":
    unittest.main()
