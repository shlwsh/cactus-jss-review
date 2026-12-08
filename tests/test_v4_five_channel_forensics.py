"""Unit tests for the EMSE v4.1 five-channel public SWE-bench Lite & Verified forensic census (T17-28 / T17-33)."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.audit_public_five_channel_forensics import (
    CAPSULE_CSV_REL,
    CAPSULE_JSON_REL,
    classify_five_channel_slot,
    parse_container_trace_signals,
    recompute_from_capsule,
)


class TestV4FiveChannelForensics(unittest.TestCase):
    def test_classifier_bifurcates_stage2_reset_from_type_iv_and_catches_all_types(self) -> None:
        # Type I: Silent Wild S09 (agg==True, report==True, patch mismatch)
        fc1, b3_1, w2_1s_1, v4_1 = classify_five_channel_slot(
            agg_resolved=True, report_http=200, report_resolved=True,
            patch_http=200, pred_status="valid_diff", patch_eq_transport=False,
            apply_method_observed="unlogged_in_test_output",
            test_overlay_overwritten=False, test_only_erased=False,
        )
        self.assertEqual(fc1, "TYPE_I_SILENT_PATCH_SWAP")
        self.assertEqual(b3_1, ("ADMIT", True))
        self.assertEqual(w2_1s_1, ("REJECT", False))
        self.assertEqual(v4_1, ("REJECT", False))

        # Type II: Explicit conflict + patch swap
        fc2, b3_2, w2_1s_2, v4_2 = classify_five_channel_slot(
            agg_resolved=True, report_http=200, report_resolved=False,
            patch_http=200, pred_status="valid_diff", patch_eq_transport=False,
            apply_method_observed="unlogged_in_test_output",
            test_overlay_overwritten=False, test_only_erased=False,
        )
        self.assertEqual(fc2, "TYPE_II_CONFLICT_PATCH_SWAP")
        self.assertEqual(b3_2, ("UNKNOWN", True))
        self.assertEqual(w2_1s_2, ("REJECT", False))
        self.assertEqual(v4_2, ("REJECT", False))

        # Type III: Pure summary ledger drift (patches match)
        fc3, b3_3, w2_1s_3, v4_3 = classify_five_channel_slot(
            agg_resolved=True, report_http=200, report_resolved=False,
            patch_http=200, pred_status="valid_diff", patch_eq_transport=True,
            apply_method_observed="git-apply-strict",
            test_overlay_overwritten=False, test_only_erased=False,
        )
        self.assertEqual(fc3, "TYPE_III_PURE_SUMMARY_DRIFT")
        self.assertEqual(b3_3, ("UNKNOWN", True))
        self.assertEqual(w2_1s_3, ("UNKNOWN", True))
        self.assertEqual(v4_3, ("UNKNOWN", True))

        # Legitimate Stage-2 Harness Test Reset (production edits survive):
        # CACTUS three-stage ADMITS; naive W2-1stage falsely REJECTS!
        fc_s2, b3_s2, w2_1s_s2, v4_s2 = classify_five_channel_slot(
            agg_resolved=True, report_http=200, report_resolved=True,
            patch_http=200, pred_status="valid_diff", patch_eq_transport=True,
            apply_method_observed="unlogged_in_test_output",
            test_overlay_overwritten=True, test_only_erased=False,
        )
        self.assertEqual(fc_s2, "STAGE2_HARNESS_TEST_RESET")
        self.assertEqual(b3_s2, ("ADMIT", True))
        self.assertEqual(w2_1s_s2, ("REJECT", False))
        self.assertEqual(v4_s2, ("ADMIT", True))

        # True Type IV Degradation: candidate patch touched ONLY reset test files (zero surviving prod edits)
        fc4a, b3_4a, w2_1s_4a, v4_4a = classify_five_channel_slot(
            agg_resolved=True, report_http=200, report_resolved=True,
            patch_http=200, pred_status="valid_diff", patch_eq_transport=True,
            apply_method_observed="unlogged_in_test_output",
            test_overlay_overwritten=True, test_only_erased=True,
        )
        self.assertEqual(fc4a, "TYPE_IV_DEGRADATION")
        self.assertEqual(v4_4a, ("UNKNOWN", True))

        fc4a_u, _, _, v4_4a_u = classify_five_channel_slot(
            agg_resolved=False, report_http=200, report_resolved=False,
            patch_http=200, pred_status="valid_diff", patch_eq_transport=True,
            apply_method_observed="unlogged_in_test_output",
            test_overlay_overwritten=True, test_only_erased=True,
        )
        self.assertEqual(fc4a_u, "TYPE_IV_DEGRADATION")
        self.assertEqual(v4_4a_u, ("ADMIT", False))

        # True Type IV Degradation: fuzzy patch apply observed in run_instance.log
        fc4b, b3_4b, w2_1s_4b, v4_4b = classify_five_channel_slot(
            agg_resolved=True, report_http=200, report_resolved=True,
            patch_http=200, pred_status="valid_diff", patch_eq_transport=True,
            apply_method_observed="gnu-patch-fuzz5",
            test_overlay_overwritten=False, test_only_erased=False,
        )
        self.assertEqual(fc4b, "TYPE_IV_DEGRADATION")
        self.assertEqual(b3_4b, ("ADMIT", True))
        self.assertEqual(v4_4b, ("UNKNOWN", True))

    def test_container_trace_parser_separates_golden_apply_and_extracts_git_diff(self) -> None:
        patch_diff = (
            "diff --git a/src/core.py b/src/core.py\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
            "@@ -1,2 +1,2 @@\n"
            "-x = 1\n"
            "+x = 2\n"
        )
        # Note: `+ git apply -v -` in test_output.txt is the GOLDEN test_patch, NOT candidate apply!
        to = (
            "+ git show\n"
            "+ git -c core.fileMode=false diff abc1234\n"
            + patch_diff
            + "+ source /opt/miniconda3/bin/activate\n"
            "+ git checkout abc1234 tests/test_core.py\n"
            "+ git apply -v -\n"
        )
        # Without run_instance.log, candidate apply operator must be unlogged_in_test_output
        sig_nolog = parse_container_trace_signals(
            to, None, ["src/core.py", "tests/test_core.py"],
            run_instance_log_text=None, patch_diff_text=patch_diff,
        )
        self.assertTrue(sig_nolog["core_filemode_false"])
        self.assertEqual(sig_nolog["apply_method_observed"], "unlogged_in_test_output")
        self.assertTrue(sig_nolog["test_overlay_overwritten"])
        self.assertFalse(sig_nolog["test_only_erased"])
        self.assertTrue(sig_nolog["container_diff_present"])
        self.assertTrue(sig_nolog["container_diff_eq_patch_exact"])
        self.assertTrue(sig_nolog["container_diff_eq_patch_cand_paths"])

        # With run_instance.log reporting fuzz=5, candidate apply operator is parsed cleanly
        sig_fuzz = parse_container_trace_signals(
            to, None, ["tests/test_core.py"],
            run_instance_log_text="Trying fallback: patch --batch --fuzz=5 -p1 -i patch.diff",
            patch_diff_text=patch_diff,
        )
        self.assertEqual(sig_fuzz["apply_method_observed"], "gnu-patch-fuzz5")
        self.assertTrue(sig_fuzz["test_only_erased"])

    def test_sealed_v41_capsule_integrity_restored_bounds_and_zero_patch_text(self) -> None:
        jpath = ROOT / CAPSULE_JSON_REL
        cpath = ROOT / CAPSULE_CSV_REL
        self.assertTrue(jpath.is_file(), "Five-channel capsule JSON missing")
        self.assertTrue(cpath.is_file(), "Five-channel capsule CSV missing")

        for p in (jpath, cpath):
            txt = p.read_text(encoding="utf-8")
            self.assertNotIn("diff --git", txt)
            self.assertNotIn("/home/", txt)
            self.assertNotIn("/media/", txt)
            self.assertNotIn("winbot", txt.lower())

        rep = recompute_from_capsule(ROOT)
        self.assertEqual(rep["schema_version"], "4.1")
        self.assertEqual(rep["lite_summary"]["total_slots"], 1500)
        self.assertEqual(rep["verified_summary"]["total_slots"], 2500)
        self.assertEqual(rep["observations_csv_rows"], 4000)

        by_code = {s["code"]: s for s in rep["submissions"]}
        # E01 silent patch swaps still drop lower bound 101 -> 14
        self.assertEqual(by_code["E01"]["type_i_silent_patch_swap"], 87)
        self.assertEqual(by_code["E01"]["exec_witnessed_bounds"]["resolved_lower"], 14)
        # E06 legitimate Stage-2 test resets are ADMITTED by CACTUS (115), falsely rejected by W2-1stage (56)
        self.assertEqual(by_code["E06"]["exec_witnessed_bounds"]["resolved_lower"], 115)
        self.assertEqual(by_code["E06"]["w2_1stage_bounds"]["resolved_lower"], 56)
        self.assertEqual(by_code["E06"]["stage2_harness_test_reset_resolved"], 59)
        # V03 restored to 312
        self.assertEqual(by_code["V03"]["exec_witnessed_bounds"]["resolved_lower"], 312)
        self.assertEqual(by_code["V03"]["w2_1stage_bounds"]["resolved_lower"], 306)
        # run_instance.log observed on E04 only
        self.assertEqual(by_code["E04"]["run_log_http_200"], 289)
        self.assertEqual(by_code["E01"]["run_log_http_200"], 0)


if __name__ == "__main__":
    unittest.main()
