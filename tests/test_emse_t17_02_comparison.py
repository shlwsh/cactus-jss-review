"""Unit tests for T17-02a EMSE method-increment comparison, independent prospective verification, and contract stratification."""
from __future__ import annotations

import csv
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile
import unittest

IST_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = IST_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import generate_emse_t17_02_comparison as mod  # noqa: E402

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
UTC_SEC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
EXPECTED_PROSP_DRIVER_SHA = "9c9c6df05ea9ad5390e9a229d07a74d4a21aeb571a4f0946e6a5c164abf5e14f"


class TestEmseT1702Comparison(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = mod.compute_t17_02_comparison(IST_ROOT)

    def test_provenance_hashes_and_utc_timestamp(self) -> None:
        self.assertRegex(self.report["generated_at_utc"], UTC_SEC_RE)
        for key in mod.INPUT_RELPATHS:
            self.assertIn(key, self.report["sources"])
        for meta in self.report["sources"].values():
            self.assertRegex(meta["sha256"], HEX64_RE)

    def test_prospective_independent_two_phase_verification(self) -> None:
        pver = self.report["prospective_independent_verification"]
        self.assertTrue(pver["all_slots_verified"])
        pre = pver["by_phase"]["pre_rebind"]
        post = pver["by_phase"]["post_rebind"]

        self.assertEqual(pre["slots_total"], 5)
        self.assertEqual(pre["official_evaluator_valid"], 3)
        self.assertEqual(pre["official_resolved"], 3)
        self.assertEqual(pre["driver_verified_consistent"], 5)
        self.assertEqual(pre["driver_unknown"], 0)
        self.assertEqual(pre["source_driver_sha256"], EXPECTED_PROSP_DRIVER_SHA)
        self.assertEqual(pre["declared_driver_sha256"], EXPECTED_PROSP_DRIVER_SHA)

        self.assertEqual(post["slots_total"], 25)
        self.assertEqual(post["official_evaluator_valid"], 10)
        self.assertEqual(post["official_resolved"], 7)
        self.assertEqual(post["driver_verified_consistent"], 25)
        self.assertEqual(post["driver_unknown"], 0)
        self.assertEqual(post["source_driver_sha256"], EXPECTED_PROSP_DRIVER_SHA)
        self.assertEqual(post["declared_driver_sha256"], EXPECTED_PROSP_DRIVER_SHA)

    def test_capsule_only_mode_matches_without_git(self) -> None:
        no_git_report = mod.compute_t17_02_comparison(IST_ROOT, allow_git=False)
        pver = no_git_report["prospective_independent_verification"]
        self.assertTrue(pver["all_slots_verified"])
        self.assertEqual(pver["by_phase"]["pre_rebind"]["verification_basis"], "prospective_source_capsule")
        self.assertEqual(pver["by_phase"]["post_rebind"]["verification_basis"], "prospective_source_capsule")
        cv = no_git_report["policy_comparison_summary"]["prospective_confirmation"]["on_official_valid"]
        self.assertEqual(cv["policy_a_admitted"], 13)
        self.assertEqual(cv["policy_b_admitted"], 13)
        self.assertEqual(cv["policy_b_unknown"], 0)
        self.assertEqual(cv["policy_c_admitted"], 13)

    def test_missing_independent_evidence_marks_unknown_not_borrowed_from_policy_c(self) -> None:
        with tempfile.TemporaryDirectory() as empty_dir:
            rep = mod.compute_t17_02_comparison(IST_ROOT, capsule_dir=Path(empty_dir), allow_git=False)
        pver = rep["prospective_independent_verification"]
        self.assertFalse(pver["all_slots_verified"])
        self.assertEqual(pver["by_phase"]["pre_rebind"]["driver_unknown"], 5)
        self.assertEqual(pver["by_phase"]["post_rebind"]["driver_unknown"], 25)

        cv = rep["policy_comparison_summary"]["prospective_confirmation"]["on_official_valid"]
        self.assertEqual(cv["policy_a_admitted"], 13)
        self.assertEqual(cv["policy_b_admitted"], 0)
        self.assertEqual(cv["policy_b_unknown"], 13)
        self.assertEqual(cv["policy_c_admitted"], 13)
        self.assertEqual(cv["diff_a_vs_b_unknown"], 13)
        self.assertEqual(cv["diff_b_vs_c_unknown"], 13)
        self.assertFalse(
            rep["policy_comparison_summary"]["key_empirical_finding"]["single_driver_check_explains_all_real_diffs"]
        )
        # Case 2 must dynamically reflect Policy B = UNKNOWN (not hardcoded ADMIT)
        self.assertEqual(rep["author_review_cases"]["case_2_admitted_compliant_same_task"]["policy_b"], "UNKNOWN")

    def test_injected_driver_conflict_rejects_prospective_policy_b(self) -> None:
        src_cap = IST_ROOT / mod.DEFAULT_CAPSULE_RELPATH
        with tempfile.TemporaryDirectory() as tmp:
            cap_copy = Path(tmp) / "capsule"
            shutil.copytree(src_cap, cap_copy)
            # Mutate the driver source file by 1 byte
            manifest = json.loads((cap_copy / "manifest.json").read_text(encoding="utf-8"))
            driver_file = cap_copy / manifest["drivers"][0]["capsule_file"]
            driver_file.write_bytes(driver_file.read_bytes() + b"\n# tamper\n")

            # Capsule-only mode must detect the driver conflict as Policy B = REJECT
            rep = mod.compute_t17_02_comparison(IST_ROOT, capsule_dir=cap_copy, allow_git=False)
            cv = rep["policy_comparison_summary"]["prospective_confirmation"]["on_official_valid"]
            self.assertEqual(cv["policy_a_admitted"], 13)
            self.assertEqual(cv["policy_b_admitted"], 0)
            self.assertEqual(cv["policy_b_rejected"], 13)
            self.assertEqual(cv["diff_a_vs_b_count"], 13)
            self.assertEqual(cv["diff_b_vs_c_count"], 13)
            self.assertEqual(rep["author_review_cases"]["case_2_admitted_compliant_same_task"]["policy_b"], "REJECT")

            # Git cross-check mode must fail closed on capsule tamper
            with self.assertRaises(ValueError):
                mod.compute_t17_02_comparison(IST_ROOT, capsule_dir=cap_copy, allow_git=True)

    def test_cohort_partitions_and_2x2_grid(self) -> None:
        rows = self.report["per_attempt_decisions"]
        self.assertEqual(len(rows), 101)
        hist_ret = [r for r in rows if r["cohort"] == "historical_retained"]
        hist_unav = [r for r in rows if r["cohort"] == "historical_unavailable"]
        conf = [r for r in rows if r["cohort"] == "prospective_confirmation"]
        self.assertEqual(len(hist_ret), 29)
        self.assertEqual(len(hist_unav), 42)
        self.assertEqual(len(conf), 30)

        for r in hist_unav:
            self.assertFalse(r["bundle_available"])
            self.assertIsNone(r["integrity_passed"])
            self.assertIsNone(r["official_evaluator_valid"])
            self.assertIsNone(r["policy_a_official_valid_integrity"])
            self.assertIsNone(r["policy_b_plus_single_driver_check"])
            self.assertIsNone(r["policy_c_full_cactus_admission"])

        grid = self.report["historical_retention_x_conflict_2x2"]
        self.assertEqual(grid["retained_driver_consistent"], 0)
        self.assertEqual(grid["retained_driver_conflict"], 29)
        self.assertEqual(grid["unavailable_driver_consistent"], 39)
        self.assertEqual(grid["unavailable_driver_conflict"], 3)
        self.assertEqual(grid["historical_admitted_ledger_in_retained"], 0)
        self.assertEqual(grid["historical_admitted_ledger_in_unavailable"], 24)

    def test_same_input_three_policy_counts(self) -> None:
        summary = self.report["policy_comparison_summary"]
        hv = summary["historical_retained"]["on_official_valid"]
        self.assertEqual((hv["policy_a_admitted"], hv["policy_b_admitted"], hv["policy_c_admitted"]), (18, 0, 0))
        self.assertEqual(hv["diff_a_vs_b_count"], 18)
        self.assertEqual(hv["diff_b_vs_c_count"], 0)

        cv = summary["prospective_confirmation"]["on_official_valid"]
        self.assertEqual((cv["policy_a_admitted"], cv["policy_b_admitted"], cv["policy_c_admitted"]), (13, 13, 13))
        self.assertEqual(cv["policy_b_unknown"], 0)
        self.assertEqual(cv["diff_a_vs_b_count"], 0)
        self.assertEqual(cv["diff_b_vs_c_count"], 0)

        kf = summary["key_empirical_finding"]
        self.assertTrue(kf["single_driver_check_explains_all_real_diffs"])
        self.assertEqual(kf["incremental_exclusions_b_to_c_on_real_official_valid"], 0)

    def test_leave_largest_contract_out_unestimable_and_single_task_retries(self) -> None:
        llo = self.report["leave_largest_contract_out"]
        self.assertEqual(
            llo["excluded_largest_contract"]["contract_id"],
            "EXP-CACTUS-SWEBENCH-LITE30-REMAINING-R10-20261002T142710Z",
        )
        rem = llo["remaining_historical"]
        self.assertEqual(rem["contracts_total"], 14)
        self.assertEqual(rem["bindings_total"], 43)
        self.assertEqual(rem["driver_source_conflicts"], 4)
        self.assertEqual(rem["conflict_contracts_count"], 4)
        self.assertEqual(rem["conflict_task_ids"], ["django__django-11019"])
        self.assertTrue(rem["conflict_single_task_retries"])
        self.assertEqual(rem["retained_bundles_total"], 1)
        self.assertEqual(rem["official_evaluator_valid_observed"], 0)
        self.assertEqual(rem["exclusion_rate_denominator"], 0)
        self.assertFalse(rem["exclusion_rate_estimable"])
        self.assertEqual(rem["unavailable_bundles_total"], 42)

    def test_write_outputs_and_markdown_sha256_integrity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            md_path = tmp_path / "report.md"
            paths = mod.write_outputs(self.report, tmp_path, root=IST_ROOT, markdown_out=md_path)
            md_text = md_path.read_text(encoding="utf-8")

            # Verify every input and output file's actual SHA-256 appears verbatim in the rendered report
            for meta in self.report["sources"].values():
                self.assertIn(meta["sha256"], md_text)
            for label in ("json", "per_attempt_csv", "contract_stratification_csv"):
                self.assertIn(mod.sha256_file(paths[label]), md_text)

            with paths["per_attempt_csv"].open(encoding="utf-8") as f:
                csv_rows = list(csv.DictReader(f))
            self.assertEqual(len(csv_rows), 101)
            self.assertEqual(sum(1 for r in csv_rows if r["policy_a_official_valid_integrity"] == "UNKNOWN"), 42)
            with paths["contract_stratification_csv"].open(encoding="utf-8") as f:
                strat_rows = list(csv.DictReader(f))
            self.assertEqual(len(strat_rows), 17)

    def test_prospective_capsule_zero_workstation_paths(self) -> None:
        cap_dir = IST_ROOT / mod.DEFAULT_CAPSULE_RELPATH
        for child in sorted(cap_dir.rglob("*")):
            if not child.is_file():
                continue
            body = child.read_text(encoding="utf-8", errors="ignore")
            for forbidden in ("/home/", "/media/", "winbot", "Samsung_T5"):
                self.assertNotIn(forbidden, body, f"Forbidden token {forbidden} found in {child.name}")


if __name__ == "__main__":
    unittest.main()
