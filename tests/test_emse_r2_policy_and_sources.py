"""Unit tests for T17-02b (R2) Repeat-12 dual-policy equivalence comparison and independent source inventory."""
from __future__ import annotations

import csv
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

IST_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = IST_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import generate_emse_r2_policy_and_sources as mod  # noqa: E402

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
UTC_SEC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


class TestEmseR2PolicyAndSources(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = mod.compute_r2_report(IST_ROOT)

    def test_sanitized_capsule_and_outputs_have_zero_workstation_paths(self) -> None:
        cap_text = (IST_ROOT / mod.CAPSULE_RELPATH).read_text(encoding="utf-8")
        rep_text = json.dumps(self.report, ensure_ascii=False)
        for blob in (cap_text, rep_text):
            self.assertNotIn("/home/", blob)
            self.assertNotIn("/media/", blob)
            self.assertNotIn("winbot", blob.lower())

    def test_provenance_hashes_and_utc_timestamp(self) -> None:
        self.assertRegex(self.report["generated_at_utc"], UTC_SEC_RE)
        for meta in self.report["sources"].values():
            self.assertRegex(meta["sha256"], HEX64_RE)
        prov = self.report["repeat12_provenance"]
        self.assertTrue(prov["driver_source_consistent"])
        self.assertEqual(prov["declared_driver_sha256"], prov["source_driver_sha256"])

    def test_repeat12_same_input_dual_policy_counts(self) -> None:
        r12 = self.report["repeat12_summary"]
        self.assertEqual(r12["planned_slots"], 12)
        self.assertEqual(r12["integrity_passed"], 12)
        self.assertEqual(r12["official_evaluator_valid"], 5)
        self.assertEqual(r12["official_resolved"], 3)
        self.assertEqual(r12["official_evaluator_invalid"], 7)

        rv = r12["on_official_valid"]
        self.assertEqual(rv["policy_a_admitted"], 5)
        self.assertEqual(rv["policy_b_admitted"], 5)
        self.assertEqual(rv["policy_c_v1_legacy_admitted"], 0)
        self.assertEqual(rv["policy_c_v2_candidate_admitted"], 5)
        self.assertEqual(rv["policy_c_v2_resolved_admitted"], 3)
        self.assertEqual(rv["syntactic_duplicate_false_rejections_eliminated"], 5)

        ri = r12["on_official_invalid"]
        self.assertEqual(ri["policy_c_v1_legacy_admitted"], 0)
        self.assertEqual(ri["policy_c_v2_candidate_admitted"], 0)

    def test_controlled_three_class_policy_spec_vectors(self) -> None:
        by_id = {v["case_id"]: v for v in self.report["controlled_policy_spec_vectors"]}
        self.assertEqual(len(by_id), 6)

        # Equivalent duplicate: v1 rejects, v2 passes with audit note
        self.assertEqual(by_id["C1_equivalent_duplicate_match"]["v1_legacy_verdict"], "REJECT")
        self.assertEqual(by_id["C1_equivalent_duplicate_match"]["v2_candidate_verdict"], "PASS")
        self.assertIn("equivalent_duplicate_image_declarations", by_id["C1_equivalent_duplicate_match"]["v2_candidate_audit_note"])

        # Unique match: both pass
        self.assertEqual(by_id["C2_unique_single_match"]["v1_legacy_verdict"], "PASS")
        self.assertEqual(by_id["C2_unique_single_match"]["v2_candidate_verdict"], "PASS")

        # Conflicting contract digests: both reject
        self.assertEqual(by_id["C3_conflicting_contract_digests"]["v1_legacy_verdict"], "REJECT")
        self.assertEqual(by_id["C3_conflicting_contract_digests"]["v2_candidate_verdict"], "REJECT")
        self.assertEqual(by_id["C3_conflicting_contract_digests"]["v2_candidate_reason"], "conflicting_contract_image_digests")

        # Runtime digest mismatch: both reject
        self.assertEqual(by_id["C4_runtime_digest_mismatch"]["v1_legacy_verdict"], "REJECT")
        self.assertEqual(by_id["C4_runtime_digest_mismatch"]["v2_candidate_verdict"], "REJECT")
        self.assertEqual(by_id["C4_runtime_digest_mismatch"]["v2_candidate_reason"], "evaluator_image_digest_mismatch")

        # Insufficient evidence: v2 marks UNKNOWN (fail-closed)
        self.assertEqual(by_id["C5_missing_runtime_image"]["v1_legacy_verdict"], "SKIPPED_NOT_CHECKED")
        self.assertEqual(by_id["C5_missing_runtime_image"]["v2_candidate_verdict"], "UNKNOWN")
        self.assertEqual(by_id["C5_missing_runtime_image"]["v2_candidate_reason"], "insufficient_image_evidence")

        self.assertEqual(by_id["C6_missing_contract_entry"]["v1_legacy_verdict"], "REJECT")
        self.assertEqual(by_id["C6_missing_contract_entry"]["v2_candidate_verdict"], "UNKNOWN")
        self.assertEqual(by_id["C6_missing_contract_entry"]["v2_candidate_reason"], "insufficient_image_evidence")

    def test_independent_source_inventory_completeness(self) -> None:
        inv = self.report["independent_source_inventory"]
        self.assertEqual(len(inv), 4)
        ids = {r["source_id"] for r in inv}
        self.assertIn("EXT-01_swebench_E1_OpenHands", ids)
        self.assertIn("EXT-02_swebench_E2_Agentless", ids)
        self.assertIn("EXT-03_HAL_HolisticAgentLeaderboard", ids)
        self.assertIn("EXT-04_EvidenceSupportedBounds", ids)

    def test_write_outputs_and_markdown_sha256_integrity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            md_path = tmp_path / "r2_report.md"
            paths = mod.write_outputs(self.report, tmp_path, root=IST_ROOT, markdown_out=md_path)
            md_text = md_path.read_text(encoding="utf-8")

            for meta in self.report["sources"].values():
                self.assertIn(meta["sha256"], md_text)
            for label in ("json", "repeat12_csv", "independent_sources_csv"):
                self.assertIn(mod.sha256_file(paths[label]), md_text)

            with paths["repeat12_csv"].open(encoding="utf-8") as f:
                r12_rows = list(csv.DictReader(f))
            self.assertEqual(len(r12_rows), 12)
            with paths["independent_sources_csv"].open(encoding="utf-8") as f:
                src_rows = list(csv.DictReader(f))
            self.assertEqual(len(src_rows), 4)


if __name__ == "__main__":
    unittest.main()
