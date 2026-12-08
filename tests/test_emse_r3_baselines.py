"""Unit tests for T17-17 & T17-19: zero-placeholder nine-baseline comparison, strict/audit mode split, and formal parity."""
from __future__ import annotations

from pathlib import Path
import random
import re
import sys
import unittest

IST_ROOT = Path(__file__).resolve().parents[1]
if str(IST_ROOT) not in sys.path:
    sys.path.insert(0, str(IST_ROOT))
if str(IST_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(IST_ROOT / "src"))

from scripts import generate_emse_r3_baselines as mod  # noqa: E402


class TestEmseR3Baselines(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = mod.compute_baselines_report(IST_ROOT)
        cls.by_id = {b["baseline_id"]: b for b in cls.report["baselines"]}
        cls.cohorts = mod.build_unified_cohorts(IST_ROOT)

    def test_zero_oracle_label_or_placeholder_leakage(self) -> None:
        src = (IST_ROOT / "scripts/generate_emse_r3_baselines.py").read_text(encoding="utf-8")
        for pat in (r"\bS0[1-9]\b", r"\bN0[1-3]\b", r"exclusion_reasons", r"legacy_frozen_reasons", r"dummy_img", r'"a"\s*\*\s*64'):
            self.assertIsNone(re.search(pat, src), f"Forbidden oracle/placeholder pattern {pat} found in baseline script")

        forbidden_keys = {"operator", "category", "reasons", "admitted", "verdict", "verdict3", "case_id"}
        for cname, rows in self.cohorts.items():
            for row in rows:
                overlap = forbidden_keys & set(row.keys())
                self.assertEqual(overlap, set(), f"Cohort {cname} leaked oracle keys: {overlap}")
                self.assertNotEqual(row.get("declared_derivation_sha256"), "a" * 64)
                self.assertNotIn("0" * 64, str(row.get("observed_evaluator_image") or ""))

        self.assertTrue(self.report["zero_placeholders_enforced"])
        for prow in self.report["field_provenance"]:
            self.assertEqual(prow["placeholder_used"], "NONE")

    def test_formal_evaluate_admission_v2_vs_adapter_zero_mismatches(self) -> None:
        parity = self.report["formal_vs_adapter_parity"]
        self.assertEqual(parity["total_compared"], 182)
        self.assertEqual(parity["mismatches"], 0)
        self.assertTrue(parity["exact_parity"])

    def test_blind_random_shuffle_invariance(self) -> None:
        rng = random.Random(20261203)
        for cname, rows in self.cohorts.items():
            indexed = list(enumerate(rows))
            shuffled = list(indexed)
            rng.shuffle(shuffled)
            for _, _, _, fn in mod.BASELINES:
                for mode in ("strict", "audit"):
                    orig_map = {i: fn(r, mode=mode) for i, r in indexed}
                    shuf_map = {i: fn(r, mode=mode) for i, r in shuffled}
                    self.assertEqual(orig_map, shuf_map, f"Shuffle changed {mode} verdicts on {cname}")

    def test_nine_baselines_strict_vs_audit_and_equal_privilege_parity(self) -> None:
        expected_ids = {"B0", "B1", "B2", "B3", "C-v1", "C-v2", "B2+", "B3+", "B4_AgentEval"}
        self.assertEqual(set(self.by_id), expected_ids)

        b0, b1, b2, b3, cv1, cv2 = (self.by_id[k] for k in ("B0", "B1", "B2", "B3", "C-v1", "C-v2"))

        # Historical retained valid (n=18)
        self.assertEqual(b0["hist_retained_valid_excluded"], 0)
        self.assertEqual(b3["hist_retained_valid_excluded"], 0)
        for k in ("B1", "B2", "C-v1", "C-v2", "B2+", "B3+", "B4_AgentEval"):
            self.assertEqual(self.by_id[k]["hist_retained_valid_excluded"], 18)

        # Repeat-12 strict vs audit mode separation (n=5 valid)
        self.assertEqual(cv1["repeat12_strict_rejected"], 5)
        self.assertEqual(cv1["repeat12_audit_rejected"], 5)
        for k in ("C-v2", "B2+", "B3+", "B4_AgentEval"):
            row = self.by_id[k]
            self.assertEqual((row["repeat12_strict_admitted"], row["repeat12_strict_unknown"], row["repeat12_strict_rejected"]), (0, 5, 0))
            self.assertEqual((row["repeat12_audit_admitted"], row["repeat12_audit_unknown"], row["repeat12_audit_rejected"]), (5, 0, 0))

        # Strictly blind fault detection on real on-disk artifact hashes (n=117)
        self.assertEqual(b0["fault_s01_s09_detected"], 13)
        self.assertEqual(b1["fault_s01_s09_detected"], 39)
        self.assertEqual(b2["fault_s01_s09_detected"], 65)
        self.assertEqual(b3["fault_s01_s09_detected"], 39)
        self.assertEqual(cv1["fault_s01_s09_detected"], 104)
        for k in ("C-v2", "B2+", "B3+", "B4_AgentEval"):
            self.assertEqual(self.by_id[k]["fault_s01_s09_detected"], 117)

        # Benign specificity (n=39: N01b + N02 + N03)
        self.assertEqual(b2["benign_n01_n03_false_rejections"], 13)
        self.assertEqual(cv1["benign_n01_n03_false_rejections"], 26)
        for k in ("C-v2", "B2+", "B3+", "B4_AgentEval"):
            self.assertEqual(self.by_id[k]["benign_n01_n03_false_rejections"], 0)
            self.assertEqual(self.by_id[k]["n01_hunk_ws_with_tree_rejected"], 13)
            self.assertEqual(self.by_id[k]["n01_hunk_ws_with_tree_false_equiv"], 0)
            self.assertEqual(self.by_id[k]["n01_hunk_ws_no_tree_unknown"], 13)
            self.assertEqual(self.by_id[k]["n01_hunk_ws_no_tree_false_equiv"], 0)

        # Equal-privilege parity across C-v2, B2+, B3+, B4_AgentEval
        eq = self.report["equal_privilege_parity"]
        self.assertTrue(eq["strict_mode_identical"])
        self.assertTrue(eq["audit_mode_identical"])

        # Historical 71-binding resolved bounds
        self.assertEqual((b0["hist71_resolved_lower"], b0["hist71_resolved_upper"]), (3, 45))
        self.assertEqual((b3["hist71_resolved_lower"], b3["hist71_resolved_upper"]), (0, 45))
        self.assertEqual((cv2["hist71_resolved_lower"], cv2["hist71_resolved_upper"]), (0, 39))

        lat = self.report["file_level_latency_ms"]
        self.assertGreater(lat["v2_mean_ms"], 0.1)
        self.assertGreater(lat["v2_median_ms"], 0.1)


if __name__ == "__main__":
    unittest.main()
