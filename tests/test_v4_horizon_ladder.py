"""Unit tests for the EMSE v4.1 7-Rung Information-Horizon Ladder & 189/189 Specification Portability (T17-30 / T17-35)."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.generate_emse_v4_horizon_ladder import compute_horizon_ladder


class TestV4HorizonLadder(unittest.TestCase):
    def test_7_rung_horizon_gain_w2_1stage_wild_fr_and_189_portability(self) -> None:
        rep = compute_horizon_ladder(ROOT)
        s = rep["summary"]
        self.assertEqual(s["ladder_rungs"], 7)
        self.assertEqual(s["portability_engines"], 4)
        self.assertTrue(s["all_portability_engines_100pct_equivalent"])
        self.assertEqual(s["formal_parity_internal_total"], 182)
        self.assertEqual(s["formal_parity_boundary_total"], 7)
        self.assertEqual(s["formal_parity_total"], 189)
        self.assertEqual(s["formal_parity_mismatches"], 0)

        by_m = {r["method_id"]: r for r in rep["horizon_ladder"]}
        # B3 misses all Type I Silent Wild S09 and all 7 container boundary cases
        self.assertEqual(by_m["B3"]["public_type_i_caught"], 0)
        self.assertEqual(by_m["B3"]["boundary_7"], 0)
        self.assertEqual(by_m["B3"]["e01_credited"], 101)
        # W1 catches Type I Wild S09 but misses all 7 container boundary cases and Type IV degradations
        self.assertEqual(by_m["W1"]["public_type_i_caught"], 87)
        self.assertEqual(by_m["W1"]["boundary_7"], 0)
        self.assertEqual(by_m["W1"]["public_type_iv_caught"], 0)
        # W2-1stage catches 4/7 boundary pairs but suffers 185 wild false rejections on Stage-2 test resets!
        self.assertEqual(by_m["W2-1stage"]["boundary_7"], 4)
        self.assertEqual(by_m["W2-1stage"]["wild_stage2_fr"], 185)
        # CACTUS dominates every rung: 7/7 boundary, 87/87 Type I, 4/4 Type IV, 0 benign FR, 0 wild Stage-2 FR
        self.assertEqual(by_m["CACTUS"]["faults_117"], 117)
        self.assertEqual(by_m["CACTUS"]["benign_fr_39"], 0)
        self.assertEqual(by_m["CACTUS"]["boundary_7"], 7)
        self.assertEqual(by_m["CACTUS"]["public_type_i_caught"], 87)
        self.assertEqual(by_m["CACTUS"]["public_type_iv_caught"], 4)
        self.assertEqual(by_m["CACTUS"]["wild_stage2_fr"], 0)
        self.assertEqual(by_m["CACTUS"]["e01_credited"], 14)

        # All 4 portability engines pass 7/7 boundary pairs identically
        for eng in rep["specification_portability"]:
            self.assertEqual(eng["boundary_7"], 7)
            self.assertEqual(eng["wild_stage2_fr"], 0)


if __name__ == "__main__":
    unittest.main()
