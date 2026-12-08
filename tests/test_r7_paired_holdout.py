"""Unit tests for T17-19 / T17-20 blind paired holdout adjudication & statistical inference harness."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest

IST_ROOT = Path(__file__).resolve().parents[1]
if str(IST_ROOT) not in sys.path:
    sys.path.insert(0, str(IST_ROOT))

from scripts import evaluate_r7_paired_holdout as mod  # noqa: E402


class TestR7PairedHoldout(unittest.TestCase):
    def test_exact_mcnemar_and_cohens_kappa(self) -> None:
        self.assertAlmostEqual(mod.exact_mcnemar_two_sided(0, 0), 1.0)
        self.assertAlmostEqual(mod.exact_mcnemar_two_sided(0, 10), 2.0 / 1024.0, places=6)
        k = mod.compute_cohens_kappa(["ADMIT", "REJECT", "UNKNOWN", "ADMIT"], ["ADMIT", "REJECT", "UNKNOWN", "ADMIT"])
        self.assertEqual(k["cohens_kappa"], 1.0)

    def test_un_arbitrated_disagreement_raises(self) -> None:
        bad = [{
            "record_id": "r1",
            "task_id": "t1",
            "team_id": "teamA",
            "contract_id": "c1",
            "rater_a_verdict3": "ADMIT",
            "rater_b_verdict3": "REJECT",
            "predictions": {"C-v2": "ADMIT", "B2+": "ADMIT"},
        }]
        with self.assertRaises(ValueError):
            mod.evaluate_paired_holdout(bad, n_boot=50)

    def test_parity_triggers_scoped_claim_gate_and_superiority_triggers_superiority_gate(self) -> None:
        # 1. Equal-privilege tie -> MUST adopt scoped audit methodology claim
        tied_records = []
        for i in range(40):
            truth = "ADMIT" if i < 20 else ("REJECT" if i < 32 else "UNKNOWN")
            tied_records.append({
                "record_id": f"rec-{i:03d}",
                "task_id": f"task-{i % 10}",
                "team_id": "teamA" if i < 20 else "teamB",
                "contract_id": "c1" if i < 20 else "c2",
                "rater_a_verdict3": truth,
                "rater_b_verdict3": truth,
                "adjudication_minutes": 1.5,
                "predictions": {"C-v2": truth, "B2+": truth, "B3+": truth, "B4_AgentEval": truth},
            })
        res_tie = mod.evaluate_paired_holdout(tied_records, n_boot=200)
        self.assertEqual(res_tie["claim_decision_gate"], "ADOPT_SCOPED_AUDIT_METHODOLOGY_CLAIM")
        self.assertEqual(res_tie["paired_comparisons"]["B2+"]["mcnemar_exact_p"], 1.0)
        self.assertEqual(res_tie["effort_summary"]["mean_minutes_per_record"], 1.5)

        # 2. Clear significant superiority with bounded FA/FR -> triggers superiority gate
        sup_records = []
        for i in range(40):
            truth = "ADMIT" if i < 20 else "REJECT"
            comp_pred = "ADMIT" if i >= 30 else truth  # 10 false accepts by comparators
            sup_records.append({
                "record_id": f"sup-{i:03d}",
                "task_id": f"task-{i % 20}",
                "team_id": "teamA" if i < 20 else "teamB",
                "contract_id": "c1" if i < 20 else "c2",
                "rater_a_verdict3": truth,
                "rater_b_verdict3": truth,
                "adjudication_minutes": 2.0,
                "predictions": {"C-v2": truth, "B2+": comp_pred, "B3+": comp_pred, "B4_AgentEval": comp_pred},
            })
        res_sup = mod.evaluate_paired_holdout(sup_records, n_boot=200)
        self.assertEqual(res_sup["claim_decision_gate"], "SUPPORT_METHOD_SUPERIORITY_CLAIM")
        self.assertLess(res_sup["paired_comparisons"]["B2+"]["mcnemar_exact_p"], 0.01)


if __name__ == "__main__":
    unittest.main()
