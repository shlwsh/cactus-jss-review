"""Unit tests for T17-18 public SWE-bench Lite ecosystem observability audit (3-state anchors, official 300-task freeze, 3000-row CSV, synthetic controls)."""
from __future__ import annotations

import csv
from pathlib import Path
import re
import sys
import unittest

IST_ROOT = Path(__file__).resolve().parents[1]
if str(IST_ROOT) not in sys.path:
    sys.path.insert(0, str(IST_ROOT))
if str(IST_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(IST_ROOT / "src"))

from scripts import audit_public_ecosystem as mod  # noqa: E402

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class TestPublicEcosystemAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cap_path = IST_ROOT / mod.CAPSULE_RELPATH
        cls.obs_path = IST_ROOT / mod.OBS3000_RELPATH
        cls.report = mod.recompute_from_capsule(IST_ROOT)

    def test_zero_workstation_paths_and_zero_prediction_redistribution(self) -> None:
        for path in (self.cap_path, self.obs_path, IST_ROOT / mod.OFFICIAL_300_RELPATH):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("/home/", text)
            self.assertNotIn("/media/", text)
            self.assertNotIn("winbot", text.lower())
            self.assertNotIn("diff --git", text)
            self.assertNotIn("model_patch", text)

        src = (IST_ROOT / "scripts/audit_public_ecosystem.py").read_text(encoding="utf-8")
        self.assertNotIn("has_frozen_contract = False", src)
        self.assertNotIn('"strict_4anchor_admitted": 0', src)
        self.assertNotIn("[:10]", src)

    def test_synthetic_complete_missing_and_conflict_controls(self) -> None:
        tasks = ["t1", "t2", "t3"]
        # 1. COMPLETE control: all 4 MPP anchors OBSERVED_PRESENT -> strict_4anchor_admitted computed dynamically (> 0)
        comp_summary, comp_rows = mod.evaluate_submission_evidence(
            code="C_FULL",
            sub_id="synthetic_complete",
            display_name="Synthetic Complete",
            paradigm="Control",
            maintainer_org="ControlOrg",
            canonical_tasks=tasks,
            results_obj={"resolved": ["t1", "t2"]},
            results_json_sha256="1" * 64,
            meta_text="checked: true\ncommit: " + ("a" * 40) + "\nimage: repo@sha256:" + ("b" * 64) + "\n",
            meta_sha256="2" * 64,
            repo_relative_files=["metadata.yaml", "results/results.json", "contract.json"],
            preds_http=200,
            preds_sha256="3" * 64,
            patch_status_by_task={"t1": "valid_diff", "t2": "valid_diff", "t3": "valid_diff"},
            task_report_results={
                "t1": (200, True, True, True),
                "t2": (200, True, True, True),
                "t3": (200, False, True, True),
            },
            probe_utc="2026-12-04T00:00:00Z",
        )
        self.assertEqual(comp_summary["mpp_anchors"]["anchors_present_of_4"], 4)
        self.assertEqual(
            comp_summary["mpp_anchors"]["states"],
            {
                "frozen_contract": "OBSERVED_PRESENT",
                "source_driver_binding": "OBSERVED_PRESENT",
                "image_digest_binding": "OBSERVED_PRESENT",
                "patch_witness_in_report": "OBSERVED_PRESENT",
            },
        )
        self.assertEqual(comp_summary["strict_4anchor_admitted"], 3)
        self.assertEqual(comp_summary["report_level_bounds"]["resolved_lower"], 2)
        self.assertEqual(comp_summary["report_level_bounds"]["resolved_upper"], 2)
        self.assertEqual(len(comp_rows), 3)

        # 2. MISSING control: all reports HTTP 404 -> patch_witness is CHANNEL_UNOBSERVABLE (not PROBED_ABSENT)
        miss_summary, _ = mod.evaluate_submission_evidence(
            code="C_MISS",
            sub_id="synthetic_missing",
            display_name="Synthetic Missing",
            paradigm="Control",
            maintainer_org="ControlOrg",
            canonical_tasks=tasks,
            results_obj={"resolved": ["t1"]},
            results_json_sha256="1" * 64,
            meta_text="checked: false\n",
            meta_sha256="2" * 64,
            repo_relative_files=["metadata.yaml", "results/results.json"],
            preds_http=200,
            preds_sha256="3" * 64,
            patch_status_by_task={"t1": "valid_diff", "t2": "empty", "t3": "valid_diff"},
            task_report_results={"t1": (404, None, False, False), "t2": (404, None, False, False), "t3": (404, None, False, False)},
            probe_utc="2026-12-04T00:00:00Z",
        )
        self.assertEqual(miss_summary["mpp_anchors"]["states"]["frozen_contract"], "PROBED_ABSENT")
        self.assertEqual(miss_summary["mpp_anchors"]["states"]["patch_witness_in_report"], "CHANNEL_UNOBSERVABLE")
        self.assertEqual(miss_summary["strict_4anchor_admitted"], 0)
        self.assertEqual(miss_summary["report_level_bounds"]["resolved_lower"], 0)
        self.assertEqual(miss_summary["report_level_bounds"]["resolved_upper"], 2)

        # 3. CONFLICT control: agg vs report disagree in BOTH directions -> all conflict IDs retained (no truncation)
        conf_summary, _ = mod.evaluate_submission_evidence(
            code="C_CONF",
            sub_id="synthetic_conflict",
            display_name="Synthetic Conflict",
            paradigm="Control",
            maintainer_org="ControlOrg",
            canonical_tasks=tasks,
            results_obj={"resolved": ["t1", "t2"]},
            results_json_sha256="1" * 64,
            meta_text="checked: true\n",
            meta_sha256="2" * 64,
            repo_relative_files=["metadata.yaml", "results/results.json"],
            preds_http=200,
            preds_sha256="3" * 64,
            patch_status_by_task={"t1": "valid_diff", "t2": "valid_diff", "t3": "valid_diff"},
            task_report_results={
                "t1": (200, True, False, False),
                "t2": (200, False, False, False),  # agg=True, report=False
                "t3": (200, True, False, False),   # agg=False, report=True
            },
            probe_utc="2026-12-04T00:00:00Z",
        )
        self.assertEqual(conf_summary["report_conflicts"], 2)
        self.assertEqual(conf_summary["conflict_false_positive"], 1)
        self.assertEqual(conf_summary["conflict_false_negative"], 1)
        self.assertEqual(conf_summary["conflict_task_ids"], ["t2", "t3"])
        self.assertEqual(conf_summary["report_level_bounds"]["resolved_lower"], 1)
        self.assertEqual(conf_summary["report_level_bounds"]["resolved_upper"], 3)

    def test_official_300_tasks_3000_csv_45_pairs_and_observability_closure(self) -> None:
        official = mod.load_official_300_tasks(IST_ROOT)
        self.assertEqual(official["task_count"], 300)
        self.assertEqual(official["source_parquet_sha256"], "438e281d80587aa7be470896ce410557002fde02d2ceee3e099331d308f62dd3")

        with self.obs_path.open("r", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual(len(rows), 3000)

        s = self.report["summary"]
        self.assertEqual(s["submissions_count"], 10)
        self.assertEqual(s["distinct_maintainers_count"], 8)
        self.assertEqual(s["tier_l_count"], 5)
        self.assertEqual(s["tier_u_count"], 5)
        self.assertEqual(s["checked_true_count"], 4)
        self.assertEqual(s["tasks_per_submission"], 300)
        self.assertEqual(s["total_observations"], 3000)
        self.assertEqual(s["total_report_other_err"], 0)
        self.assertEqual(s["total_report_http_200"] + s["total_report_http_404"], 3000)
        self.assertEqual(s["total_report_http_200"], 1460)
        self.assertEqual(s["total_report_http_404"], 1540)
        self.assertEqual(s["submissions_zero_mpp_anchors"], 10)
        self.assertEqual(s["submissions_full_mpp_anchors"], 0)
        self.assertEqual(
            s["anchor_cells_observed_present"] + s["anchor_cells_probed_absent"] + s["anchor_cells_channel_unobservable"],
            40,
        )
        # 5 Tier-U submissions have CHANNEL_UNOBSERVABLE for patch_witness_in_report -> 5 unobservable, 35 probed_absent
        self.assertEqual(s["anchor_cells_observed_present"], 0)
        self.assertEqual(s["anchor_cells_probed_absent"], 35)
        self.assertEqual(s["anchor_cells_channel_unobservable"], 5)

        self.assertEqual(s["total_aggregate_report_conflicts"], 50)
        self.assertEqual(s["submissions_with_conflicts"], 2)
        self.assertEqual(len(self.report["rank_identifiability"]["all_pairs"]), 45)
        self.assertEqual(s["rank_total_pairs"], 45)
        self.assertEqual(s["rank_overlapping_pairs"], 38)
        self.assertEqual(s["rank_identifiable_pairs"], 7)

        by_code = {sub["code"]: sub for sub in self.report["submissions"]}
        self.assertEqual(len(by_code["E01"]["conflict_task_ids"]), by_code["E01"]["report_conflicts"])
        self.assertEqual(len(by_code["E04"]["conflict_task_ids"]), by_code["E04"]["report_conflicts"])
        self.assertEqual(
            (by_code["E01"]["report_level_bounds"]["resolved_lower"], by_code["E01"]["report_level_bounds"]["resolved_upper"]),
            (101, 149),
        )
        self.assertEqual(
            (by_code["E04"]["report_level_bounds"]["resolved_lower"], by_code["E04"]["report_level_bounds"]["resolved_upper"]),
            (136, 148),
        )
        for sub in self.report["submissions"]:
            self.assertRegex(sub["results_json_sha256"], HEX64_RE)
            self.assertRegex(sub["preds_sha256"], HEX64_RE)
            self.assertEqual(sub["report_other_err"], 0)
            self.assertEqual(sub["report_http_200"] + sub["report_http_404"], 300)
            self.assertEqual(sub["extra_agg_task_ids_outside_official_300"], [])
            self.assertEqual(sub["extra_pred_task_ids_outside_official_300"], [])


if __name__ == "__main__":
    unittest.main()
