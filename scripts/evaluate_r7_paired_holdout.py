"""Blind paired holdout adjudication & statistical analysis harness (T17-19 / T17-20).

Implements the pre-registered evaluation pipeline for comparing CACTUS v2 against equal-privilege
independent baselines (B2+, B3+, B4_AgentEval) on an external custodian-supplied holdout batch
with independent two-rater blind ground truth.

Metrics & inference:
  - Two-rater blind reconciliation + unweighted Cohen's kappa (refuses un-arbitrated splits).
  - Exact two-sided McNemar test on paired discordant adjudications.
  - Paired accuracy difference (Delta), false-accept (FA), false-reject (FR), abstention,
    decided coverage, and asymmetric cost-weighted loss.
  - Task-cluster bootstrap 95% confidence intervals (clustered by `task_id`).
  - Stratification by `team_id` and `contract_id`, plus per-record adjudication effort logging.
  - Automatic claim-decision gate enforcing pre-registered `delta_min`, `max_fa_rate`, and `max_fr_rate`.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
import math
from pathlib import Path
import random
from typing import Any

VALID_VERDICTS = ("ADMIT", "REJECT", "UNKNOWN")


def compute_cohens_kappa(rater_a: list[str], rater_b: list[str]) -> dict[str, Any]:
    if len(rater_a) != len(rater_b) or not rater_a:
        raise ValueError("Rater lists must be non-empty and equal length")
    n = len(rater_a)
    agree = sum(a == b for a, b in zip(rater_a, rater_b))
    p_o = agree / n
    ca = Counter(rater_a)
    cb = Counter(rater_b)
    p_e = sum((ca[v] / n) * (cb[v] / n) for v in VALID_VERDICTS)
    kappa = 1.0 if abs(1.0 - p_e) < 1e-12 else (p_o - p_e) / (1.0 - p_e)
    return {
        "n": n,
        "agreements": agree,
        "disagreements": n - agree,
        "raw_agreement": round(p_o, 4),
        "cohens_kappa": round(kappa, 4),
    }


def reconcile_two_rater_ground_truth(records: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rater_a: list[str] = []
    rater_b: list[str] = []
    reconciled: list[dict[str, Any]] = []
    for rec in records:
        va = str(rec.get("rater_a_verdict3") or "").upper()
        vb = str(rec.get("rater_b_verdict3") or "").upper()
        if va not in VALID_VERDICTS or vb not in VALID_VERDICTS:
            raise ValueError(f"Invalid rater verdicts on record {rec.get('record_id')}: {va}, {vb}")
        rater_a.append(va)
        rater_b.append(vb)
        if va == vb:
            truth = va
        else:
            arb = str(rec.get("arbitrator_verdict3") or "").upper()
            if arb not in VALID_VERDICTS:
                raise ValueError(f"Un-arbitrated rater disagreement on record {rec.get('record_id')}: {va} vs {vb}")
            truth = arb
        reconciled.append({**rec, "ground_truth_verdict3": truth})
    return reconciled, compute_cohens_kappa(rater_a, rater_b)


def exact_mcnemar_two_sided(n01: int, n10: int) -> float:
    """Exact two-sided binomial McNemar p-value for discordant counts (n01, n10)."""
    n_disc = n01 + n10
    if n_disc == 0:
        return 1.0
    k = min(n01, n10)
    tail = sum(math.comb(n_disc, i) for i in range(k + 1)) / (2 ** n_disc)
    return min(1.0, 2.0 * tail)


def _score_method(
    preds: list[str],
    truths: list[str],
    *,
    w_fa: float = 5.0,
    w_fr: float = 2.0,
    w_unk: float = 1.0,
) -> dict[str, Any]:
    n = len(truths)
    if n == 0:
        raise ValueError("Empty evaluation set")
    correct = sum(p == t for p, t in zip(preds, truths))
    non_admit_truth = sum(t != "ADMIT" for t in truths)
    admit_truth = sum(t == "ADMIT" for t in truths)
    fa = sum(p == "ADMIT" and t != "ADMIT" for p, t in zip(preds, truths))
    fr = sum(p == "REJECT" and t == "ADMIT" for p, t in zip(preds, truths))
    unk = sum(p == "UNKNOWN" for p in preds)
    decided = n - unk
    weighted_loss = (
        w_fa * fa
        + w_fr * fr
        + w_unk * sum(p == "UNKNOWN" and t != "UNKNOWN" for p, t in zip(preds, truths))
    ) / n
    return {
        "n": n,
        "correct": correct,
        "accuracy": round(correct / n, 4),
        "false_accepts": fa,
        "false_accept_rate": round(fa / non_admit_truth, 4) if non_admit_truth else 0.0,
        "false_rejects": fr,
        "false_reject_rate": round(fr / admit_truth, 4) if admit_truth else 0.0,
        "abstentions": unk,
        "abstention_rate": round(unk / n, 4),
        "decided_coverage": round(decided / n, 4),
        "mean_asymmetric_loss": round(weighted_loss, 4),
    }


def _cluster_bootstrap_paired_diff(
    records: list[dict[str, Any]],
    primary_method: str,
    comparator_method: str,
    *,
    cluster_key: str = "task_id",
    n_boot: int = 2000,
    seed: int = 20261204,
) -> dict[str, float]:
    clusters: dict[str, list[tuple[int, int]]] = defaultdict(list)
    for rec in records:
        t = rec["ground_truth_verdict3"]
        c_p = int(rec["predictions"][primary_method] == t)
        c_b = int(rec["predictions"][comparator_method] == t)
        clusters[str(rec[cluster_key])].append((c_p, c_b))

    cluster_ids = sorted(clusters.keys())
    k = len(cluster_ids)
    rng = random.Random(seed)
    diffs: list[float] = []
    for _ in range(n_boot):
        sum_p = 0
        sum_b = 0
        total = 0
        for cid in (cluster_ids[rng.randrange(k)] for _ in range(k)):
            for cp, cb in clusters[cid]:
                sum_p += cp
                sum_b += cb
                total += 1
        diffs.append((sum_p - sum_b) / total)
    diffs.sort()
    lo_idx = max(0, int(0.025 * n_boot))
    hi_idx = min(n_boot - 1, int(0.975 * n_boot))
    return {
        "ci95_low": round(diffs[lo_idx], 4),
        "ci95_high": round(diffs[hi_idx], 4),
        "cluster_count": k,
    }


def evaluate_paired_holdout(
    records: list[dict[str, Any]],
    *,
    primary_method: str = "C-v2",
    equal_privilege_comparators: tuple[str, ...] = ("B2+", "B3+", "B4_AgentEval"),
    delta_min: float = 0.05,
    max_fa_rate: float = 0.02,
    max_fr_rate: float = 0.05,
    alpha: float = 0.05,
    n_boot: int = 2000,
) -> dict[str, Any]:
    """Run full pre-registered paired holdout evaluation and emit claim-decision gate verdict."""
    reconciled, kappa = reconcile_two_rater_ground_truth(records)
    methods = sorted({m for r in reconciled for m in r["predictions"].keys()})
    if primary_method not in methods:
        raise ValueError(f"Primary method {primary_method} absent from predictions")

    truths = [r["ground_truth_verdict3"] for r in reconciled]
    per_method = {
        m: _score_method([r["predictions"][m] for r in reconciled], truths)
        for m in methods
    }

    paired_comparisons: dict[str, Any] = {}
    for comp in methods:
        if comp == primary_method:
            continue
        n10 = sum(
            r["predictions"][primary_method] == r["ground_truth_verdict3"]
            and r["predictions"][comp] != r["ground_truth_verdict3"]
            for r in reconciled
        )
        n01 = sum(
            r["predictions"][primary_method] != r["ground_truth_verdict3"]
            and r["predictions"][comp] == r["ground_truth_verdict3"]
            for r in reconciled
        )
        delta = round(per_method[primary_method]["accuracy"] - per_method[comp]["accuracy"], 4)
        p_val = round(exact_mcnemar_two_sided(n01, n10), 6)
        boot = _cluster_bootstrap_paired_diff(reconciled, primary_method, comp, n_boot=n_boot)
        paired_comparisons[comp] = {
            "primary_only_correct_n10": n10,
            "comparator_only_correct_n01": n01,
            "accuracy_diff_delta": delta,
            "mcnemar_exact_p": p_val,
            "task_cluster_bootstrap": boot,
            "meets_delta_min": delta >= delta_min,
            "meets_alpha": p_val < alpha,
        }

    # Stratification by team_id and contract_id
    by_team: dict[str, Any] = {}
    for team_id in sorted({str(r.get("team_id", "unknown")) for r in reconciled}):
        sub = [r for r in reconciled if str(r.get("team_id", "unknown")) == team_id]
        sub_truths = [r["ground_truth_verdict3"] for r in sub]
        by_team[team_id] = {
            "n": len(sub),
            "primary_metrics": _score_method([r["predictions"][primary_method] for r in sub], sub_truths),
        }

    by_contract: dict[str, Any] = {}
    for cid in sorted({str(r.get("contract_id", "unknown")) for r in reconciled}):
        sub = [r for r in reconciled if str(r.get("contract_id", "unknown")) == cid]
        sub_truths = [r["ground_truth_verdict3"] for r in sub]
        by_contract[cid] = {
            "n": len(sub),
            "primary_metrics": _score_method([r["predictions"][primary_method] for r in sub], sub_truths),
        }

    # Adjudication effort logging
    efforts = [float(r["adjudication_minutes"]) for r in reconciled if r.get("adjudication_minutes") is not None]
    effort_summary = {
        "logged_records": len(efforts),
        "total_minutes": round(sum(efforts), 2),
        "mean_minutes_per_record": round(sum(efforts) / len(efforts), 2) if efforts else None,
    }

    # Pre-registered claim decision gate
    p_stats = per_method[primary_method]
    active_eq = [c for c in equal_privilege_comparators if c in paired_comparisons]
    superior_to_all_eq = bool(active_eq) and all(
        paired_comparisons[c]["meets_delta_min"] and paired_comparisons[c]["meets_alpha"]
        for c in active_eq
    )
    within_error_bounds = (
        p_stats["false_accept_rate"] <= max_fa_rate
        and p_stats["false_reject_rate"] <= max_fr_rate
    )
    claim_gate = (
        "SUPPORT_METHOD_SUPERIORITY_CLAIM"
        if (superior_to_all_eq and within_error_bounds)
        else "ADOPT_SCOPED_AUDIT_METHODOLOGY_CLAIM"
    )

    return {
        "schema_version": "1.0",
        "primary_method": primary_method,
        "record_count": len(reconciled),
        "rater_reliability": kappa,
        "per_method": per_method,
        "paired_comparisons": paired_comparisons,
        "stratified_by_team": by_team,
        "stratified_by_contract": by_contract,
        "effort_summary": effort_summary,
        "pre_registered_thresholds": {
            "delta_min": delta_min,
            "max_fa_rate": max_fa_rate,
            "max_fr_rate": max_fr_rate,
            "alpha": alpha,
        },
        "claim_decision_gate": claim_gate,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-json", type=Path, required=True)
    parser.add_argument("--output-json", type=Path, required=True)
    args = parser.parse_args()

    payload = json.loads(args.input_json.read_text(encoding="utf-8"))
    records = payload["records"] if isinstance(payload, dict) else payload
    report = evaluate_paired_holdout(records)
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"claim_decision_gate={report['claim_decision_gate']} sha256={hashlib.sha256(args.output_json.read_bytes()).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
