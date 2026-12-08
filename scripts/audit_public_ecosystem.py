"""Read-only cross-submission public SWE-bench Lite ecosystem audit (T17-18 / R7 Observability Hardening).

Audits 10 pre-registered public submissions spanning 8 distinct maintainer organizations from
`swe-bench/experiments` pinned at commit `40f164d5b8f1d249bf95a6df8b74b577fd8e519d` across the
official frozen 300-task SWE-bench Lite test split (`b0dde1093fe417d83b7184254edf8199c1f0dff5`,
parquet SHA-256 `438e281d80587aa7be470896ce410557002fde02d2ceee3e099331d308f62dd3`, MIT license),
producing 3,000 task-submission observation rows and all 45 pairwise interval comparisons.

Strict compliance boundary:
  - Strictly read-only over public Git metadata and anonymous public S3 endpoints.
  - NEVER writes or redistributes raw third-party prediction patches (`model_patch`) into the
    repository or Tier-1 review ZIP; stores only SHA-256 fingerprints, 3-state observability codes,
    de-identified per-task boolean/HTTP statuses, and aggregate counts.
  - Distinguishes `OBSERVED_PRESENT`, `PROBED_ABSENT`, and `CHANNEL_UNOBSERVABLE` for every
    channel and Minimal Provenance Profile (MPP) anchor without hardcoded zero constants.
  - Clarifies that interval overlap quantifies epistemic rank unidentifiability under `[R_min, R_max]`,
    not an observed rank-inversion rate.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import time
from typing import Any
import urllib.error
import urllib.request

from cactus.governance.admission_v2 import cohort_resolved_bounds

ROOT = Path(__file__).resolve().parents[1]
PINNED_COMMIT = "40f164d5b8f1d249bf95a6df8b74b577fd8e519d"
OFFICIAL_300_RELPATH = Path("paper/data/public_ecosystem_capsule/swebench_lite_official_300_task_ids.json")
CAPSULE_RELPATH = Path("paper/data/public_ecosystem_capsule/public_ecosystem_audit.json")
OBS3000_RELPATH = Path("paper/data/public_ecosystem_capsule/public_ecosystem_3000_observations.csv")
S3_BASE = "https://swe-bench-submissions.s3.amazonaws.com"

SELECTION_CRITERIA = (
    "Pre-registered 10-submission cross-paradigm sample from swe-bench/experiments@40f164d5b8f1d249bf95a6df8b74b577fd8e519d "
    "(evaluation/lite) covering 6 agent paradigms (interactive, agentless, AST-search, tree-search, editor-centric, "
    "commercial/hybrid) across 8 distinct maintainer organizations (UIUC Agentless contributes E02 and E07; "
    "Princeton SWE-agent contributes E03 and E04; all other 6 submissions have distinct maintainers), "
    "spanning both officially hosted S3 logs (Tier L, 5 submissions) and unhosted self-reported entries (Tier U, 5 submissions)."
)

# 10 pre-registered submissions spanning 8 distinct maintainer organizations
SELECTED_SUBMISSIONS = (
    ("E01", "20241025_OpenHands-CodeAct-2.1-sonnet-20241022", "OpenHands CodeAct 2.1", "Interactive agent", "All-Hands AI (OpenHands)"),
    ("E02", "20241028_agentless-1.5_gpt4o", "Agentless-1.5 (GPT-4o)", "Agentless pipeline", "UIUC (Agentless)"),
    ("E03", "20240620_sweagent_claude3.5sonnet", "SWE-agent (Claude 3.5)", "Interactive agent", "Princeton NLP (SWE-agent)"),
    ("E04", "20250226_sweagent_claude-3-7-sonnet-20250219", "SWE-agent (Claude 3.7)", "Interactive agent", "Princeton NLP (SWE-agent)"),
    ("E05", "20240621_autocoderover-v20240620", "AutoCodeRover v20240620", "AST-search agent", "NUS (AutoCodeRover)"),
    ("E06", "20241117_moatless_claude-3.5-sonnet-20241022", "Moatless Tools (Claude 3.5)", "Tree-search agent", "Moatless Tools"),
    ("E07", "20241202_agentless-1.5_claude-3.5-sonnet-20241022", "Agentless-1.5 (Claude 3.5)", "Agentless pipeline", "UIUC (Agentless)"),
    ("E08", "20240523_aider", "Aider", "Editor-centric agent", "Aider"),
    ("E09", "20240702_codestory_aide_mixed", "CodeStory Aide", "Commercial hybrid", "CodeStory"),
    ("E10", "20240721_amazon-q-developer-agent-20240719-dev", "Amazon Q Developer", "Commercial agent", "Amazon (AWS)"),
)

OBS3000_COLUMNS = [
    "code",
    "submission_id",
    "maintainer_org",
    "task_id",
    "agg_resolved",
    "report_http",
    "report_resolved",
    "report_has_patch_witness",
    "patch_syntax_status",
    "agg_vs_report_state",
    "symmetric_verdict3",
    "probe_utc",
    "results_json_sha256",
    "preds_sha256",
]

CONTRACT_KEYWORDS = ("contract_sha256", "frozen_contract", "experiment_id", "session_authorization")
PATCH_WITNESS_KEYS = (
    "patch_sha256",
    "model_patch_sha256",
    "evaluated_patch_sha256",
    "canonical_patch_sha256",
    "transport_patch_sha256",
    "post_apply_tree_sha256",
    "joint_witness_sha256",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_official_300_tasks(root: Path) -> dict[str, Any]:
    path = (root / OFFICIAL_300_RELPATH).resolve()
    obj = json.loads(path.read_text(encoding="utf-8"))
    ids = obj["task_ids"]
    if len(ids) != 300 or len(set(ids)) != 300:
        raise ValueError(f"Official SWE-bench Lite task freeze invalid: count={len(ids)}, unique={len(set(ids))}")
    digest = hashlib.sha256(("\n".join(ids) + "\n").encode("utf-8")).hexdigest()
    if digest != obj["task_ids_sha256"]:
        raise ValueError("Official 300-task ID digest mismatch")
    return obj


def _http_get(url: str, timeout: int = 20, retries: int = 4) -> tuple[int, bytes]:
    req = urllib.request.Request(url, headers={"User-Agent": "CACTUS-readonly-ecosystem-audit/2.0"})
    last_status = 0
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            if exc.code in (429, 500, 502, 503, 504) and attempt + 1 < retries:
                time.sleep(0.5 * (2 ** attempt))
                last_status = exc.code
                continue
            return exc.code, b""
        except Exception:
            last_status = 0
            if attempt + 1 < retries:
                time.sleep(0.5 * (2 ** attempt))
    return last_status, b""


def _is_valid_unified_diff(patch: str) -> bool:
    if not isinstance(patch, str) or not patch.strip():
        return False
    return "--- " in patch and "+++ " in patch and "@@" in patch


def _parse_metadata_checked(meta_text: str) -> bool | None:
    m = re.search(r"(?m)^\s*checked\s*:\s*(true|false)\s*$", meta_text, re.I)
    if m:
        return m.group(1).lower() == "true"
    return None


def evaluate_submission_evidence(
    *,
    code: str,
    sub_id: str,
    display_name: str,
    paradigm: str,
    maintainer_org: str,
    canonical_tasks: list[str],
    results_obj: dict[str, Any],
    results_json_sha256: str,
    meta_text: str | None,
    meta_sha256: str,
    repo_relative_files: list[str],
    preds_http: int,
    preds_sha256: str,
    patch_status_by_task: dict[str, str],
    task_report_results: dict[str, tuple[int, bool | None, bool, bool]],
    probe_utc: str,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Pure, unit-testable evaluator classifying 3-state observability, bounds, and 4-anchor admission.

    `task_report_results[tid]` = (http_status, resolved_flag_or_None, has_patch_witness, has_image_digest).
    """
    canonical_set = set(canonical_tasks)
    if len(canonical_tasks) != len(canonical_set):
        raise ValueError("canonical_tasks must be unique")

    agg_resolved = set(results_obj.get("resolved", []))
    no_generation = set(results_obj.get("no_generation", []))
    no_logs = set(results_obj.get("no_logs", []))

    extra_agg_tasks = sorted(agg_resolved - canonical_set)
    extra_pred_tasks = sorted(set(patch_status_by_task.keys()) - canonical_set)
    pred_task_set_equal = (set(patch_status_by_task.keys()) == canonical_set) if preds_http == 200 else False

    report_http_200 = 0
    report_http_404 = 0
    report_other_err = 0
    report_consistent = 0
    report_conflicts = 0
    report_only_resolved = 0
    conflict_false_positive = 0
    conflict_false_negative = 0
    reports_with_patch_witness = 0
    reports_with_image_digest = 0
    conflict_task_ids: list[str] = []

    b3_records: list[tuple[str, bool | None]] = []
    obs_rows: list[dict[str, Any]] = []

    # 1. Dynamically inspect all 4 MPP anchors using 3-state observability:
    #    OBSERVED_PRESENT | PROBED_ABSENT | CHANNEL_UNOBSERVABLE
    meta_present = meta_text is not None and len(meta_text.strip()) > 0
    has_contract_file = any(
        ("contract" in f.lower() and f.lower().endswith((".json", ".yaml", ".yml")))
        for f in repo_relative_files
    )
    has_contract_in_meta = bool(meta_text and any(kw in meta_text.lower() for kw in CONTRACT_KEYWORDS))
    if not repo_relative_files and not meta_present:
        anchor_frozen_contract = "CHANNEL_UNOBSERVABLE"
    elif has_contract_file or has_contract_in_meta:
        anchor_frozen_contract = "OBSERVED_PRESENT"
    else:
        anchor_frozen_contract = "PROBED_ABSENT"

    if not meta_present:
        anchor_source_driver = "CHANNEL_UNOBSERVABLE"
    elif re.search(r"\b[0-9a-f]{40}\b", meta_text or ""):
        anchor_source_driver = "OBSERVED_PRESENT"
    else:
        anchor_source_driver = "PROBED_ABSENT"

    for tid in canonical_tasks:
        st, rflag, has_pw, has_img = task_report_results.get(tid, (404, None, False, False))
        in_agg = tid in agg_resolved
        pstat = patch_status_by_task.get(tid, "missing" if preds_http == 200 else "preds_unavailable")

        if has_pw:
            reports_with_patch_witness += 1
        if has_img:
            reports_with_image_digest += 1

        if st == 200 and rflag is not None:
            report_http_200 += 1
            if rflag:
                report_only_resolved += 1
            if rflag == in_agg:
                report_consistent += 1
                agg_state = "CONSISTENT_RESOLVED" if rflag else "CONSISTENT_UNRESOLVED"
                if rflag and pstat == "valid_diff":
                    verdict3, y_obs = "ADMIT", True
                elif not rflag:
                    verdict3, y_obs = "ADMIT", False
                else:
                    verdict3, y_obs = "REJECT", False
            else:
                report_conflicts += 1
                conflict_task_ids.append(tid)
                if in_agg and not rflag:
                    conflict_false_positive += 1
                    agg_state = "CONFLICT_AGG_TRUE_REPORT_FALSE"
                else:
                    conflict_false_negative += 1
                    agg_state = "CONFLICT_AGG_FALSE_REPORT_TRUE"
                if pstat == "valid_diff":
                    verdict3, y_obs = "UNKNOWN", True
                else:
                    verdict3, y_obs = "REJECT", False
        elif st == 404:
            report_http_404 += 1
            agg_state = "REPORT_HTTP_404"
            if preds_http == 200 and pstat in ("empty", "missing", "invalid_diff"):
                verdict3, y_obs = "REJECT", False
            else:
                verdict3, y_obs = "UNKNOWN", None
        else:
            report_other_err += 1
            agg_state = f"REPORT_HTTP_{st}"
            verdict3, y_obs = "UNKNOWN", None

        b3_records.append((verdict3, y_obs))
        obs_rows.append({
            "code": code,
            "submission_id": sub_id,
            "maintainer_org": maintainer_org,
            "task_id": tid,
            "agg_resolved": in_agg,
            "report_http": st,
            "report_resolved": "" if rflag is None else rflag,
            "report_has_patch_witness": has_pw,
            "patch_syntax_status": pstat,
            "agg_vs_report_state": agg_state,
            "symmetric_verdict3": verdict3,
            "probe_utc": probe_utc,
            "results_json_sha256": results_json_sha256,
            "preds_sha256": preds_sha256,
        })

    if not meta_present and report_http_200 == 0:
        anchor_image_digest = "CHANNEL_UNOBSERVABLE"
    elif (meta_text and "sha256:" in meta_text) or reports_with_image_digest > 0:
        anchor_image_digest = "OBSERVED_PRESENT"
    else:
        anchor_image_digest = "PROBED_ABSENT"

    if report_http_200 == 0:
        anchor_patch_witness = "CHANNEL_UNOBSERVABLE"
    elif reports_with_patch_witness > 0:
        anchor_patch_witness = "OBSERVED_PRESENT"
    else:
        anchor_patch_witness = "PROBED_ABSENT"

    anchor_states = {
        "frozen_contract": anchor_frozen_contract,
        "source_driver_binding": anchor_source_driver,
        "image_digest_binding": anchor_image_digest,
        "patch_witness_in_report": anchor_patch_witness,
    }
    anchors_present = sum(1 for v in anchor_states.values() if v == "OBSERVED_PRESENT")
    anchors_probed_absent = sum(1 for v in anchor_states.values() if v == "PROBED_ABSENT")
    anchors_unobservable = sum(1 for v in anchor_states.values() if v == "CHANNEL_UNOBSERVABLE")

    # Dynamically compute strict 4-anchor admission (NEVER hardcoded to 0!)
    all_four_present = anchors_present == 4
    strict_4anchor_admitted = 0
    if all_four_present:
        for row in obs_rows:
            if row["symmetric_verdict3"] == "ADMIT" and row["report_has_patch_witness"]:
                strict_4anchor_admitted += 1

    bounds_b3 = cohort_resolved_bounds(b3_records)
    logs_hosted = report_http_200 > 0
    log_tier = "Tier_L_hosted" if logs_hosted else "Tier_U_unhosted"

    channel_observability = {
        "repo_metadata_channel": "OBSERVED_PRESENT" if meta_present else "PROBED_ABSENT",
        "repo_results_channel": "OBSERVED_PRESENT" if bool(results_json_sha256) else "PROBED_ABSENT",
        "s3_predictions_channel": (
            "OBSERVED_PRESENT"
            if preds_http == 200
            else ("PROBED_ABSENT" if preds_http == 404 else "CHANNEL_UNOBSERVABLE")
        ),
        "s3_per_task_reports_channel": (
            "OBSERVED_PRESENT"
            if report_http_200 == len(canonical_tasks)
            else ("PARTIAL_OBSERVED" if report_http_200 > 0 else "CHANNEL_UNOBSERVABLE")
        ),
    }

    valid_diff_count = sum(1 for tid in canonical_tasks if patch_status_by_task.get(tid) == "valid_diff")
    empty_patch_count = sum(1 for tid in canonical_tasks if patch_status_by_task.get(tid) == "empty")
    invalid_diff_count = sum(1 for tid in canonical_tasks if patch_status_by_task.get(tid) == "invalid_diff")
    missing_pred_count = sum(1 for tid in canonical_tasks if tid not in patch_status_by_task)

    summary_rec = {
        "code": code,
        "submission_id": sub_id,
        "display_name": display_name,
        "paradigm": paradigm,
        "maintainer_org": maintainer_org,
        "tags_checked": _parse_metadata_checked(meta_text or ""),
        "official_logs_hosted": logs_hosted,
        "log_tier": log_tier,
        "probe_utc": probe_utc,
        "results_json_sha256": results_json_sha256,
        "metadata_yaml_sha256": meta_sha256,
        "preds_http": preds_http,
        "preds_sha256": preds_sha256,
        "total_tasks": len(canonical_tasks),
        "official_300_task_set_equal_in_preds": pred_task_set_equal,
        "extra_agg_task_ids_outside_official_300": extra_agg_tasks,
        "extra_pred_task_ids_outside_official_300": extra_pred_tasks,
        "reported_resolved": len(agg_resolved & canonical_set),
        "report_only_resolved": report_only_resolved,
        "reported_rate_pct": round(100.0 * len(agg_resolved & canonical_set) / len(canonical_tasks), 2),
        "no_generation_count": len(no_generation),
        "no_logs_count": len(no_logs),
        "valid_diff_count": valid_diff_count,
        "empty_patch_count": empty_patch_count,
        "invalid_diff_count": invalid_diff_count,
        "missing_pred_count": missing_pred_count,
        "report_http_200": report_http_200,
        "report_http_404": report_http_404,
        "report_other_err": report_other_err,
        "report_consistent": report_consistent,
        "report_conflicts": report_conflicts,
        "conflict_false_positive": conflict_false_positive,
        "conflict_false_negative": conflict_false_negative,
        "conflict_task_ids": sorted(conflict_task_ids),
        "channel_observability": channel_observability,
        "mpp_anchors": {
            "frozen_contract": anchor_frozen_contract == "OBSERVED_PRESENT",
            "source_driver_binding": anchor_source_driver == "OBSERVED_PRESENT",
            "image_digest_binding": anchor_image_digest == "OBSERVED_PRESENT",
            "patch_witness_in_report": anchor_patch_witness == "OBSERVED_PRESENT",
            "states": anchor_states,
            "anchors_present_of_4": anchors_present,
            "anchors_probed_absent_of_4": anchors_probed_absent,
            "anchors_unobservable_of_4": anchors_unobservable,
        },
        "report_level_bounds": {
            "resolved_lower": bounds_b3["resolved_lower"],
            "resolved_upper": bounds_b3["resolved_upper"],
            "rate_lower_pct": round(100.0 * bounds_b3["rate_lower"], 2),
            "rate_upper_pct": round(100.0 * bounds_b3["rate_upper"], 2),
            "interval_width_pct": round(100.0 * bounds_b3["interval_width"], 2),
            "admitted_count": bounds_b3["admitted_count"],
            "unknown_count": bounds_b3["unknown_count"],
            "rejected_count": bounds_b3["rejected_count"],
        },
        "strict_4anchor_admitted": strict_4anchor_admitted,
    }
    return summary_rec, obs_rows


def _probe_single_submission(
    repo_dir: Path,
    code: str,
    sub_id: str,
    display_name: str,
    paradigm: str,
    maintainer_org: str,
    canonical_tasks: list[str],
    workers: int = 24,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    probe_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sub_dir = repo_dir / "evaluation/lite" / sub_id
    results_path = sub_dir / "results/results.json"
    meta_path = sub_dir / "metadata.yaml"

    repo_files = sorted(p.relative_to(sub_dir).as_posix() for p in sub_dir.rglob("*") if p.is_file())
    results_bytes = results_path.read_bytes()
    results_obj = json.loads(results_bytes.decode("utf-8"))
    meta_text = meta_path.read_text(encoding="utf-8") if meta_path.is_file() else None
    meta_sha = sha256_file(meta_path) if meta_path.is_file() else ""

    # 1. Stream all_preds.jsonl in memory (NEVER written to disk)
    preds_url = f"{S3_BASE}/lite/{sub_id}/all_preds.jsonl"
    preds_http, preds_bytes = _http_get(preds_url, timeout=45)
    preds_sha = sha256_bytes(preds_bytes) if preds_http == 200 else ""
    patch_status_by_task: dict[str, str] = {}
    if preds_http == 200:
        for line in preds_bytes.decode("utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            tid = rec.get("instance_id")
            if not isinstance(tid, str):
                continue
            patch = rec.get("model_patch")
            if not isinstance(patch, str) or not patch.strip():
                patch_status_by_task[tid] = "empty"
            elif _is_valid_unified_diff(patch):
                patch_status_by_task[tid] = "valid_diff"
            else:
                patch_status_by_task[tid] = "invalid_diff"

    # 2. Probe S3 per-task report.json across all 300 official tasks
    def _probe_task(tid: str) -> tuple[str, int, bool | None, bool, bool]:
        url = f"{S3_BASE}/lite/{sub_id}/logs/{tid}/report.json"
        status, body = _http_get(url, timeout=15)
        if status != 200 or not body:
            return tid, status, None, False, False
        try:
            text_body = body.decode("utf-8", errors="replace")
            obj = json.loads(text_body)
            inner = obj.get(tid, obj) if isinstance(obj, dict) else {}
            res_flag = inner.get("resolved") if isinstance(inner, dict) else None
            has_pw = isinstance(inner, dict) and any(k in inner for k in PATCH_WITNESS_KEYS)
            has_img = "sha256:" in text_body
            return tid, status, (bool(res_flag) if isinstance(res_flag, bool) else None), has_pw, has_img
        except Exception:
            return tid, status, None, False, False

    task_report_results: dict[str, tuple[int, bool | None, bool, bool]] = {}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(_probe_task, tid): tid for tid in canonical_tasks}
        for fut in as_completed(futs):
            tid, st, rflag, has_pw, has_img = fut.result()
            task_report_results[tid] = (st, rflag, has_pw, has_img)

    return evaluate_submission_evidence(
        code=code,
        sub_id=sub_id,
        display_name=display_name,
        paradigm=paradigm,
        maintainer_org=maintainer_org,
        canonical_tasks=canonical_tasks,
        results_obj=results_obj,
        results_json_sha256=sha256_bytes(results_bytes),
        meta_text=meta_text,
        meta_sha256=meta_sha,
        repo_relative_files=repo_files,
        preds_http=preds_http,
        preds_sha256=preds_sha,
        patch_status_by_task=patch_status_by_task,
        task_report_results=task_report_results,
        probe_utc=probe_utc,
    )


def _compute_rank_overlaps(submissions: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute ALL pairwise epistemic unidentifiability relations under `[R_min, R_max]` (not actual rank-inversion rate)."""
    n = len(submissions)
    total_pairs = n * (n - 1) // 2
    all_pairs: list[dict[str, Any]] = []
    overlapping_pairs: list[dict[str, Any]] = []
    adjacent_overlaps = 0

    ranked = sorted(submissions, key=lambda s: (-s["reported_resolved"], s["code"]))
    for i in range(n):
        for j in range(i + 1, n):
            a, b = ranked[i], ranked[j]
            la, ua = a["report_level_bounds"]["resolved_lower"], a["report_level_bounds"]["resolved_upper"]
            lb, ub = b["report_level_bounds"]["resolved_lower"], b["report_level_bounds"]["resolved_upper"]
            overlaps = max(la, lb) <= min(ua, ub)
            rec = {
                "pair": f"{a['code']}_vs_{b['code']}",
                "a_code": a["code"],
                "b_code": b["code"],
                "a_reported": a["reported_resolved"],
                "b_reported": b["reported_resolved"],
                "a_bound": [la, ua],
                "b_bound": [lb, ub],
                "intervals_overlap": overlaps,
                "identifiable_strict_order": not overlaps,
                "adjacent_on_leaderboard": (j == i + 1),
            }
            all_pairs.append(rec)
            if overlaps:
                overlapping_pairs.append(rec)
                if j == i + 1:
                    adjacent_overlaps += 1

    return {
        "metric_definition": "Epistemic rank unidentifiability under [R_min, R_max] interval overlap (NOT an observed rank-inversion rate).",
        "total_pairs": total_pairs,
        "overlapping_pairs_count": len(overlapping_pairs),
        "overlapping_pairs_pct": round(100.0 * len(overlapping_pairs) / total_pairs, 1) if total_pairs else 0.0,
        "identifiable_pairs_count": total_pairs - len(overlapping_pairs),
        "adjacent_rank_pairs": max(n - 1, 0),
        "adjacent_overlapping_count": adjacent_overlaps,
        "all_pairs": all_pairs,
    }


def probe_and_seal_capsule(repo_dir: Path, root: Path) -> Path:
    official = load_official_300_tasks(root)
    canonical_tasks: list[str] = official["task_ids"]

    submissions: list[dict[str, Any]] = []
    all_obs_rows: list[dict[str, Any]] = []
    for code, sub_id, display_name, paradigm, maintainer_org in SELECTED_SUBMISSIONS:
        print(f"Probing {code} {sub_id} ({maintainer_org}, 300 official tasks)...", flush=True)
        row, obs_rows = _probe_single_submission(
            repo_dir, code, sub_id, display_name, paradigm, maintainer_org, canonical_tasks
        )
        print(
            f"  -> rep={row['reported_resolved']}/300, preds={row['preds_http']}, "
            f"rep200={row['report_http_200']}, 404={row['report_http_404']}, "
            f"conflicts={row['report_conflicts']}, B3=[{row['report_level_bounds']['resolved_lower']},{row['report_level_bounds']['resolved_upper']}]",
            flush=True,
        )
        submissions.append(row)
        all_obs_rows.extend(obs_rows)

    if len(all_obs_rows) != 3000:
        raise ValueError(f"Expected 3000 derived observation rows, got {len(all_obs_rows)}")

    obs_path = (root / OBS3000_RELPATH).resolve()
    obs_path.parent.mkdir(parents=True, exist_ok=True)
    with obs_path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=OBS3000_COLUMNS)
        w.writeheader()
        w.writerows(all_obs_rows)
    obs_text = obs_path.read_text(encoding="utf-8")
    if "/home/" in obs_text or "/media/" in obs_text or "winbot" in obs_text.lower() or "diff --git" in obs_text:
        raise ValueError("Sanitization check failed for public_ecosystem_3000_observations.csv")

    distinct_maintainers = sorted({s["maintainer_org"] for s in submissions})
    overlaps = _compute_rank_overlaps(submissions)
    capsule = {
        "schema_version": "2.0",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_repository": "https://github.com/swe-bench/experiments",
        "pinned_commit": PINNED_COMMIT,
        "official_benchmark_freeze": {
            "dataset": official["dataset"],
            "split": official["split"],
            "dataset_revision": official["dataset_revision"],
            "source_parquet_sha256": official["source_parquet_sha256"],
            "license": official["license"],
            "task_count": official["task_count"],
            "task_ids_sha256": official["task_ids_sha256"],
            "capsule_path": OFFICIAL_300_RELPATH.as_posix(),
        },
        "selection_criteria": SELECTION_CRITERIA,
        "distinct_maintainers_count": len(distinct_maintainers),
        "distinct_maintainers": distinct_maintainers,
        "observations_csv_path": OBS3000_RELPATH.as_posix(),
        "observations_csv_sha256": sha256_file(obs_path),
        "observations_csv_rows": len(all_obs_rows),
        "compliance_note": (
            "Strictly read-only audit; zero third-party prediction patch text is stored or redistributed. "
            "Contains only SHA-256 fingerprints, 3-state observability codes, per-task HTTP/boolean statuses, and aggregate counts."
        ),
        "submissions_count": len(submissions),
        "tasks_per_submission": len(canonical_tasks),
        "total_task_submission_observations": len(all_obs_rows),
        "rank_identifiability": overlaps,
        "submissions": submissions,
    }
    target = (root / CAPSULE_RELPATH).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(capsule, indent=2, ensure_ascii=False) + "\n"
    if "/home/" in text or "/media/" in text or "winbot" in text.lower():
        raise ValueError("Workstation path leaked into public_ecosystem_audit.json")
    target.write_text(text, encoding="utf-8")
    return target


def recompute_from_capsule(root: Path, *, capsule_path: Path | None = None) -> dict[str, Any]:
    cap_path = (capsule_path or (root / CAPSULE_RELPATH)).resolve()
    cap = json.loads(cap_path.read_text(encoding="utf-8"))
    official = load_official_300_tasks(root)

    obs_path = (root / cap["observations_csv_path"]).resolve()
    if not obs_path.is_file():
        raise FileNotFoundError(f"Missing 3000-row observations CSV: {obs_path}")
    actual_obs_sha = sha256_file(obs_path)
    if actual_obs_sha != cap["observations_csv_sha256"]:
        raise ValueError("public_ecosystem_3000_observations.csv SHA-256 mismatch")

    subs = cap["submissions"]
    for s in subs:
        s["log_tier"] = "Tier_L_hosted" if s["report_http_200"] > 0 else "Tier_U_unhosted"
    overlaps = _compute_rank_overlaps(subs)
    tier_l_subs = [s for s in subs if s["report_http_200"] > 0]
    tier_u_subs = [s for s in subs if s["report_http_200"] == 0]
    checked_subs = [s for s in subs if s.get("tags_checked") is True]
    overlaps_tier_l = _compute_rank_overlaps(tier_l_subs)
    overlaps_checked = _compute_rank_overlaps(checked_subs)

    total_obs = sum(s["total_tasks"] for s in subs)
    total_200 = sum(s["report_http_200"] for s in subs)
    total_404 = sum(s["report_http_404"] for s in subs)
    total_other_err = sum(s["report_other_err"] for s in subs)
    if total_200 + total_404 + total_other_err != total_obs:
        raise ValueError(
            f"Observation accounting mismatch: {total_200}+{total_404}+{total_other_err} != {total_obs}"
        )

    # Aggregate 3-state observability counts across the 4 MPP anchors x 10 submissions (40 anchor-submission cells)
    anchor_state_counts = {"OBSERVED_PRESENT": 0, "PROBED_ABSENT": 0, "CHANNEL_UNOBSERVABLE": 0}
    for s in subs:
        for st in s["mpp_anchors"]["states"].values():
            anchor_state_counts[st] = anchor_state_counts.get(st, 0) + 1

    tier_l_obs = sum(s["total_tasks"] for s in tier_l_subs)
    tier_l_200 = sum(s["report_http_200"] for s in tier_l_subs)
    tier_l_404 = sum(s["report_http_404"] for s in tier_l_subs)
    total_conflicts = sum(s["report_conflicts"] for s in subs)
    subs_with_conflicts = sum(1 for s in subs if s["report_conflicts"] > 0)
    subs_all_404 = sum(1 for s in subs if s["report_http_200"] == 0)
    subs_zero_4anchor = sum(1 for s in subs if s["mpp_anchors"]["anchors_present_of_4"] == 0)
    subs_full_4anchor = sum(1 for s in subs if s["mpp_anchors"]["anchors_present_of_4"] == 4)
    total_empty_or_invalid = sum(s["empty_patch_count"] + s["invalid_diff_count"] for s in subs)
    distinct_maintainers = sorted({s["maintainer_org"] for s in subs})

    return {
        "schema_version": "3.0",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "task_id": "T17-18",
        "capsule_path": CAPSULE_RELPATH.as_posix(),
        "capsule_sha256": sha256_file(cap_path),
        "observations_csv_path": cap["observations_csv_path"],
        "observations_csv_sha256": actual_obs_sha,
        "official_benchmark_freeze": {
            **cap["official_benchmark_freeze"],
            "verified_local_task_ids_sha256": official["task_ids_sha256"],
        },
        "selection_criteria": cap["selection_criteria"],
        "distinct_maintainers": distinct_maintainers,
        "pinned_commit": cap["pinned_commit"],
        "probe_timestamp_utc": cap["generated_at_utc"],
        "summary": {
            "submissions_count": len(subs),
            "distinct_maintainers_count": len(distinct_maintainers),
            "tier_l_count": len(tier_l_subs),
            "tier_u_count": len(tier_u_subs),
            "checked_true_count": len(checked_subs),
            "tasks_per_submission": cap["tasks_per_submission"],
            "total_observations": total_obs,
            "total_report_http_200": total_200,
            "total_report_http_404": total_404,
            "total_report_other_err": total_other_err,
            "tier_l_observations": tier_l_obs,
            "tier_l_report_http_200": tier_l_200,
            "tier_l_report_http_404": tier_l_404,
            "report_unavailable_pct": round(100.0 * total_404 / total_obs, 1) if total_obs else 0.0,
            "total_aggregate_report_conflicts": total_conflicts,
            "submissions_with_conflicts": subs_with_conflicts,
            "submissions_all_reports_missing": subs_all_404,
            "submissions_zero_mpp_anchors": subs_zero_4anchor,
            "submissions_full_mpp_anchors": subs_full_4anchor,
            "anchor_cells_observed_present": anchor_state_counts["OBSERVED_PRESENT"],
            "anchor_cells_probed_absent": anchor_state_counts["PROBED_ABSENT"],
            "anchor_cells_channel_unobservable": anchor_state_counts["CHANNEL_UNOBSERVABLE"],
            "total_empty_or_invalid_patches": total_empty_or_invalid,
            "rank_total_pairs": overlaps["total_pairs"],
            "rank_overlapping_pairs": overlaps["overlapping_pairs_count"],
            "rank_overlapping_pct": overlaps["overlapping_pairs_pct"],
            "rank_identifiable_pairs": overlaps["identifiable_pairs_count"],
            "rank_adjacent_pairs": overlaps["adjacent_rank_pairs"],
            "rank_adjacent_overlapping": overlaps["adjacent_overlapping_count"],
            "tier_l_rank_total_pairs": overlaps_tier_l["total_pairs"],
            "tier_l_rank_overlapping_pairs": overlaps_tier_l["overlapping_pairs_count"],
            "tier_l_rank_overlapping_pct": overlaps_tier_l["overlapping_pairs_pct"],
            "tier_l_rank_adjacent_pairs": overlaps_tier_l["adjacent_rank_pairs"],
            "tier_l_rank_adjacent_overlapping": overlaps_tier_l["adjacent_overlapping_count"],
            "checked_rank_total_pairs": overlaps_checked["total_pairs"],
            "checked_rank_overlapping_pairs": overlaps_checked["overlapping_pairs_count"],
            "checked_rank_overlapping_pct": overlaps_checked["overlapping_pairs_pct"],
            "checked_rank_adjacent_pairs": overlaps_checked["adjacent_rank_pairs"],
            "checked_rank_adjacent_overlapping": overlaps_checked["adjacent_overlapping_count"],
        },
        "rank_identifiability": overlaps,
        "rank_identifiability_tier_l": overlaps_tier_l,
        "rank_identifiability_checked": overlaps_checked,
        "submissions": subs,
    }


def write_outputs(report: dict[str, Any], out_dir: Path) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    jpath = out_dir / "emse_r3_public_ecosystem.json"
    cpath = out_dir / "emse_r3_public_ecosystem.csv"
    pairs_csv = out_dir / "emse_r7_public_ecosystem_45_pairs.csv"
    jpath.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    cols = [
        "code", "display_name", "paradigm", "maintainer_org", "tags_checked", "official_logs_hosted", "log_tier",
        "reported_resolved", "report_only_resolved", "reported_rate_pct",
        "valid_diff_count", "empty_patch_count", "invalid_diff_count",
        "report_http_200", "report_http_404", "report_other_err", "report_conflicts",
        "mpp_anchors_of_4", "anchor_frozen_contract", "anchor_source_driver", "anchor_image_digest", "anchor_patch_witness",
        "b3_lower", "b3_upper", "b3_width_pct", "strict_4anchor_admitted",
    ]
    with cpath.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for s in report["submissions"]:
            b = s["report_level_bounds"]
            st = s["mpp_anchors"]["states"]
            w.writerow({
                "code": s["code"],
                "display_name": s["display_name"],
                "paradigm": s["paradigm"],
                "maintainer_org": s["maintainer_org"],
                "tags_checked": s["tags_checked"],
                "official_logs_hosted": s.get("official_logs_hosted"),
                "log_tier": s.get("log_tier"),
                "reported_resolved": s["reported_resolved"],
                "report_only_resolved": s["report_only_resolved"],
                "reported_rate_pct": s["reported_rate_pct"],
                "valid_diff_count": s["valid_diff_count"],
                "empty_patch_count": s["empty_patch_count"],
                "invalid_diff_count": s["invalid_diff_count"],
                "report_http_200": s["report_http_200"],
                "report_http_404": s["report_http_404"],
                "report_other_err": s["report_other_err"],
                "report_conflicts": s["report_conflicts"],
                "mpp_anchors_of_4": s["mpp_anchors"]["anchors_present_of_4"],
                "anchor_frozen_contract": st["frozen_contract"],
                "anchor_source_driver": st["source_driver_binding"],
                "anchor_image_digest": st["image_digest_binding"],
                "anchor_patch_witness": st["patch_witness_in_report"],
                "b3_lower": b["resolved_lower"],
                "b3_upper": b["resolved_upper"],
                "b3_width_pct": b["interval_width_pct"],
                "strict_4anchor_admitted": s["strict_4anchor_admitted"],
            })

    with pairs_csv.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(
            f,
            fieldnames=[
                "pair", "a_code", "b_code", "a_reported", "b_reported",
                "a_lower", "a_upper", "b_lower", "b_upper",
                "intervals_overlap", "identifiable_strict_order", "adjacent_on_leaderboard",
            ],
        )
        w.writeheader()
        for p in report["rank_identifiability"]["all_pairs"]:
            w.writerow({
                "pair": p["pair"],
                "a_code": p["a_code"],
                "b_code": p["b_code"],
                "a_reported": p["a_reported"],
                "b_reported": p["b_reported"],
                "a_lower": p["a_bound"][0],
                "a_upper": p["a_bound"][1],
                "b_lower": p["b_bound"][0],
                "b_upper": p["b_bound"][1],
                "intervals_overlap": p["intervals_overlap"],
                "identifiable_strict_order": p["identifiable_strict_order"],
                "adjacent_on_leaderboard": p["adjacent_on_leaderboard"],
            })

    return {"json": jpath, "csv": cpath, "pairs_csv": pairs_csv}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--out-dir", type=Path, default=None)
    parser.add_argument("--probe-repo", type=Path, default=None, help="Path to read-only swe-bench/experiments checkout for live probing")
    args = parser.parse_args()

    root = args.root.resolve()
    out_dir = (args.out_dir or (root / "experiments/derived")).resolve()
    if args.probe_repo is not None:
        cpath = probe_and_seal_capsule(args.probe_repo.resolve(), root)
        print(f"sealed_public_capsule: {cpath} sha256={sha256_file(cpath)}")
    report = recompute_from_capsule(root)
    paths = write_outputs(report, out_dir)
    for k, p in paths.items():
        print(f"{k}: {p} sha256={sha256_file(p)}")
    print("summary:", json.dumps(report["summary"], ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
