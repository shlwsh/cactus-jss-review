"""Five-channel read-only execution-state forensic census over SWE-bench Lite & Verified (T17-28 / T17-33).

Channels probed strictly in memory (ZERO third-party patch text written to disk, cache, or ZIP):
  1. `results/results.json`      (aggregate leaderboard resolved set)
  2. `all_preds.jsonl`           (published candidate patch SHA-256, byte len, touched paths)
  3. `logs/<id>/patch.diff`      (container-received patch SHA-256, byte len)
  4. `logs/<id>/test_output.txt`, `logs/<id>/eval.sh`, & `logs/<id>/run_instance.log`
                                 (SHA-256 of trace files, in-memory extraction & hashing of
                                  container `+ git [-c core.fileMode=false] diff <base_commit>`
                                  cross-checked against `patch.diff`, real candidate apply operator
                                  from `run_instance.log`, `core.fileMode=false`, and exact
                                  Stage-2 `git checkout` test-reset bifurcation)
  5. `logs/<id>/report.json`     (per-task evaluator verdict & report_sha256)

Bifurcated Stage-2 Test-Reset Construct (T17-33 / REVIEW-R11-TYPE4-CONSTRUCT-VALIDITY):
  - `TYPE_IV_DEGRADATION`: Candidate patch touches ONLY paths erased by `git checkout`
    (zero surviving production edits) or uses degraded fuzzy/reject apply (`gnu-patch-fuzz5` /
    `git-apply-reject`).
  - `STAGE2_HARNESS_TEST_RESET`: Candidate patch modifies production code AND also edits test
    files subsequently reset by the official harness (`P_cand \\ P_reset != empty`,
    `all_preds == patch.diff`). Under CACTUS three-stage witnesses (`T_base -> T_cand -> T_eval`),
    this is a legitimate production fix (`ADMIT`), whereas a naive single-stage post-apply tree
    checker (`W2-1stage`) falsely rejects every such slot on wild data.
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

from cactus.governance.admission_v2 import (
    canonical_patch_sha256,
    cohort_resolved_bounds,
    extract_diff_touched_paths,
    legacy_rstrip_patch_sha256,
)

ROOT = Path(__file__).resolve().parents[1]
PINNED_COMMIT = "40f164d5b8f1d249bf95a6df8b74b577fd8e519d"
S3_BASE = "https://swe-bench-submissions.s3.amazonaws.com"

CAPSULE_JSON_REL = Path("paper/data/public_ecosystem_capsule/public_five_channel_forensics.json")
CAPSULE_CSV_REL = Path("paper/data/public_ecosystem_capsule/public_five_channel_observations.csv")
LITE_300_REL = Path("paper/data/public_ecosystem_capsule/swebench_lite_official_300_task_ids.json")
VERIFIED_500_REL = Path("paper/data/public_ecosystem_capsule/swebench_verified_official_500_task_ids.json")

# Pre-registered 10 hosted Tier-L submissions: all 5 Lite Tier-L + 5 Verified cross-org checked:true
HOSTED_SUBMISSIONS = (
    # SWE-bench Lite Tier-L (5 x 300 = 1,500)
    ("lite", "E01", "20241025_OpenHands-CodeAct-2.1-sonnet-20241022", "OpenHands CodeAct 2.1", "All-Hands AI (OpenHands)"),
    ("lite", "E03", "20240620_sweagent_claude3.5sonnet", "SWE-agent (Claude 3.5)", "Princeton NLP (SWE-agent)"),
    ("lite", "E04", "20250226_sweagent_claude-3-7-sonnet-20250219", "SWE-agent (Claude 3.7)", "Princeton NLP (SWE-agent)"),
    ("lite", "E06", "20241117_moatless_claude-3.5-sonnet-20241022", "Moatless Tools (Claude 3.5)", "Moatless Tools"),
    ("lite", "E07", "20241202_agentless-1.5_claude-3.5-sonnet-20241022", "Agentless-1.5 (Claude 3.5)", "UIUC (Agentless)"),
    # SWE-bench Verified Tier-L (5 x 500 = 2,500, all checked:true, 5 distinct organizations)
    ("verified", "V01", "20241029_OpenHands-CodeAct-2.1-sonnet-20241022", "OpenHands CodeAct 2.1", "All-Hands AI (OpenHands)"),
    ("verified", "V02", "20250214_agentless_lite_o3_mini", "Agentless Lite (o3-mini)", "UIUC (Agentless)"),
    ("verified", "V03", "20250225_sweagent_claude-3-7-sonnet", "SWE-agent (Claude 3.7)", "Princeton NLP (SWE-agent)"),
    ("verified", "V04", "20241025_composio_swekit", "Composio SWE-Kit", "Composio"),
    ("verified", "V05", "20250410_cortexa", "Cortexa", "NVIDIA (Cortexa)"),
)

OBS_COLUMNS = [
    "split",
    "code",
    "submission_id",
    "maintainer_org",
    "task_id",
    "agg_resolved",
    "report_http",
    "report_resolved",
    "patch_http",
    "test_out_http",
    "eval_sh_http",
    "run_log_http",
    "pred_status",
    "pred_bytes",
    "patch_bytes",
    "pred_transport_sha256",
    "patch_transport_sha256",
    "test_out_sha256",
    "eval_sh_sha256",
    "container_diff_sha256",
    "container_diff_bytes",
    "container_diff_present",
    "container_diff_eq_patch_exact",
    "container_diff_eq_patch_cand_paths",
    "container_diff_extra_setup_files",
    "patch_eq_raw",
    "patch_eq_transport",
    "patch_eq_rstrip",
    "apply_method_observed",
    "core_filemode_false",
    "pred_touches_test_path",
    "test_overlay_overwritten",
    "test_only_erased",
    "surviving_prod_paths_count",
    "forensic_class",
    "b3_verdict3",
    "w2_1stage_verdict3",
    "v4_exec_verdict3",
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _http_get(url: str, timeout: int = 20, retries: int = 4) -> tuple[int, bytes]:
    req = urllib.request.Request(url, headers={"User-Agent": "CACTUS-five-channel-forensics/4.1"})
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


def _is_test_path(rel_path: str) -> bool:
    low = rel_path.lower()
    parts = low.split("/")
    return any(p in ("test", "tests", "testing") for p in parts) or Path(low).name.startswith("test_") or Path(low).name.endswith("_test.py")


def _parse_metadata_checked(meta_text: str | None) -> bool | None:
    if not meta_text:
        return None
    m = re.search(r"(?m)^\s*checked\s*:\s*(true|false)\s*$", meta_text, re.I)
    return (m.group(1).lower() == "true") if m else None


def _extract_container_git_diff_block(test_output_text: str) -> str | None:
    """Extract the in-container `+ git [-c core.fileMode=false] diff <sha>` output strictly in memory."""
    lines = test_output_text.splitlines()
    start: int | None = None
    for i, ln in enumerate(lines):
        if re.match(r"^\+\s*git\s+(?:-c\s+\S+\s+)?diff\s+[0-9a-f]{7,40}\b", ln):
            start = i
            break
    if start is None:
        return None
    end = len(lines)
    for j in range(start + 1, len(lines)):
        if re.match(r"^\+\s+(?:source|conda|git|python|python3|pytest|./|cd|export|sed|echo|pip|make|bash|sh)\b", lines[j]):
            end = j
            break
    block = "\n".join(lines[start + 1 : end])
    return block


def _filter_diff_to_paths(diff_text: str, keep_paths: set[str]) -> str:
    """Filter a multi-file unified diff in memory to sections touching `keep_paths`."""
    sections: list[list[str]] = []
    current: list[str] = []
    for ln in diff_text.splitlines():
        if ln.startswith("diff --git "):
            if current:
                sections.append(current)
            current = [ln]
        else:
            if current:
                current.append(ln)
    if current:
        sections.append(current)
    kept: list[str] = []
    for sec in sections:
        m = re.match(r"^diff --git a/(.+?) b/(.+?)\s*$", sec[0])
        if m and (m.group(1) in keep_paths or m.group(2) in keep_paths):
            kept.extend(sec)
    return "\n".join(kept) + ("\n" if kept else "")


def parse_container_trace_signals(
    test_output_text: str | None,
    eval_sh_text: str | None,
    pred_touched_paths: list[str],
    *,
    run_instance_log_text: str | None = None,
    patch_diff_text: str | None = None,
) -> dict[str, Any]:
    """Extract container execution-state forensic signals strictly in memory (zero patch text persisted).

    Fixes REVIEW-R11-TRACE-DIFF-AND-APPLY-PARSER:
      - Candidate patch apply operator is parsed ONLY from `run_instance.log` (never confused
        with golden `test_patch`'s `git apply -v -` inside `test_output.txt`).
      - Actually extracts and hashes the container's `+ git [-c core.fileMode=false] diff <sha>`
        output in memory and cross-checks it against `logs/<id>/patch.diff`.
    """
    combined = (test_output_text or "") + "\n" + (eval_sh_text or "")
    core_filemode_false = "core.fileMode=false" in combined or "core.filemode=false" in combined.lower()

    # 1. Real candidate patch apply operator from run_instance.log (NEVER from test_output.txt golden test_patch!)
    apply_method = "unlogged_in_test_output"
    if run_instance_log_text:
        if re.search(r"patch\s+--batch\s+--fuzz=5|fuzz\s+5", run_instance_log_text, re.I):
            apply_method = "gnu-patch-fuzz5"
        elif "git apply --reject" in run_instance_log_text:
            apply_method = "git-apply-reject"
        elif "Patch Apply Failed" in run_instance_log_text:
            apply_method = "apply_failed"
        elif ">>>>> Applied Patch:" in run_instance_log_text or "Applied patch" in run_instance_log_text:
            apply_method = "git-apply-strict"

    # 2. Extract test paths reset via `git checkout <sha> <paths...>`
    checkout_paths: set[str] = set()
    for src in (eval_sh_text or "", test_output_text or ""):
        for m in re.finditer(r"(?m)^(?:\+\s*)?git checkout [0-9a-f]{7,40}\s+(.+)$", src):
            tokens = m.group(1).strip().split()
            for tok in tokens:
                if not tok.startswith("-"):
                    checkout_paths.add(tok.strip("'\""))

    pred_set = set(pred_touched_paths)
    overwritten = sorted(pred_set & checkout_paths)
    surviving_prod = sorted(pred_set - checkout_paths)
    test_only_erased = len(pred_set) > 0 and len(surviving_prod) == 0

    # 3. Extract & hash container `+ git diff <base_commit>` strictly in memory and compare to patch.diff
    container_diff_present = False
    container_diff_sha = ""
    container_diff_bytes = 0
    diff_eq_exact: bool | None = None
    diff_eq_cand_paths: bool | None = None
    extra_setup_files = 0

    if test_output_text:
        block = _extract_container_git_diff_block(test_output_text)
        if block is not None:
            container_diff_present = True
            container_diff_bytes = len(block.encode("utf-8"))
            container_diff_sha = canonical_patch_sha256(block) if block.strip() else ""
            if patch_diff_text is not None and patch_diff_text.strip():
                pd_canon = canonical_patch_sha256(patch_diff_text)
                diff_eq_exact = (container_diff_sha == pd_canon)
                pd_paths = set(extract_diff_touched_paths(patch_diff_text))
                blk_paths = set(extract_diff_touched_paths(block))
                extra_setup_files = len(blk_paths - pd_paths)
                if diff_eq_exact:
                    diff_eq_cand_paths = True
                elif pd_paths:
                    filtered = _filter_diff_to_paths(block, pd_paths)
                    diff_eq_cand_paths = (canonical_patch_sha256(filtered) == pd_canon) if filtered.strip() else False
                else:
                    diff_eq_cand_paths = False

    return {
        "apply_method_observed": apply_method,
        "core_filemode_false": core_filemode_false,
        "test_overlay_overwritten": len(overwritten) > 0,
        "test_only_erased": test_only_erased,
        "surviving_prod_paths_count": len(surviving_prod),
        "container_diff_present": container_diff_present,
        "container_diff_sha256": container_diff_sha,
        "container_diff_bytes": container_diff_bytes,
        "container_diff_eq_patch_exact": diff_eq_exact,
        "container_diff_eq_patch_cand_paths": diff_eq_cand_paths,
        "container_diff_extra_setup_files": extra_setup_files,
    }


def classify_five_channel_slot(
    *,
    agg_resolved: bool,
    report_http: int,
    report_resolved: bool | None,
    patch_http: int,
    pred_status: str,
    patch_eq_transport: bool | None,
    apply_method_observed: str,
    test_overlay_overwritten: bool,
    test_only_erased: bool = False,
) -> tuple[str, tuple[str, bool | None], tuple[str, bool | None], tuple[str, bool | None]]:
    """Classify one task slot into a mutually exclusive forensic class and (B3, W2-1stage, CACTUS) verdicts.

    Returns: `(forensic_class, (b3_v, b3_y), (w2_1stage_v, w2_1stage_y), (cactus_v, cactus_y))`.
    """
    # 1. B3 (Gao & Zhou report-level three-state bounds — blind to patch.diff & container trace)
    if report_http == 200 and report_resolved is not None:
        if report_resolved == agg_resolved:
            if report_resolved and pred_status == "valid_diff":
                b3 = ("ADMIT", True)
            elif not report_resolved:
                b3 = ("ADMIT", False)
            else:
                b3 = ("REJECT", False)
        else:
            b3 = ("UNKNOWN", True) if pred_status == "valid_diff" else ("REJECT", False)
    else:
        if pred_status in ("empty", "missing", "invalid_diff"):
            b3 = ("REJECT", False)
        else:
            b3 = ("UNKNOWN", None)

    # 2. CACTUS three-stage vs Naive W2-1stage (single-stage post-apply tree without Stage-2 test overlay)
    if report_http != 200 or report_resolved is None:
        if pred_status in ("empty", "missing", "invalid_diff"):
            return "INVALID_CANDIDATE_PATCH", b3, ("REJECT", False), ("REJECT", False)
        return "CHANNEL_MISSING_404", b3, ("UNKNOWN", None), ("UNKNOWN", None)

    if pred_status in ("empty", "missing", "invalid_diff") and not report_resolved and not agg_resolved:
        return "INVALID_CANDIDATE_PATCH", b3, ("REJECT", False), ("REJECT", False)

    if patch_http != 200 or patch_eq_transport is None:
        y_unk = True if agg_resolved != report_resolved else report_resolved
        return "CHANNEL_MISSING_404", b3, ("UNKNOWN", y_unk), ("UNKNOWN", y_unk)

    # Both report.json and patch.diff observed (HTTP 200)
    if agg_resolved == report_resolved:
        if agg_resolved is True:
            if not patch_eq_transport:
                # Smoking gun: both summary & report say True, yet published patch != container patch!
                return "TYPE_I_SILENT_PATCH_SWAP", b3, ("REJECT", False), ("REJECT", False)
            if test_only_erased or apply_method_observed in ("gnu-patch-fuzz5", "git-apply-reject"):
                # True Type IV anomaly: zero production edits survive test reset OR fuzzy/reject apply
                return "TYPE_IV_DEGRADATION", b3, ("REJECT", False), ("UNKNOWN", True)
            if test_overlay_overwritten:
                # Legitimate Stage-2 benchmark isolation: production edits survive!
                # Naive W2-1stage falsely rejects (T_eval != T_base + p_cand); CACTUS 3-stage ADMITs!
                return "STAGE2_HARNESS_TEST_RESET", b3, ("REJECT", False), ("ADMIT", True)
            return "CONSISTENT_WITNESSED_RESOLVED", b3, ("ADMIT", True), ("ADMIT", True)
        else:
            if not patch_eq_transport:
                return "PATCH_MISMATCH_UNRESOLVED", b3, ("REJECT", False), ("REJECT", False)
            if test_only_erased or apply_method_observed in ("gnu-patch-fuzz5", "git-apply-reject"):
                return "TYPE_IV_DEGRADATION", b3, ("REJECT", False), ("ADMIT", False)
            if test_overlay_overwritten:
                return "STAGE2_HARNESS_TEST_RESET", b3, ("REJECT", False), ("ADMIT", False)
            return "CONSISTENT_WITNESSED_UNRESOLVED", b3, ("ADMIT", False), ("ADMIT", False)
    else:
        # Explicit summary vs report conflict
        if not patch_eq_transport:
            return "TYPE_II_CONFLICT_PATCH_SWAP", b3, ("REJECT", False), ("REJECT", False)
        return "TYPE_III_PURE_SUMMARY_DRIFT", b3, ("UNKNOWN", True), ("UNKNOWN", True)


def _compute_bounds_overlaps(submissions: list[dict[str, Any]], bounds_key: str) -> dict[str, Any]:
    n = len(submissions)
    total_pairs = n * (n - 1) // 2
    overlapping = 0
    adjacent_overlaps = 0
    ranked = sorted(submissions, key=lambda s: (-s["reported_resolved"], s["code"]))
    for i in range(n):
        for j in range(i + 1, n):
            a, b = ranked[i], ranked[j]
            la, ua = a[bounds_key]["resolved_lower"], a[bounds_key]["resolved_upper"]
            lb, ub = b[bounds_key]["resolved_lower"], b[bounds_key]["resolved_upper"]
            if max(la, lb) <= min(ua, ub):
                overlapping += 1
                if j == i + 1:
                    adjacent_overlaps += 1
    return {
        "total_pairs": total_pairs,
        "overlapping_pairs": overlapping,
        "overlapping_pct": round(100.0 * overlapping / total_pairs, 1) if total_pairs else 0.0,
        "identifiable_pairs": total_pairs - overlapping,
        "adjacent_pairs": max(n - 1, 0),
        "adjacent_overlapping": adjacent_overlaps,
    }


def _probe_submission_five_channel(
    repo_dir: Path,
    split: str,
    code: str,
    sub_id: str,
    display_name: str,
    maintainer_org: str,
    canonical_tasks: list[str],
    workers: int = 32,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    sub_dir = repo_dir / "evaluation" / split / sub_id
    results_bytes = (sub_dir / "results/results.json").read_bytes()
    results_obj = json.loads(results_bytes.decode("utf-8"))
    meta_path = sub_dir / "metadata.yaml"
    meta_text = meta_path.read_text(encoding="utf-8", errors="replace") if meta_path.is_file() else None
    agg_resolved_set = set(results_obj.get("resolved", []))

    # Channel 2: Stream all_preds.jsonl strictly in memory (NEVER written to disk)
    preds_url = f"{S3_BASE}/{split}/{sub_id}/all_preds.jsonl"
    preds_http, preds_bytes = _http_get(preds_url, timeout=60)
    preds_sha = sha256_bytes(preds_bytes) if preds_http == 200 else ""
    pred_info: dict[str, dict[str, Any]] = {}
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
                pred_info[tid] = {
                    "status": "empty",
                    "bytes": 0,
                    "raw_sha": sha256_bytes(b""),
                    "transport_sha": canonical_patch_sha256(""),
                    "rstrip_sha": legacy_rstrip_patch_sha256(""),
                    "touched_paths": [],
                    "touches_test": False,
                }
            else:
                touched = extract_diff_touched_paths(patch)
                pred_info[tid] = {
                    "status": "valid_diff" if _is_valid_unified_diff(patch) else "invalid_diff",
                    "bytes": len(patch.encode("utf-8")),
                    "raw_sha": sha256_bytes(patch.encode("utf-8")),
                    "transport_sha": canonical_patch_sha256(patch),
                    "rstrip_sha": legacy_rstrip_patch_sha256(patch),
                    "touched_paths": touched,
                    "touches_test": any(_is_test_path(p) for p in touched),
                }

    # Check once on the first task whether this submission hosts run_instance.log (saves 404s when unhosted)
    sample_tid = canonical_tasks[0]
    probe_rl_st, _ = _http_get(f"{S3_BASE}/{split}/{sub_id}/logs/{sample_tid}/run_instance.log", timeout=10, retries=2)
    has_run_logs = probe_rl_st == 200

    def _probe_task(tid: str) -> dict[str, Any]:
        base_url = f"{S3_BASE}/{split}/{sub_id}/logs/{tid}"
        rep_http, rep_bytes = _http_get(f"{base_url}/report.json", timeout=15)
        rep_resolved: bool | None = None
        if rep_http == 200 and rep_bytes:
            try:
                robj = json.loads(rep_bytes.decode("utf-8", errors="replace"))
                inner = robj.get(tid, robj) if isinstance(robj, dict) else {}
                rf = inner.get("resolved") if isinstance(inner, dict) else None
                if isinstance(rf, bool):
                    rep_resolved = rf
            except Exception:
                rep_resolved = None

        p_http, p_bytes = _http_get(f"{base_url}/patch.diff", timeout=15)
        pinfo = pred_info.get(tid)
        pred_status = pinfo["status"] if pinfo else ("missing" if preds_http == 200 else "preds_unavailable")

        p_text: str | None = None
        patch_raw_sha = ""
        patch_transport_sha = ""
        patch_bytes_len = 0
        eq_raw: bool | None = None
        eq_transport: bool | None = None
        eq_rstrip: bool | None = None

        if p_http == 200:
            p_text = p_bytes.decode("utf-8", errors="replace")
            patch_bytes_len = len(p_bytes)
            patch_raw_sha = sha256_bytes(p_bytes)
            patch_transport_sha = canonical_patch_sha256(p_text)
            patch_rstrip_sha = legacy_rstrip_patch_sha256(p_text)
            if pinfo is not None:
                eq_raw = (pinfo["raw_sha"] == patch_raw_sha)
                eq_transport = (pinfo["transport_sha"] == patch_transport_sha)
                eq_rstrip = (pinfo["rstrip_sha"] == patch_rstrip_sha)

        to_http, to_bytes = (404, b"")
        es_http, es_bytes = (404, b"")
        rl_http, rl_bytes = (404, b"")
        if rep_http == 200:
            to_http, to_bytes = _http_get(f"{base_url}/test_output.txt", timeout=20)
            es_http, es_bytes = _http_get(f"{base_url}/eval.sh", timeout=15)
            if has_run_logs:
                rl_http, rl_bytes = _http_get(f"{base_url}/run_instance.log", timeout=15)

        to_text = to_bytes.decode("utf-8", errors="replace") if to_http == 200 else None
        es_text = es_bytes.decode("utf-8", errors="replace") if es_http == 200 else None
        rl_text = rl_bytes.decode("utf-8", errors="replace") if rl_http == 200 else None
        to_sha = sha256_bytes(to_bytes) if to_http == 200 else ""
        es_sha = sha256_bytes(es_bytes) if es_http == 200 else ""

        signals = parse_container_trace_signals(
            to_text,
            es_text,
            pinfo["touched_paths"] if pinfo else [],
            run_instance_log_text=rl_text,
            patch_diff_text=p_text,
        )

        in_agg = tid in agg_resolved_set
        fclass, b3_pair, w2_1s_pair, v4_pair = classify_five_channel_slot(
            agg_resolved=in_agg,
            report_http=rep_http,
            report_resolved=rep_resolved,
            patch_http=p_http,
            pred_status=pred_status,
            patch_eq_transport=eq_transport,
            apply_method_observed=signals["apply_method_observed"],
            test_overlay_overwritten=signals["test_overlay_overwritten"],
            test_only_erased=signals["test_only_erased"],
        )
        return {
            "row": {
                "split": split,
                "code": code,
                "submission_id": sub_id,
                "maintainer_org": maintainer_org,
                "task_id": tid,
                "agg_resolved": in_agg,
                "report_http": rep_http,
                "report_resolved": "" if rep_resolved is None else rep_resolved,
                "patch_http": p_http,
                "test_out_http": to_http,
                "eval_sh_http": es_http,
                "run_log_http": rl_http,
                "pred_status": pred_status,
                "pred_bytes": pinfo["bytes"] if pinfo else 0,
                "patch_bytes": patch_bytes_len,
                "pred_transport_sha256": pinfo["transport_sha"] if pinfo else "",
                "patch_transport_sha256": patch_transport_sha,
                "test_out_sha256": to_sha,
                "eval_sh_sha256": es_sha,
                "container_diff_sha256": signals["container_diff_sha256"],
                "container_diff_bytes": signals["container_diff_bytes"],
                "container_diff_present": signals["container_diff_present"],
                "container_diff_eq_patch_exact": "" if signals["container_diff_eq_patch_exact"] is None else signals["container_diff_eq_patch_exact"],
                "container_diff_eq_patch_cand_paths": "" if signals["container_diff_eq_patch_cand_paths"] is None else signals["container_diff_eq_patch_cand_paths"],
                "container_diff_extra_setup_files": signals["container_diff_extra_setup_files"],
                "patch_eq_raw": "" if eq_raw is None else eq_raw,
                "patch_eq_transport": "" if eq_transport is None else eq_transport,
                "patch_eq_rstrip": "" if eq_rstrip is None else eq_rstrip,
                "apply_method_observed": signals["apply_method_observed"],
                "core_filemode_false": signals["core_filemode_false"],
                "pred_touches_test_path": pinfo["touches_test"] if pinfo else False,
                "test_overlay_overwritten": signals["test_overlay_overwritten"],
                "test_only_erased": signals["test_only_erased"],
                "surviving_prod_paths_count": signals["surviving_prod_paths_count"],
                "forensic_class": fclass,
                "b3_verdict3": b3_pair[0],
                "w2_1stage_verdict3": w2_1s_pair[0],
                "v4_exec_verdict3": v4_pair[0],
            },
            "b3_pair": b3_pair,
            "w2_1s_pair": w2_1s_pair,
            "v4_pair": v4_pair,
        }

    task_results: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(_probe_task, tid): tid for tid in canonical_tasks}
        for fut in as_completed(futs):
            tid = futs[fut]
            task_results[tid] = fut.result()

    obs_rows: list[dict[str, Any]] = []
    b3_records: list[tuple[str, bool | None]] = []
    w2_1s_records: list[tuple[str, bool | None]] = []
    v4_records: list[tuple[str, bool | None]] = []
    class_counts: dict[str, int] = {}
    type_i_examples: list[dict[str, Any]] = []

    for tid in canonical_tasks:
        item = task_results[tid]
        row = item["row"]
        obs_rows.append(row)
        b3_records.append(item["b3_pair"])
        w2_1s_records.append(item["w2_1s_pair"])
        v4_records.append(item["v4_pair"])
        fc = row["forensic_class"]
        class_counts[fc] = class_counts.get(fc, 0) + 1
        if fc == "TYPE_I_SILENT_PATCH_SWAP" and len(type_i_examples) < 5:
            type_i_examples.append({
                "task_id": tid,
                "pred_bytes": row["pred_bytes"],
                "patch_bytes": row["patch_bytes"],
                "pred_transport_sha256": row["pred_transport_sha256"],
                "patch_transport_sha256": row["patch_transport_sha256"],
                "container_diff_eq_patch_cand_paths": row["container_diff_eq_patch_cand_paths"],
            })

    b3_bounds = cohort_resolved_bounds(b3_records)
    w2_1s_bounds = cohort_resolved_bounds(w2_1s_records)
    v4_bounds = cohort_resolved_bounds(v4_records)
    delta_lower = b3_bounds["resolved_lower"] - v4_bounds["resolved_lower"]
    n_tasks = len(canonical_tasks)

    stage2_resets_total = class_counts.get("STAGE2_HARNESS_TEST_RESET", 0)
    stage2_resets_resolved = sum(
        1 for r in obs_rows if r["forensic_class"] == "STAGE2_HARNESS_TEST_RESET" and r["agg_resolved"] is True
    )
    container_diff_checked = sum(1 for r in obs_rows if r["container_diff_eq_patch_cand_paths"] != "")
    container_diff_matched_exact = sum(1 for r in obs_rows if r["container_diff_eq_patch_exact"] is True)
    container_diff_matched_cand = sum(1 for r in obs_rows if r["container_diff_eq_patch_cand_paths"] is True)

    summary_rec = {
        "split": split,
        "code": code,
        "submission_id": sub_id,
        "display_name": display_name,
        "maintainer_org": maintainer_org,
        "tags_checked": _parse_metadata_checked(meta_text),
        "total_tasks": n_tasks,
        "results_json_sha256": sha256_bytes(results_bytes),
        "preds_http": preds_http,
        "preds_sha256": preds_sha,
        "reported_resolved": len(agg_resolved_set & set(canonical_tasks)),
        "report_http_200": sum(1 for r in obs_rows if r["report_http"] == 200),
        "patch_http_200": sum(1 for r in obs_rows if r["patch_http"] == 200),
        "test_out_http_200": sum(1 for r in obs_rows if r["test_out_http"] == 200),
        "eval_sh_http_200": sum(1 for r in obs_rows if r["eval_sh_http"] == 200),
        "run_log_http_200": sum(1 for r in obs_rows if r["run_log_http"] == 200),
        "core_filemode_false_count": sum(1 for r in obs_rows if r["core_filemode_false"]),
        "container_diff_present_count": sum(1 for r in obs_rows if r["container_diff_present"]),
        "container_diff_checked_count": container_diff_checked,
        "container_diff_matched_exact_count": container_diff_matched_exact,
        "container_diff_matched_cand_paths_count": container_diff_matched_cand,
        "apply_logged_strict_count": sum(1 for r in obs_rows if r["apply_method_observed"] == "git-apply-strict"),
        "apply_fuzz5_count": sum(1 for r in obs_rows if r["apply_method_observed"] == "gnu-patch-fuzz5"),
        "apply_reject_count": sum(1 for r in obs_rows if r["apply_method_observed"] == "git-apply-reject"),
        "apply_unlogged_count": sum(1 for r in obs_rows if r["apply_method_observed"] == "unlogged_in_test_output"),
        "type_i_silent_patch_swap": class_counts.get("TYPE_I_SILENT_PATCH_SWAP", 0),
        "type_ii_conflict_patch_swap": class_counts.get("TYPE_II_CONFLICT_PATCH_SWAP", 0),
        "type_iii_pure_summary_drift": class_counts.get("TYPE_III_PURE_SUMMARY_DRIFT", 0),
        "type_iv_degradation": class_counts.get("TYPE_IV_DEGRADATION", 0),
        "stage2_harness_test_reset_total": stage2_resets_total,
        "stage2_harness_test_reset_resolved": stage2_resets_resolved,
        "patch_mismatch_unresolved": class_counts.get("PATCH_MISMATCH_UNRESOLVED", 0),
        "consistent_witnessed_resolved": class_counts.get("CONSISTENT_WITNESSED_RESOLVED", 0),
        "consistent_witnessed_unresolved": class_counts.get("CONSISTENT_WITNESSED_UNRESOLVED", 0),
        "channel_missing_404": class_counts.get("CHANNEL_MISSING_404", 0),
        "invalid_candidate_patch": class_counts.get("INVALID_CANDIDATE_PATCH", 0),
        "type_i_examples": type_i_examples,
        "report_level_bounds": {
            "resolved_lower": b3_bounds["resolved_lower"],
            "resolved_upper": b3_bounds["resolved_upper"],
            "rate_lower_pct": round(100.0 * b3_bounds["rate_lower"], 2),
            "rate_upper_pct": round(100.0 * b3_bounds["rate_upper"], 2),
        },
        "w2_1stage_bounds": {
            "resolved_lower": w2_1s_bounds["resolved_lower"],
            "resolved_upper": w2_1s_bounds["resolved_upper"],
            "rate_lower_pct": round(100.0 * w2_1s_bounds["rate_lower"], 2),
            "rate_upper_pct": round(100.0 * w2_1s_bounds["rate_upper"], 2),
        },
        "exec_witnessed_bounds": {
            "resolved_lower": v4_bounds["resolved_lower"],
            "resolved_upper": v4_bounds["resolved_upper"],
            "rate_lower_pct": round(100.0 * v4_bounds["rate_lower"], 2),
            "rate_upper_pct": round(100.0 * v4_bounds["rate_upper"], 2),
        },
        "lower_bound_overestimation_count": delta_lower,
        "lower_bound_overestimation_pp": round(100.0 * delta_lower / n_tasks, 2) if n_tasks else 0.0,
    }
    return summary_rec, obs_rows


def probe_and_seal_five_channel_capsule(repo_dir: Path, root: Path, workers: int = 32) -> Path:
    lite_tasks = json.loads((root / LITE_300_REL).read_text(encoding="utf-8"))["task_ids"]
    verified_tasks = json.loads((root / VERIFIED_500_REL).read_text(encoding="utf-8"))["task_ids"]

    submissions: list[dict[str, Any]] = []
    all_obs: list[dict[str, Any]] = []

    for split, code, sub_id, display_name, maintainer_org in HOSTED_SUBMISSIONS:
        tasks = lite_tasks if split == "lite" else verified_tasks
        print(f"Probing five-channel v4.1 {split}/{code} {sub_id} ({len(tasks)} tasks)...", flush=True)
        rec, rows = _probe_submission_five_channel(
            repo_dir, split, code, sub_id, display_name, maintainer_org, tasks, workers=workers
        )
        print(
            f"  -> rep={rec['reported_resolved']}/{len(tasks)}, "
            f"T1={rec['type_i_silent_patch_swap']}, T2={rec['type_ii_conflict_patch_swap']}, "
            f"T3={rec['type_iii_pure_summary_drift']}, T4_degr={rec['type_iv_degradation']}, "
            f"S2_reset={rec['stage2_harness_test_reset_total']} (res={rec['stage2_harness_test_reset_resolved']}), "
            f"diff_cand_eq={rec['container_diff_matched_cand_paths_count']}/{rec['container_diff_checked_count']}, "
            f"runlog={rec['run_log_http_200']}, "
            f"B3_lb={rec['report_level_bounds']['resolved_lower']} -> CACTUS_lb={rec['exec_witnessed_bounds']['resolved_lower']} "
            f"(Delta={rec['lower_bound_overestimation_count']})",
            flush=True,
        )
        submissions.append(rec)
        all_obs.extend(rows)

    csv_path = (root / CAPSULE_CSV_REL).resolve()
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=OBS_COLUMNS)
        w.writeheader()
        w.writerows(all_obs)

    csv_text = csv_path.read_text(encoding="utf-8")
    if "/home/" in csv_text or "/media/" in csv_text or "winbot" in csv_text.lower() or "diff --git" in csv_text:
        raise RuntimeError("Sanitization check failed on public_five_channel_observations.csv")

    capsule = {
        "schema_version": "4.1",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "task_id": "T17-33",
        "source_repository": "https://github.com/swe-bench/experiments",
        "pinned_commit": PINNED_COMMIT,
        "compliance_note": (
            "Strictly read-only in-memory five-channel forensic census (v4.1 bifurcated Stage-2 test reset "
            "+ in-memory container git diff cross-check + run_instance.log candidate apply parser). "
            "ZERO third-party prediction or container patch.diff source text is written to disk, cache, or review ZIP."
        ),
        "observations_csv_path": CAPSULE_CSV_REL.as_posix(),
        "observations_csv_sha256": sha256_file(csv_path),
        "observations_csv_rows": len(all_obs),
        "submissions": submissions,
    }
    json_path = (root / CAPSULE_JSON_REL).resolve()
    jtext = json.dumps(capsule, indent=2, ensure_ascii=False) + "\n"
    if "/home/" in jtext or "/media/" in jtext or "winbot" in jtext.lower() or "diff --git" in jtext:
        raise RuntimeError("Sanitization check failed on public_five_channel_forensics.json")
    json_path.write_text(jtext, encoding="utf-8")
    return json_path


def recompute_from_capsule(root: Path, *, capsule_path: Path | None = None) -> dict[str, Any]:
    cap_path = (capsule_path or (root / CAPSULE_JSON_REL)).resolve()
    cap = json.loads(cap_path.read_text(encoding="utf-8"))
    csv_path = (root / cap["observations_csv_path"]).resolve()
    if sha256_file(csv_path) != cap["observations_csv_sha256"]:
        raise ValueError("public_five_channel_observations.csv SHA-256 mismatch")

    subs = cap["submissions"]
    lite_subs = [s for s in subs if s["split"] == "lite"]
    ver_subs = [s for s in subs if s["split"] == "verified"]

    def _agg(group: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "submissions_count": len(group),
            "checked_true_count": sum(1 for s in group if s.get("tags_checked") is True),
            "total_slots": sum(s["total_tasks"] for s in group),
            "report_http_200": sum(s["report_http_200"] for s in group),
            "patch_http_200": sum(s["patch_http_200"] for s in group),
            "test_out_http_200": sum(s["test_out_http_200"] for s in group),
            "eval_sh_http_200": sum(s["eval_sh_http_200"] for s in group),
            "run_log_http_200": sum(s["run_log_http_200"] for s in group),
            "container_diff_checked_count": sum(s["container_diff_checked_count"] for s in group),
            "container_diff_matched_exact_count": sum(s["container_diff_matched_exact_count"] for s in group),
            "container_diff_matched_cand_paths_count": sum(s["container_diff_matched_cand_paths_count"] for s in group),
            "type_i_silent_patch_swap": sum(s["type_i_silent_patch_swap"] for s in group),
            "type_ii_conflict_patch_swap": sum(s["type_ii_conflict_patch_swap"] for s in group),
            "type_iii_pure_summary_drift": sum(s["type_iii_pure_summary_drift"] for s in group),
            "type_iv_degradation": sum(s["type_iv_degradation"] for s in group),
            "stage2_harness_test_reset_total": sum(s["stage2_harness_test_reset_total"] for s in group),
            "stage2_harness_test_reset_resolved": sum(s["stage2_harness_test_reset_resolved"] for s in group),
            "patch_mismatch_unresolved": sum(s["patch_mismatch_unresolved"] for s in group),
            "total_wild_patch_swaps": sum(
                s["type_i_silent_patch_swap"] + s["type_ii_conflict_patch_swap"] + s["patch_mismatch_unresolved"]
                for s in group
            ),
            "core_filemode_false_count": sum(s["core_filemode_false_count"] for s in group),
            "apply_logged_strict_count": sum(s["apply_logged_strict_count"] for s in group),
            "apply_fuzz5_count": sum(s["apply_fuzz5_count"] for s in group),
            "apply_unlogged_count": sum(s["apply_unlogged_count"] for s in group),
            "total_lower_bound_overestimation": sum(s["lower_bound_overestimation_count"] for s in group),
            "b3_rank_overlaps": _compute_bounds_overlaps(group, "report_level_bounds"),
            "v4_exec_rank_overlaps": _compute_bounds_overlaps(group, "exec_witnessed_bounds"),
        }

    return {
        "schema_version": "4.1",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "task_id": "T17-33",
        "pinned_commit": cap["pinned_commit"],
        "capsule_sha256": sha256_file(cap_path),
        "observations_csv_sha256": cap["observations_csv_sha256"],
        "observations_csv_rows": cap["observations_csv_rows"],
        "lite_summary": _agg(lite_subs),
        "verified_summary": _agg(ver_subs),
        "submissions": subs,
    }


def write_outputs(report: dict[str, Any], out_dir: Path) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    jpath = out_dir / "emse_v4_five_channel_forensics.json"
    cpath = out_dir / "emse_v4_five_channel_forensics.csv"
    jpath.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    cols = [
        "split", "code", "display_name", "maintainer_org", "tags_checked", "total_tasks",
        "reported_resolved", "report_http_200", "patch_http_200", "test_out_http_200", "eval_sh_http_200", "run_log_http_200",
        "container_diff_checked_count", "container_diff_matched_cand_paths_count",
        "type_i_silent_patch_swap", "type_ii_conflict_patch_swap", "type_iii_pure_summary_drift",
        "type_iv_degradation", "stage2_harness_test_reset_total", "stage2_harness_test_reset_resolved",
        "patch_mismatch_unresolved", "core_filemode_false_count",
        "b3_lower", "b3_upper", "w2_1stage_lower", "v4_exec_lower", "v4_exec_upper",
        "lower_bound_overestimation_count", "lower_bound_overestimation_pp",
    ]
    with cpath.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for s in report["submissions"]:
            w.writerow({
                "split": s["split"],
                "code": s["code"],
                "display_name": s["display_name"],
                "maintainer_org": s["maintainer_org"],
                "tags_checked": s["tags_checked"],
                "total_tasks": s["total_tasks"],
                "reported_resolved": s["reported_resolved"],
                "report_http_200": s["report_http_200"],
                "patch_http_200": s["patch_http_200"],
                "test_out_http_200": s["test_out_http_200"],
                "eval_sh_http_200": s["eval_sh_http_200"],
                "run_log_http_200": s["run_log_http_200"],
                "container_diff_checked_count": s["container_diff_checked_count"],
                "container_diff_matched_cand_paths_count": s["container_diff_matched_cand_paths_count"],
                "type_i_silent_patch_swap": s["type_i_silent_patch_swap"],
                "type_ii_conflict_patch_swap": s["type_ii_conflict_patch_swap"],
                "type_iii_pure_summary_drift": s["type_iii_pure_summary_drift"],
                "type_iv_degradation": s["type_iv_degradation"],
                "stage2_harness_test_reset_total": s["stage2_harness_test_reset_total"],
                "stage2_harness_test_reset_resolved": s["stage2_harness_test_reset_resolved"],
                "patch_mismatch_unresolved": s["patch_mismatch_unresolved"],
                "core_filemode_false_count": s["core_filemode_false_count"],
                "b3_lower": s["report_level_bounds"]["resolved_lower"],
                "b3_upper": s["report_level_bounds"]["resolved_upper"],
                "w2_1stage_lower": s["w2_1stage_bounds"]["resolved_lower"],
                "v4_exec_lower": s["exec_witnessed_bounds"]["resolved_lower"],
                "v4_exec_upper": s["exec_witnessed_bounds"]["resolved_upper"],
                "lower_bound_overestimation_count": s["lower_bound_overestimation_count"],
                "lower_bound_overestimation_pp": s["lower_bound_overestimation_pp"],
            })
    return {"json": jpath, "csv": cpath}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", action="store_true", help="Run live read-only S3 five-channel probe and seal capsule")
    parser.add_argument("--repo-dir", type=Path, default=Path("/tmp/swebench_experiments_pinned"))
    parser.add_argument("--workers", type=int, default=32)
    parser.add_argument("--out-dir", type=Path, default=ROOT / "experiments/derived")
    args = parser.parse_args()

    if args.probe:
        probe_and_seal_five_channel_capsule(args.repo_dir.resolve(), ROOT, workers=args.workers)
    report = recompute_from_capsule(ROOT)
    paths = write_outputs(report, args.out_dir.resolve())
    print(json.dumps({
        "lite_summary": report["lite_summary"],
        "verified_summary": report["verified_summary"],
        "outputs": {k: str(v) for k, v in paths.items()},
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
