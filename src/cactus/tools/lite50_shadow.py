"""Read-only, no-gold replay of Lite-50 historical prediction evidence."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Sequence


ALLOWED_RELATIVE_INPUTS = (
    "raw/result.json",
    "raw/prediction.jsonl",
    "trace/events.jsonl",
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _trace(run_root: Path) -> tuple[list[dict[str, Any]], str]:
    path = run_root / "trace/events.jsonl"
    events: list[dict[str, Any]] = []
    issue = ""
    if not path.is_file():
        return events, issue
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        if not isinstance(event, dict):
            continue
        events.append(event)
        payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
        if not issue and event.get("type") == "observe" and isinstance(payload.get("task"), str):
            issue = payload["task"]
    return events, issue


def _prediction_text(run_root: Path) -> str:
    path = run_root / "raw/prediction.jsonl"
    if not path.is_file():
        return ""
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if len(rows) != 1 or not isinstance(rows[0], dict):
        raise ValueError(f"prediction must contain exactly one JSON object: {path}")
    return str(rows[0].get("model_patch") or "")


def replay_run(run_root: Path, *, per_task_hard_limit: int = 12000) -> dict[str, Any]:
    """Classify protections that would intercept a historical failure."""
    result_path = run_root / "raw/result.json"
    if not result_path.is_file():
        raise FileNotFoundError(result_path)
    result = _load_json(result_path)
    data = result.get("data") if isinstance(result.get("data"), dict) else {}
    events, issue = _trace(run_root)
    prediction = _prediction_text(run_root)
    event_text = json.dumps(events, ensure_ascii=False)
    issue_folded = issue.casefold()
    protections: list[dict[str, str]] = []

    def hit(protection: str, classification: str, evidence: str) -> None:
        protections.append({
            "protection": protection,
            "classification": classification,
            "evidence": evidence,
        })

    evaluator_valid = data.get("evaluator_valid") is True
    if prediction and not evaluator_valid:
        hit("source_alignment_gate", "source_mismatch", "prediction existed but evaluator evidence was invalid")
    if not prediction:
        hit("source_owned_site_edit", "source_mismatch", "historical run produced no prediction")
    if "diff --git" in event_text and not prediction:
        hit("free_diff_forbidden", "source_mismatch", "historical retries contained model-written unified diff")
    if "file_upload_permissions" in issue_folded:
        hit("module_assignment_site", "wrong_layer", "issue names a module configuration assignment")
    if "filepathfield" in issue_folded and any(marker in event_text.casefold() for marker in ("secret_key", "lazysettings")):
        hit("responsibility_chain", "wrong_module", "FilePathField issue drifted into settings symbols")
    if "durationfield" in issue_folded and "django/forms/fields.py" in prediction:
        hit("responsibility_chain", "wrong_layer", "model-field issue changed the form-field layer")
    compact_patch = "".join(prediction.split())
    if (
        "self._js+other._js" in compact_patch and "other._js+self._js" in compact_patch
    ) or (
        "self._js_lists+other._js_lists" in compact_patch
        and "list(other._js_lists)+self._js_lists" in compact_patch
    ):
        hit("media_operand_guard", "semantic_incomplete", "candidate only reversed Media operands")
    if "username" in issue_folded and any(marker in event_text for marker in ("^[w.@+-]", "Placeholder for second edit")):
        hit("atomic_regex_sites", "semantic_incomplete", "regex escaping or paired-site completeness was lost")
    if str(data.get("task_id", "")).endswith("-11001"):
        hit("sql_validation_tristate", "semantic_incomplete", "historical evidence did not provide a passing frozen SQL validation")
    task_tokens = int(data.get("input_tokens") or 0) + int(data.get("output_tokens") or 0)
    if task_tokens > per_task_hard_limit:
        hit("token_reservation", "budget_exhausted", f"historical task used {task_tokens} tokens")
    if not protections:
        hit("manual_review", "unclassified", "no deterministic v2 protection matched")
    inputs = []
    for relative in ALLOWED_RELATIVE_INPUTS:
        path = run_root / relative
        if path.is_file():
            inputs.append({"path": relative, "sha256": _sha256(path)})
    return {
        "run_id": run_root.name,
        "task_id": data.get("task_id"),
        "historical_evaluator_valid": evaluator_valid,
        "historical_resolved": data.get("resolved") is True,
        "prediction_present": bool(prediction),
        "task_tokens": task_tokens,
        "protections": protections,
        "inputs": inputs,
        "interpretation": "shadow_classification_only_not_resolved_evidence",
    }


def replay_runs(
    run_root: Path,
    run_ids: Sequence[str],
    *,
    per_task_hard_limit: int = 12000,
) -> dict[str, Any]:
    if not run_ids or len(set(run_ids)) != len(run_ids):
        raise ValueError("run IDs must be a non-empty unique sequence")
    rows = [
        replay_run(run_root / run_id, per_task_hard_limit=per_task_hard_limit)
        for run_id in run_ids
    ]
    counts: dict[str, int] = {}
    for row in rows:
        for protection in row["protections"]:
            key = protection["classification"]
            counts[key] = counts.get(key, 0) + 1
    return {
        "schema_version": "1.0",
        "algorithm_revision": "lite50_v2",
        "mode": "read_only_no_gold_shadow_replay",
        "run_count": len(rows),
        "classification_hits": dict(sorted(counts.items())),
        "runs": rows,
        "limitations": [
            "No model or evaluator was called.",
            "No patch or test_patch benchmark field was read.",
            "Historical RUNs were not modified.",
            "Protection hits are not resolved results or effectiveness evidence.",
        ],
    }
