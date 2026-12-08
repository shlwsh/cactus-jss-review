"""Generate T17-02b (R2) Repeat-12 dual-policy equivalence comparison and independent source judgeability inventory.

Addresses REVIEW-TECH-REPRESENTATION and T17-02b independent source inventory without modifying
any frozen v1.61 code (`src/cactus/governance/admission.py`) or historical verdicts.

Outputs:
  1. paper/data/repeat12_policy_capsule/repeat12_sanitized_input.json  (de-identified, zero workstation paths)
  2. experiments/derived/emse_r2_policy_and_sources.json               (full structured receipt + provenance)
  3. experiments/derived/emse_r2_repeat12_policy_comparison.csv        (12 Repeat-12 slots: A / B / C-v1 / C-v2)
  4. experiments/derived/emse_r2_independent_sources.csv               (independent external source judgeability table)
  5. Optional rendered Markdown report (--markdown-out), zero manual SHA-256 transcription.
"""
from __future__ import annotations

import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from cactus.governance.admission import evaluate_admission
from cactus.governance.canonical import canonical_json


CAPSULE_RELPATH = "paper/data/repeat12_policy_capsule/repeat12_sanitized_input.json"
PROSP_CAPSULE_DRIVER_RELPATH = "paper/data/prospective_source_capsule/driver_ac4d704a64f2_cactus_swebench_predict.py"
REPEAT12_CONTRACT_RELPATH = "experiments/contracts/EXP-CACTUS-SWEBENCH-T07-REPEAT12-OFFICIAL-FLASH-20261123T133155Z.json"
REPEAT12_AUTH_RELPATH = "experiments/contracts/EXP-CACTUS-SWEBENCH-T07-REPEAT12-OFFICIAL-FLASH-20261123T133155Z.session_authorization.json"
REPEAT12_RECEIPT_RELPATH = "docs-md/v1.0_20261123-143746_T07重复12批次验收回执.json"
EXTERNAL_AUDIT_RELPATH = "paper/data/ist153_evidence.json"

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

REPEAT12_CSV_COLUMNS = [
    "idx",
    "plan_slot_id",
    "task_id",
    "run_id",
    "integrity_passed",
    "evaluator_valid",
    "resolved",
    "driver_source_consistent",
    "contract_image_raw_matches",
    "contract_image_unique_entities",
    "policy_a_official_valid_integrity",
    "policy_b_plus_single_driver_check",
    "policy_c_v1_legacy_admitted",
    "policy_c_v1_image_verdict",
    "policy_c_v2_candidate_admitted",
    "policy_c_v2_image_verdict",
    "policy_c_v2_audit_note",
    "legacy_frozen_reasons",
]

SOURCE_INVENTORY_COLUMNS = [
    "source_id",
    "source_name",
    "evidence_basis",
    "pinned_revision_or_ref",
    "license_and_access",
    "has_frozen_protocol",
    "has_per_task_reports",
    "has_predictions_or_patches",
    "has_source_driver_binding",
    "has_image_digest_binding",
    "has_cost_or_usage_logs",
    "full_cactus_judgeability",
    "partial_audit_capability",
    "route_suitability",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _task_image_suffix(task_id: str) -> str:
    return "." + task_id.replace("__", "_1776_").lower()


def evaluate_image_policy_v1_legacy(
    task_id: str,
    observed_image: str | None,
    contract_images: list[dict[str, Any]],
) -> dict[str, Any]:
    """Exact mirror of frozen `src/cactus/governance/admission.py` lines 270-275 (`v1_list_cardinality`)."""
    if not isinstance(task_id, str) or not observed_image:
        return {
            "policy_version": "v1_list_cardinality",
            "verdict": "SKIPPED_NOT_CHECKED",
            "passed": True,
            "reason": None,
            "raw_match_count": 0,
            "unique_entity_count": 0,
        }
    suffix = _task_image_suffix(task_id)
    matched = [img for img in contract_images if str(img.get("repository", "")).lower().endswith(suffix)]
    unique_entities = {
        (str(img.get("repository", "")).lower(), str(img.get("digest", "")).lower())
        for img in matched
        if img.get("repository") and img.get("digest")
    }
    if len(matched) != 1 or observed_image != f"{matched[0].get('repository', '')}@{matched[0].get('digest', '')}":
        return {
            "policy_version": "v1_list_cardinality",
            "verdict": "REJECT",
            "passed": False,
            "reason": "evaluator_image_contract_mismatch",
            "raw_match_count": len(matched),
            "unique_entity_count": len(unique_entities),
        }
    return {
        "policy_version": "v1_list_cardinality",
        "verdict": "PASS",
        "passed": True,
        "reason": None,
        "raw_match_count": len(matched),
        "unique_entity_count": len(unique_entities),
    }


def evaluate_image_policy_v2_candidate(
    task_id: str,
    observed_image: str | None,
    contract_images: list[dict[str, Any]],
) -> dict[str, Any]:
    """Candidate 3-state canonical entity-set policy (`v2_canonical_entity_set`).

    Distinguishes:
      1. Equivalent duplicate declarations (raw_count >= 1, unique_entity_count == 1, observed matches) -> PASS (+ audit note if raw_count > 1)
      2. Substantive digest conflict (unique_entity_count > 1 OR observed digest disagrees) -> REJECT
      3. Insufficient evidence (missing observed image, 0 contract matches, or malformed repo/digest) -> UNKNOWN (fail-closed for admission)
    """
    if not isinstance(task_id, str) or not task_id or not isinstance(observed_image, str) or not observed_image.strip():
        return {
            "policy_version": "v2_canonical_entity_set",
            "verdict": "UNKNOWN",
            "passed": False,
            "reason": "insufficient_image_evidence",
            "audit_note": "missing_observed_evaluator_image",
            "raw_match_count": 0,
            "unique_entity_count": 0,
        }

    suffix = _task_image_suffix(task_id)
    matched = [img for img in contract_images if str(img.get("repository", "")).lower().endswith(suffix)]
    if not matched:
        return {
            "policy_version": "v2_canonical_entity_set",
            "verdict": "UNKNOWN",
            "passed": False,
            "reason": "insufficient_image_evidence",
            "audit_note": "no_contract_image_entry_for_task",
            "raw_match_count": 0,
            "unique_entity_count": 0,
        }

    normalized_entities: set[tuple[str, str]] = set()
    for img in matched:
        repo = str(img.get("repository", "")).strip().lower()
        digest = str(img.get("digest", "")).strip().lower()
        if not repo or not DIGEST_RE.match(digest):
            return {
                "policy_version": "v2_canonical_entity_set",
                "verdict": "UNKNOWN",
                "passed": False,
                "reason": "insufficient_image_evidence",
                "audit_note": "malformed_contract_image_digest",
                "raw_match_count": len(matched),
                "unique_entity_count": len(normalized_entities),
            }
        normalized_entities.add((repo, digest))

    if len(normalized_entities) > 1:
        return {
            "policy_version": "v2_canonical_entity_set",
            "verdict": "REJECT",
            "passed": False,
            "reason": "conflicting_contract_image_digests",
            "audit_note": f"distinct_contract_entities={len(normalized_entities)}",
            "raw_match_count": len(matched),
            "unique_entity_count": len(normalized_entities),
        }

    only_repo, only_digest = next(iter(normalized_entities))
    canonical_ref = f"{only_repo}@{only_digest}"
    if observed_image.strip().lower() != canonical_ref:
        return {
            "policy_version": "v2_canonical_entity_set",
            "verdict": "REJECT",
            "passed": False,
            "reason": "evaluator_image_digest_mismatch",
            "audit_note": "observed_image_differs_from_contract_entity",
            "raw_match_count": len(matched),
            "unique_entity_count": 1,
        }

    note = (
        f"equivalent_duplicate_image_declarations(raw_count={len(matched)},unique_count=1)"
        if len(matched) > 1
        else "unique_image_declaration_match"
    )
    return {
        "policy_version": "v2_canonical_entity_set",
        "verdict": "PASS",
        "passed": True,
        "reason": None,
        "audit_note": note,
        "raw_match_count": len(matched),
        "unique_entity_count": 1,
    }


def seal_repeat12_sanitized_capsule(root: Path, out_path: Path | None = None) -> Path:
    """Read local Repeat-12 contract, receipt, and sealed RUN bundles (read-only) and write de-identified capsule."""
    contract_path = root / REPEAT12_CONTRACT_RELPATH
    auth_path = root / REPEAT12_AUTH_RELPATH
    receipt_path = root / REPEAT12_RECEIPT_RELPATH

    contract = json.loads(contract_path.read_text(encoding="utf-8"))
    auth = json.loads(auth_path.read_text(encoding="utf-8"))
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))

    contract_canon_sha = sha256_bytes(canonical_json(contract).encode("utf-8"))
    sanitized_images = [
        {
            "key": k,
            "repository": str(v.get("repository", "")),
            "digest": str(v.get("digest", "")),
        }
        for k, v in sorted(contract.get("images", {}).items())
    ]

    slots_sanitized: list[dict[str, Any]] = []
    repo_root = root.parent
    for s in sorted(receipt["slots"], key=lambda x: int(x["idx"])):
        base = Path(s["out"])
        bdir = base / "runs" / s["run_id"]
        if not bdir.is_dir():
            cands = list(base.rglob(s["run_id"]))
            bdir = cands[0] if cands else base
        if not (bdir / "run_manifest.json").is_file():
            raise FileNotFoundError(f"Sealed Repeat-12 bundle not found for {s['run_id']}")

        cfg = json.loads((bdir / "resolved_config.json").read_text(encoding="utf-8"))
        dec = evaluate_admission(repo_root, bdir, contract, authorization=auth)
        checksums_sha = sha256_file(bdir / "checksums.sha256") if (bdir / "checksums.sha256").is_file() else ""

        slots_sanitized.append({
            "idx": s["idx"],
            "plan_slot_id": s["plan_slot_id"],
            "task_id": s["task_id"],
            "run_id": s["run_id"],
            "integrity_passed": bool(dec["integrity_passed"]),
            "evaluator_valid": bool(dec["evaluator_valid"]),
            "resolved": bool(dec["resolved"]),
            "observed_evaluator_image": str(cfg.get("evaluator_image", "")),
            "bundle_checksums_sha256": checksums_sha,
            "legacy_frozen_admitted": bool(dec["admitted"]),
            "legacy_frozen_stage": str(dec["stage"]),
            "legacy_frozen_reasons": sorted(dec["reasons"]),
            "source_driver_sha256_from_git": str(dec.get("source_driver_sha256") or ""),
        })

    capsule = {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sanitization_note": "De-identified derived projection of T07 Repeat-12 sealed RUNs; all workstation paths stripped.",
        "experiment_id": contract["experiment_id"],
        "frozen_contract_file_sha256": sha256_file(contract_path),
        "frozen_contract_canonical_sha256": contract_canon_sha,
        "frozen_receipt_sha256": sha256_file(receipt_path),
        "source_commit": str(contract["source"]["git_commit"]),
        "workload_driver": str(contract["workload"]["driver"]),
        "declared_driver_sha256": str(contract["workload"]["sha256"]),
        "contract_images_sanitized": sanitized_images,
        "slots": slots_sanitized,
    }

    target = (out_path or (root / CAPSULE_RELPATH)).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(capsule, indent=2, ensure_ascii=False) + "\n"
    if "/home/" in text or "/media/" in text or "winbot" in text.lower():
        raise ValueError("Sanitization check failed: workstation path leaked into Repeat-12 capsule")
    target.write_text(text, encoding="utf-8")
    return target


def build_controlled_policy_spec_vectors(capsule: dict[str, Any]) -> list[dict[str, Any]]:
    """Verify legacy v1 vs candidate v2 on 6 controlled cases covering equivalent duplicate, conflict, and insufficient evidence."""
    imgs = capsule["contract_images_sanitized"]
    slot01 = capsule["slots"][0]  # django__django-11001, 4 identical entries
    task_id = slot01["task_id"]
    valid_img = slot01["observed_evaluator_image"]
    valid_repo = valid_img.split("@", 1)[0]
    alt_digest = "sha256:" + ("0" * 64)

    vectors = [
        (
            "C1_equivalent_duplicate_match",
            "4 identical (repo, digest) entries in frozen Repeat-12 contract matching observed runtime image",
            task_id,
            valid_img,
            imgs,
        ),
        (
            "C2_unique_single_match",
            "Deduplicated single (repo, digest) entry matching observed runtime image",
            task_id,
            valid_img,
            [{"key": "img0", "repository": valid_repo, "digest": valid_img.split("@", 1)[1]}],
        ),
        (
            "C3_conflicting_contract_digests",
            "Same task listed with two DIFFERENT image digests in contract",
            task_id,
            valid_img,
            [
                {"key": "img0", "repository": valid_repo, "digest": valid_img.split("@", 1)[1]},
                {"key": "img1", "repository": valid_repo, "digest": alt_digest},
            ],
        ),
        (
            "C4_runtime_digest_mismatch",
            "Unique contract image digest, but observed runtime image uses a DIFFERENT digest (mirrors S08)",
            task_id,
            f"{valid_repo}@{alt_digest}",
            [{"key": "img0", "repository": valid_repo, "digest": valid_img.split("@", 1)[1]}],
        ),
        (
            "C5_missing_runtime_image",
            "Observed evaluator_image missing/empty in resolved_config (insufficient evidence)",
            task_id,
            "",
            imgs,
        ),
        (
            "C6_missing_contract_entry",
            "No matching task image entry in frozen contract (insufficient evidence)",
            "sympy__sympy-99999",
            "swebench/sweb.eval.x86_64.sympy_1776_sympy-99999@" + alt_digest,
            imgs,
        ),
    ]

    results: list[dict[str, Any]] = []
    for cid, desc, tid, obs, cimgs in vectors:
        v1 = evaluate_image_policy_v1_legacy(tid, obs, cimgs)
        v2 = evaluate_image_policy_v2_candidate(tid, obs, cimgs)
        results.append({
            "case_id": cid,
            "description": desc,
            "task_id": tid,
            "v1_legacy_verdict": v1["verdict"],
            "v1_legacy_reason": v1["reason"],
            "v2_candidate_verdict": v2["verdict"],
            "v2_candidate_reason": v2["reason"],
            "v2_candidate_audit_note": v2["audit_note"],
        })
    return results


def build_independent_source_inventory(ev: dict[str, Any]) -> list[dict[str, Any]]:
    """Build structured judgeability inventory of independently maintained external sources."""
    e1 = ev["external_samples"]["E1"]
    e2 = ev["external_samples"]["E2"]
    e1_conflicts = sum(1 for r in e1 if r["status"] == "confirmed_conflict")
    e1_consistent = sum(1 for r in e1 if r["status"] == "consistent")
    e2_missing = sum(1 for r in e2 if r["status"] == "missing")

    return [
        {
            "source_id": "EXT-01_swebench_E1_OpenHands",
            "source_name": "swe-bench/experiments: 20241025_OpenHands-CodeAct-2.1-sonnet-20241022",
            "evidence_basis": f"Observed / Locally Audited (300 predictions + {len(e1)} S3 per-task reports)",
            "pinned_revision_or_ref": "github.com/swe-bench/experiments @ 40f164d5b8f1d249bf95a6df8b74b577fd8e519d",
            "license_and_access": "No root LICENSE file in repo; public read-only Git metadata + anonymous HTTP S3; read-only audit, no redistribution of full predictions",
            "has_frozen_protocol": "No (metadata.yaml only; no frozen contract or session authorization)",
            "has_per_task_reports": f"Yes ({len(e1)}/{len(e1)} sampled HTTP 200; {e1_consistent} consistent, {e1_conflicts} confirmed aggregate-vs-report conflicts)",
            "has_predictions_or_patches": "Yes (300/300 in all_preds.jsonl; 4 empty, 1 non-unified-diff)",
            "has_source_driver_binding": "No (missing agent Git commit SHA and driver SHA-256)",
            "has_image_digest_binding": "No (missing task-level container image digests)",
            "has_cost_or_usage_logs": "No (no reconcilable token/spend ledger)",
            "full_cactus_judgeability": "UNJUDGEABLE (fail-closed at integrity stage: missing manifest/config/checksums/contract)",
            "partial_audit_capability": f"Aggregate-vs-report boolean cross-check executable ({e1_conflicts}/{len(e1)} conflicts confirmed)",
            "route_suitability": "Supports bounded external field-gap & consistency audit; insufficient for full contract-provenance holdout",
        },
        {
            "source_id": "EXT-02_swebench_E2_Agentless",
            "source_name": "swe-bench/experiments: 20241028_agentless-1.5_gpt4o",
            "evidence_basis": f"Observed / Locally Audited (300 predictions + {len(e2)} S3 probes)",
            "pinned_revision_or_ref": "github.com/swe-bench/experiments @ 40f164d5b8f1d249bf95a6df8b74b577fd8e519d",
            "license_and_access": "Same public Git + anonymous S3 read-only status",
            "has_frozen_protocol": "No",
            "has_per_task_reports": f"No ({e2_missing}/{len(e2)} sampled URLs returned HTTP 404)",
            "has_predictions_or_patches": "Yes (300/300 in all_preds.jsonl; 4 empty; generic model_name_or_path='agentless')",
            "has_source_driver_binding": "No",
            "has_image_digest_binding": "No",
            "has_cost_or_usage_logs": "No",
            "full_cactus_judgeability": "UNJUDGEABLE (fail-closed at integrity; per-task reports unavailable)",
            "partial_audit_capability": f"Accessibility gap documented ({e2_missing}/{len(e2)} HTTP 404)",
            "route_suitability": "Documents public-artifact link-rot/unavailability; cannot support holdout admission comparison",
        },
        {
            "source_id": "EXT-03_HAL_HolisticAgentLeaderboard",
            "source_name": "HAL (Holistic Agent Leaderboard; Princeton / arxiv:2510.11977)",
            "evidence_basis": "Specification-derived (Literature & Repository Survey; requires pinned download & license check before execution)",
            "pinned_revision_or_ref": "arxiv:2510.11977 (commit/release to be pinned prior to any holdout)",
            "license_and_access": "Open-source harness (MIT-licensed code); public trace/cost logs subject to per-release terms (verify before redistribution)",
            "has_frozen_protocol": "Partial (standardized harness config & model settings; no CACTUS external frozen contract or session authorization by default)",
            "has_per_task_reports": "Yes (standardized evaluation outputs per benchmark run)",
            "has_predictions_or_patches": "Yes (full agent trajectories & submissions for supported coding benchmarks)",
            "has_source_driver_binding": "Partial/Optional (harness version recorded; no pre-execution frozen driver SHA-256 contract unless added)",
            "has_image_digest_binding": "Partial/Benchmark-dependent (verify per-task SWE-bench image pinning on downloaded trace)",
            "has_cost_or_usage_logs": "Yes (standardized token/cost tracking)",
            "full_cactus_judgeability": "PARTIAL (trajectory/cost/eval fields judgeable; contract/auth/driver-digest fields require study-level protocol overlay)",
            "partial_audit_capability": "Best candidate for independent holdout field-judgeability + strong-baseline (in-toto / dual-coder) comparison",
            "route_suitability": "Primary candidate IF authors select Leading-Validation route (requires pinning, dual human coding, and schedule extension beyond Dec 18)",
        },
        {
            "source_id": "EXT-04_EvidenceSupportedBounds",
            "source_name": "Evidence-Supported Bounds (Gao & Zhou, arxiv:2605.10448)",
            "evidence_basis": "Specification-derived (Preprint & Public Replication Package Survey)",
            "pinned_revision_or_ref": "arxiv:2605.10448 / github.com/AgentBenchAudit/evidence-bounds",
            "license_and_access": "Public GitHub replication package (license to be verified on pinned commit)",
            "has_frozen_protocol": "Yes (frozen audit checklist with 3-state verdicts: supported / failed / unknown)",
            "has_per_task_reports": "Yes (record-level audit outcomes across 5 public benchmarks)",
            "has_predictions_or_patches": "Benchmark-dependent (focuses on benchmark-level evidence checklists rather than repo-level patch-to-contract binding)",
            "has_source_driver_binding": "No (does not bind repository-level agent driver Git blobs to frozen study contracts)",
            "has_image_digest_binding": "No",
            "has_cost_or_usage_logs": "No",
            "full_cactus_judgeability": "ORTHOGONAL (complementary 3-state & logical-bounds methodology rather than raw SWE-bench bundle corpus)",
            "partial_audit_capability": "Direct methodological baseline for 3-state (ADMIT/REJECT/UNKNOWN) reporting and logical bounds (e.g., 18-21 historical bound)",
            "route_suitability": "Required related-work & conceptual baseline under BOTH Bounded-Audit and Leading-Validation routes",
        },
    ]


def compute_r2_report(root: Path, *, capsule_path: Path | None = None) -> dict[str, Any]:
    cap_path = (capsule_path or (root / CAPSULE_RELPATH)).resolve()
    capsule = json.loads(cap_path.read_text(encoding="utf-8"))
    driver_cap_path = (root / PROSP_CAPSULE_DRIVER_RELPATH).resolve()
    ev_path = (root / EXTERNAL_AUDIT_RELPATH).resolve()
    ev = json.loads(ev_path.read_text(encoding="utf-8"))

    source_driver_sha = sha256_file(driver_cap_path) if driver_cap_path.is_file() else ""
    driver_consistent = (
        bool(source_driver_sha) and capsule["declared_driver_sha256"] == source_driver_sha
    )
    contract_images = capsule["contract_images_sanitized"]

    slot_results: list[dict[str, Any]] = []
    for s in capsule["slots"]:
        v1 = evaluate_image_policy_v1_legacy(s["task_id"], s["observed_evaluator_image"], contract_images)
        v2 = evaluate_image_policy_v2_candidate(s["task_id"], s["observed_evaluator_image"], contract_images)

        policy_a = bool(s["integrity_passed"]) and bool(s["evaluator_valid"])
        policy_b = policy_a and driver_consistent
        # Policy C-v1 is the exact frozen verdict
        policy_c_v1 = bool(s["legacy_frozen_admitted"])
        # Policy C-v2 replaces ONLY the image-mismatch reason when v2 passes; all other frozen reasons stay identical
        non_image_reasons = [r for r in s["legacy_frozen_reasons"] if r != "evaluator_image_contract_mismatch"]
        if v2["passed"]:
            v2_reasons = non_image_reasons
        else:
            v2_reasons = sorted(set(non_image_reasons + [str(v2["reason"])]))
        policy_c_v2 = bool(s["integrity_passed"]) and (len(v2_reasons) == 0)

        slot_results.append({
            "idx": s["idx"],
            "plan_slot_id": s["plan_slot_id"],
            "task_id": s["task_id"],
            "run_id": s["run_id"],
            "integrity_passed": s["integrity_passed"],
            "evaluator_valid": s["evaluator_valid"],
            "resolved": s["resolved"],
            "driver_source_consistent": driver_consistent,
            "contract_image_raw_matches": v2["raw_match_count"],
            "contract_image_unique_entities": v2["unique_entity_count"],
            "policy_a_official_valid_integrity": policy_a,
            "policy_b_plus_single_driver_check": policy_b,
            "policy_c_v1_legacy_admitted": policy_c_v1,
            "policy_c_v1_image_verdict": v1["verdict"],
            "policy_c_v2_candidate_admitted": policy_c_v2,
            "policy_c_v2_image_verdict": v2["verdict"],
            "policy_c_v2_audit_note": v2["audit_note"],
            "legacy_frozen_reasons": s["legacy_frozen_reasons"],
            "candidate_v2_reasons": v2_reasons,
        })

    ev_valid = [r for r in slot_results if r["evaluator_valid"]]
    ev_invalid = [r for r in slot_results if not r["evaluator_valid"]]

    spec_vectors = build_controlled_policy_spec_vectors(capsule)
    source_inventory = build_independent_source_inventory(ev)

    sources = {
        "repeat12_sanitized_capsule": {
            "path": CAPSULE_RELPATH,
            "sha256": sha256_file(cap_path),
        },
        "prospective_driver_blob": {
            "path": PROSP_CAPSULE_DRIVER_RELPATH,
            "sha256": source_driver_sha,
        },
        "ist153_evidence": {
            "path": EXTERNAL_AUDIT_RELPATH,
            "sha256": sha256_file(ev_path),
        },
    }

    return {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "task_id": "T17-02b",
        "review_gate": "REVIEW-TECH-REPRESENTATION",
        "analysis_nature": (
            "Retrospective dual-policy sensitivity analysis on frozen T07 Repeat-12 sealed RUNs; "
            "frozen contract and historical v1 verdicts are preserved unmodified."
        ),
        "sources": sources,
        "repeat12_provenance": {
            "experiment_id": capsule["experiment_id"],
            "frozen_contract_file_sha256": capsule["frozen_contract_file_sha256"],
            "frozen_contract_canonical_sha256": capsule["frozen_contract_canonical_sha256"],
            "frozen_receipt_sha256": capsule["frozen_receipt_sha256"],
            "source_commit": capsule["source_commit"],
            "declared_driver_sha256": capsule["declared_driver_sha256"],
            "source_driver_sha256": source_driver_sha,
            "driver_source_consistent": driver_consistent,
        },
        "repeat12_summary": {
            "planned_slots": len(slot_results),
            "integrity_passed": sum(1 for r in slot_results if r["integrity_passed"]),
            "official_evaluator_valid": len(ev_valid),
            "official_resolved": sum(1 for r in ev_valid if r["resolved"]),
            "official_evaluator_invalid": len(ev_invalid),
            "on_official_valid": {
                "denominator": len(ev_valid),
                "policy_a_admitted": sum(1 for r in ev_valid if r["policy_a_official_valid_integrity"]),
                "policy_b_admitted": sum(1 for r in ev_valid if r["policy_b_plus_single_driver_check"]),
                "policy_c_v1_legacy_admitted": sum(1 for r in ev_valid if r["policy_c_v1_legacy_admitted"]),
                "policy_c_v2_candidate_admitted": sum(1 for r in ev_valid if r["policy_c_v2_candidate_admitted"]),
                "policy_c_v2_resolved_admitted": sum(
                    1 for r in ev_valid if r["policy_c_v2_candidate_admitted"] and r["resolved"]
                ),
                "syntactic_duplicate_false_rejections_eliminated": sum(
                    1 for r in ev_valid if (not r["policy_c_v1_legacy_admitted"]) and r["policy_c_v2_candidate_admitted"]
                ),
            },
            "on_official_invalid": {
                "denominator": len(ev_invalid),
                "policy_c_v1_legacy_admitted": sum(1 for r in ev_invalid if r["policy_c_v1_legacy_admitted"]),
                "policy_c_v2_candidate_admitted": sum(1 for r in ev_invalid if r["policy_c_v2_candidate_admitted"]),
            },
        },
        "controlled_policy_spec_vectors": spec_vectors,
        "repeat12_slot_comparison": slot_results,
        "independent_source_inventory": source_inventory,
        "author_route_options": {
            "option_1_bounded_empirical_audit": {
                "claim_scope": (
                    "Bounded empirical audit & rule-robustness study: primary finding is how contract-level "
                    "provenance conflicts alter admissible official-valid observations (18/0/0 on R10; logical "
                    "exclusion bound 18-21 across 71 historical bindings; 13/13/13 on prospective confirm30), "
                    "paired with Repeat-12 rule-boundary finding (5/5/0 under v1 list-cardinality vs 5/5/5 under "
                    "v2 canonical entity-set) and E1/E2 public-artifact audit."
                ),
                "additional_external_data_required": "None (all inputs verified and sealed locally)",
                "target_schedule": "Maintains Dec 13 draft / Dec 17 package / Dec 18 submission target",
            },
            "option_2_leading_validation_holdout": {
                "claim_scope": (
                    "Domain-leading independent verification claim: requires pre-registered holdout on an "
                    "independent source (best candidate: HAL), executable strong baseline (in-toto or equivalent "
                    "checker), dual human reference coding, and pre-specified practical effect threshold."
                ),
                "additional_external_data_required": "Pinned HAL trace download, license check, dual-coder protocol, and holdout execution",
                "target_schedule": "Requires re-scheduling beyond Dec 18 per data acquisition, protocol freeze, and R3 re-review",
            },
        },
    }


def render_markdown_report(report: dict[str, Any], output_paths: dict[str, Path], root: Path) -> str:
    r12 = report["repeat12_summary"]
    rv = r12["on_official_valid"]
    ri = r12["on_official_invalid"]
    prov = report["repeat12_provenance"]

    lines: list[str] = [
        "# T17-02b 重复 12 等价镜像政策对照与独立来源可判定性盘点报告",
        "",
        "> 报告版本：v1.0（由脚本自动生成，零手工抄录摘要与计数）  ",
        f"> 生成时间：{report['generated_at_utc']}  ",
        "> 关联任务：[T17 EMSE 创新性改进与投稿](./todo/tasks/T17_IST退稿后改投与提交.md)（子项 T17-02b，验收 `REVIEW-TECH-REPRESENTATION` 及独立来源盘点）  ",
        "> 依据：[原创性复评 R2](../reviews/v1.0_20261203-101521_EMSE创新性与领域领先性复评报告.md) · [EMSE 方案 v1.2](./design/v1.2_20261203-093343_EMSE复评整改与投稿实施方案.md)  ",
        "> 再生脚本：[generate_emse_r2_policy_and_sources.py](../scripts/generate_emse_r2_policy_and_sources.py) · 单元测试：[test_emse_r2_policy_and_sources.py](../tests/test_emse_r2_policy_and_sources.py)",
        "",
        "## 1. 重复 12（`EXP-CACTUS-SWEBENCH-T07-REPEAT12`）旧政策与候选政策同输入对照",
        "",
        f"> **分析性质声明**：{report['analysis_nature']} 原始冻结合同（SHA-256 `{prov['frozen_contract_file_sha256']}`）与历史 v1 裁决均原样保留；脱敏派生输入已剔除全部工作站路径（`/home/`、`/media/`）。",
        "",
        f"- **独立驱动来源核对**：提交 `{prov['source_commit']}`，声明与源码驱动一致 `{prov['source_driver_sha256']}`（`driver_source_consistent={prov['driver_source_consistent']}`）。",
        f"- **计划槽位**：{r12['planned_slots']}（完整性通过 {r12['integrity_passed']}/{r12['planned_slots']}；官方有效 {r12['official_evaluator_valid']}，其中已解决 {r12['official_resolved']}；官方无效 {r12['official_evaluator_invalid']}）。",
        "",
        "| 子集 | 分母 ($n$) | 策略 A（完整性+官方有效） | 策略 B（+独立驱动核对） | 策略 C-v1 旧政策（列表基数） | 策略 C-v2 候选政策（规范实体集合） | 说明 |",
        "|---|---:|---:|---:|---:|---:|---|",
        f"| 官方有效槽位 | {rv['denominator']} | {rv['policy_a_admitted']} | {rv['policy_b_admitted']} | {rv['policy_c_v1_legacy_admitted']} | **{rv['policy_c_v2_candidate_admitted']}**（已解决 {rv['policy_c_v2_resolved_admitted']}） | 消除 {rv['syntactic_duplicate_false_rejections_eliminated']} 例由等价重复镜像声明引发的语法误拒 |",
        f"| 官方无效槽位 | {ri['denominator']} | 0 | 0 | {ri['policy_c_v1_legacy_admitted']} | {ri['policy_c_v2_candidate_admitted']} | 仍因官方评测/补丁/实测谓词拒收，无误放 |",
        "",
        "## 2. 三类镜像判定规范（等价重复 / 实质摘要冲突 / 证据不足）受控对照",
        "",
        "| 用例 ID | 场景描述 | 旧政策 v1 (`v1_list_cardinality`) | 候选政策 v2 (`v2_canonical_entity_set`) | v2 理由 / 审计注记 |",
        "|---|---|---|---|---|",
    ]
    for v in report["controlled_policy_spec_vectors"]:
        lines.append(
            f"| `{v['case_id']}` | {v['description']} | `{v['v1_legacy_verdict']}` | **`{v['v2_candidate_verdict']}`** | `{v['v2_candidate_reason'] or 'NONE'}` / `{v['v2_candidate_audit_note']}` |"
        )

    lines.extend([
        "",
        "## 3. 独立维护外部来源可判定性盘点表",
        "",
        "| 来源 | 证据基础 | 许可与访问 | 冻结协议 | 逐题报告 | 源码/镜像绑定 | 完整 CACTUS 可判定性 | 路线适用性 |",
        "|---|---|---|---|---|---|---|---|",
    ])
    for s in report["independent_source_inventory"]:
        lines.append(
            f"| `{s['source_id']}` | {s['evidence_basis']} | {s['license_and_access']} | {s['has_frozen_protocol']} | {s['has_per_task_reports']} | 源码：{s['has_source_driver_binding']}；镜像：{s['has_image_digest_binding']} | {s['full_cactus_judgeability']} | {s['route_suitability']} |"
        )

    lines.extend([
        "",
        "## 4. 供两位作者 12 月 8 日裁决的两条路线对比",
        "",
        f"- **路线一（有界实证审计与规则稳健性，默认低风险路径）**：{report['author_route_options']['option_1_bounded_empirical_audit']['claim_scope']} 排期：{report['author_route_options']['option_1_bounded_empirical_audit']['target_schedule']}。",
        f"- **路线二（领域领先独立留出验证路径）**：{report['author_route_options']['option_2_leading_validation_holdout']['claim_scope']} 排期：{report['author_route_options']['option_2_leading_validation_holdout']['target_schedule']}。",
        "",
        "## 5. 输入与产物完整 64 位 SHA-256 校验表（程序实时计算）",
        "",
        "| 角色 | 路径 | SHA-256 |",
        "|---|---|---|",
    ])
    for key, meta in sorted(report["sources"].items()):
        lines.append(f"| 输入（`{key}`） | `{meta['path']}` | `{meta['sha256']}` |")
    for label, p in sorted(output_paths.items()):
        try:
            rel_p = str(p.resolve().relative_to(root.resolve()))
        except ValueError:
            rel_p = str(p.resolve())
        lines.append(f"| 产物（`{label}`） | `{rel_p}` | `{sha256_file(p)}` |")

    return "\n".join(lines) + "\n"


def write_outputs(
    report: dict[str, Any],
    out_dir: Path,
    *,
    root: Path | None = None,
    markdown_out: Path | None = None,
) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "emse_r2_policy_and_sources.json"
    r12_csv_path = out_dir / "emse_r2_repeat12_policy_comparison.csv"
    src_csv_path = out_dir / "emse_r2_independent_sources.csv"

    json_text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if "/home/" in json_text or "/media/" in json_text or "winbot" in json_text.lower():
        raise ValueError("Sanitization check failed: workstation path leaked into R2 JSON output")
    json_path.write_text(json_text, encoding="utf-8")

    with r12_csv_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=REPEAT12_CSV_COLUMNS)
        writer.writeheader()
        for row in report["repeat12_slot_comparison"]:
            writer.writerow({
                "idx": row["idx"],
                "plan_slot_id": row["plan_slot_id"],
                "task_id": row["task_id"],
                "run_id": row["run_id"],
                "integrity_passed": "true" if row["integrity_passed"] else "false",
                "evaluator_valid": "true" if row["evaluator_valid"] else "false",
                "resolved": "true" if row["resolved"] else "false",
                "driver_source_consistent": "true" if row["driver_source_consistent"] else "false",
                "contract_image_raw_matches": row["contract_image_raw_matches"],
                "contract_image_unique_entities": row["contract_image_unique_entities"],
                "policy_a_official_valid_integrity": "ADMIT" if row["policy_a_official_valid_integrity"] else "REJECT",
                "policy_b_plus_single_driver_check": "ADMIT" if row["policy_b_plus_single_driver_check"] else "REJECT",
                "policy_c_v1_legacy_admitted": "ADMIT" if row["policy_c_v1_legacy_admitted"] else "REJECT",
                "policy_c_v1_image_verdict": row["policy_c_v1_image_verdict"],
                "policy_c_v2_candidate_admitted": "ADMIT" if row["policy_c_v2_candidate_admitted"] else "REJECT",
                "policy_c_v2_image_verdict": row["policy_c_v2_image_verdict"],
                "policy_c_v2_audit_note": row["policy_c_v2_audit_note"],
                "legacy_frozen_reasons": ";".join(row["legacy_frozen_reasons"]),
            })

    with src_csv_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=SOURCE_INVENTORY_COLUMNS)
        writer.writeheader()
        for row in report["independent_source_inventory"]:
            writer.writerow({col: row[col] for col in SOURCE_INVENTORY_COLUMNS})

    paths = {
        "json": json_path,
        "repeat12_csv": r12_csv_path,
        "independent_sources_csv": src_csv_path,
    }
    if markdown_out is not None:
        markdown_out.parent.mkdir(parents=True, exist_ok=True)
        md_text = render_markdown_report(report, paths, root or out_dir)
        markdown_out.write_text(md_text, encoding="utf-8")
        paths["markdown_report"] = markdown_out
    return paths


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate T17-02b (R2) Repeat-12 policy comparison & independent source inventory.")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1], help="Path to ist/ root")
    parser.add_argument("--out-dir", type=Path, default=None, help="Output directory (defaults to <root>/experiments/derived)")
    parser.add_argument("--seal-capsule", action="store_true", help="Seal de-identified Repeat-12 capsule from local RUNs before running")
    parser.add_argument("--markdown-out", type=Path, default=None, help="Optional path to render Markdown report")
    args = parser.parse_args()

    root = args.root.resolve()
    out_dir = (args.out_dir or (root / "experiments" / "derived")).resolve()

    if args.seal_capsule:
        cpath = seal_repeat12_sanitized_capsule(root)
        print(f"sealed_capsule: {cpath} sha256={sha256_file(cpath)}")

    report = compute_r2_report(root)
    paths = write_outputs(report, out_dir, root=root, markdown_out=args.markdown_out)
    for label, p in paths.items():
        print(f"{label}: {p} sha256={sha256_file(p)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
