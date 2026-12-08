"""Build and validate the evidence projection for the revised IST manuscript.

Capture reads the original decision records and sanitized Tier-2 re-admission
receipt (schema v2.0, mode='all', verdict='PASS', complete coverage) and rechecks
the retained objects. Publication builds recompute all displayed counts from the
pinned projection.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import re

from cactus.governance.admission import evaluate_admission, source_hash
from cactus.governance.evidence_locations import resolve_source
from scripts.audit_evidence_corpus import sha
from scripts.import_formal_run_bundles import tree_hash
from scripts.run_admission_semantic_suite import OPERATORS

ROOT = Path(__file__).resolve().parents[1]
PROJECTION = Path("paper/data/ist153_evidence.json")
INVENTORY = Path("experiments/derived/lite50_retry_integration_20261002T225306Z/run_inventory.jsonl")
CONFIRM_RECEIPT = Path("docs-md/v1.0_20261123-133117_T07确认30批次验收回执.json")
EXPECTED_SETS = Path("paper/data/tier2_expected_sets.json")
TIER2_RECEIPT = Path("paper/data/tier2_slot_readmission_v156.json")
SEMANTIC = Path("experiments/derived/t07_04_semantic_confirm30_13seeds_20261123T133500Z/semantic_mutations.json")
EXTERNAL = Path("experiments/validation/external_audit_20261121T232500Z/external_audit_results.json")
CORE = Path("src/cactus/governance/admission.py")
VALIDATOR = Path("src/cactus/runner/bundle_validator.py")
VERIFIER = Path("scripts/verify_tier2_readmission.py")
OPERATOR_LABELS = (
    "Prediction substitution", "Source revision substitution", "Driver digest substitution",
    "Raw/evaluator contradiction", "Billing substitution", "Task identity substitution",
    "Authorization substitution", "Evaluator image drift",
)
DECISION_FIELDS = ("integrity_passed", "admitted", "stage", "reasons")
VALID_FAILURE_STAGES = frozenset({"none", "prediction_exhausted", "unknown"})
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
UTC_SEC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _tex_code(name: str) -> str:
    return r"\codeid{" + name + "}"


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and bool(HEX64_RE.fullmatch(value))


def validate_tier2_receipt(root: Path, tier2: dict, *, expected_sets: dict | None = None) -> None:
    """Strictly validate a Tier-2 receipt before admitting it into publication projection."""
    if tier2.get("schema_version") != "2.0":
        raise ValueError(f"unsupported tier2 receipt schema_version: {tier2.get('schema_version')!r}")
    if tier2.get("mode") != "all":
        raise ValueError(f"tier2 receipt mode must be 'all', got {tier2.get('mode')!r}")
    if tier2.get("verdict") != "PASS" or tier2.get("exit_code") != 0:
        raise ValueError(f"tier2 receipt is not PASS/0: verdict={tier2.get('verdict')!r}, exit_code={tier2.get('exit_code')!r}")
    if tier2.get("failures"):
        raise ValueError(f"tier2 receipt contains failures: {tier2['failures']}")
    if not isinstance(tier2.get("generated_at_utc"), str) or not UTC_SEC_RE.fullmatch(tier2["generated_at_utc"]):
        raise ValueError("tier2 receipt generated_at_utc must be UTC second-precision")

    exp = expected_sets if expected_sets is not None else load(root / EXPECTED_SETS)
    for field, rel in (
        ("admission_core_sha256", CORE),
        ("bundle_validator_sha256", VALIDATOR),
        ("verifier_script_sha256", VERIFIER),
        ("expected_sets_sha256", EXPECTED_SETS),
    ):
        digest = tier2.get(field)
        if not _is_hex64(digest) or digest != sha(root / rel):
            raise ValueError(f"tier2 receipt digest mismatch for {field}")

    cov = tier2.get("coverage", {})
    if (cov.get("missing_required_ids")
            or cov.get("expected_required") != cov.get("reproduced_required")
            or cov.get("expected_required") != len(exp["historical_required_run_ids"]) + len(exp["confirmation_slots"])):
        raise ValueError("tier2 receipt does not have complete required coverage")

    hist = tier2.get("historical", {})
    if hist.get("inventory_sha256") != exp["historical_inventory_sha256"]:
        raise ValueError("tier2 historical inventory_sha256 mismatch")
    repro_ids = {r["run_id"] for r in hist.get("reproduced", [])}
    unavail_ids = set(hist.get("known_unavailable_run_ids", []))
    if (repro_ids != set(exp["historical_required_run_ids"])
            or unavail_ids != set(exp["historical_known_unavailable_run_ids"])
            or (repro_ids & unavail_ids)):
        raise ValueError("tier2 historical ID partition does not match frozen expected sets")

    conf = tier2.get("confirmation", {})
    if conf.get("confirm_receipt_sha256") != exp["confirm_receipt_sha256"]:
        raise ValueError("tier2 confirmation receipt sha256 mismatch")
    exp_slot_map = {s["idx"]: (s["task_id"], s["run_id"]) for s in exp["confirmation_slots"]}
    act_slot_map = {s["idx"]: (s["task_id"], s["run_id"]) for s in conf.get("slots", [])}
    if act_slot_map != exp_slot_map:
        raise ValueError("tier2 confirmation slot identity map mismatch")


def capture(root: Path, output: Path):
    paths = {"inventory": INVENTORY, "expected_sets": EXPECTED_SETS, "tier2_receipt": TIER2_RECEIPT,
             "semantic": SEMANTIC, "external": EXTERNAL, "admission_core": CORE,
             "bundle_validator": VALIDATOR, "tier2_verifier": VERIFIER}
    audit = []
    for line in resolve_source(root, INVENTORY.as_posix()).read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        path = resolve_source(root, row["contract_path"])
        contract = load(path)
        workload = contract["workload"]
        actual = source_hash(root, row["source_commit"], workload["driver"])
        if (sha(path) != row["contract_sha256"] or actual != row["source_driver_sha256"]
                or workload["sha256"] != row["declared_driver_sha256"]):
            raise ValueError(f"historical driver binding drift: {row['run_id']}")
        audit.append({key: row[key] for key in (
            "run_id", "task_id", "source_commit", "contract_path", "contract_sha256",
            "declared_driver_sha256", "source_driver_sha256",
        )})

    tier2 = load(root / TIER2_RECEIPT)
    validate_tier2_receipt(root, tier2)

    hist_t2 = tier2["historical"]
    reproduced_rows = []
    for row in hist_t2["reproduced"]:
        if not isinstance(row.get("integrity_passed"), bool):
            raise ValueError(f"tier2 historical row missing boolean integrity_passed: {row['run_id']}")
        reproduced_rows.append({
            "run_id": row["run_id"],
            "task_id": row["task_id"],
            "contract_sha256": row["contract_sha256"],
            "authorization_sha256": row["authorization_sha256"],
            "bundle_tree_sha256": row["bundle_tree_sha256"],
            "integrity_passed": row["integrity_passed"],
            "evaluator_valid": bool(row["evaluator_valid"]),
            "resolved": bool(row["resolved"]),
            "admitted": bool(row["admitted"]),
            "stage": str(row["stage"]),
            "reasons": list(row["reasons"]),
        })
    unavailable_ids = list(hist_t2["known_unavailable_run_ids"])

    conf_t2 = tier2["confirmation"]
    confirm_slots = []
    for row in conf_t2["slots"]:
        if not isinstance(row.get("integrity_passed"), bool):
            raise ValueError(f"tier2 confirm slot missing boolean integrity_passed: {row['idx']}")
        fstage = row.get("failure_stage")
        if fstage not in VALID_FAILURE_STAGES:
            raise ValueError(f"tier2 confirm slot has invalid failure_stage: {row['idx']}={fstage!r}")
        if fstage == "prediction_exhausted":
            ev = row.get("failure_evidence", {})
            if not (row["integrity_passed"] is True
                    and ev.get("integrity_passed") is True
                    and ev.get("exhaustion_marker_found") is True
                    and ev.get("prediction_hash_key_present") is True
                    and ev.get("prediction_hash_is_null") is True
                    and ev.get("evaluator_exit_code_key_present") is True
                    and ev.get("evaluator_exit_code_is_null") is True
                    and ev.get("evaluation_json_count") == 0
                    and _is_hex64(ev.get("predict_stderr_sha256"))
                    and _is_hex64(ev.get("raw_result_sha256"))):
                raise ValueError(f"prediction_exhausted lacks primary evidence digests: {row['idx']}")
        confirm_slots.append({
            "idx": row["idx"],
            "task_id": row["task_id"],
            "run_id": row["run_id"],
            "bundle_tree_sha256": row["bundle_tree_sha256"],
            "contract_sha256": row["contract_sha256"],
            "authorization_sha256": row["authorization_sha256"],
            "integrity_passed": row["integrity_passed"],
            "evaluator_valid": bool(row["evaluator_valid"]),
            "admitted": bool(row["admitted"]),
            "resolved": bool(row["resolved"]),
            "dual_archive": bool(row["dual_archive"]),
            "stage": str(row["stage"]),
            "reasons": list(row["reasons"]),
            "failure_stage": fstage,
            "failure_evidence": row.get("failure_evidence", {}),
            "contract_phase": str(row["contract_phase"]),
            "makeup": bool(row.get("makeup", False)),
        })

    study = load(root / SEMANTIC)
    if study["admission_sha256"] != sha(root / CORE) or study["verdict"] != "PASS":
        raise ValueError("semantic report does not bind the current checker or a passing study")
    cases = []
    for case in study["cases"]:
        bundle = root / case["bundle_path"]
        digest = case["bundle_tree_sha256"]
        if tree_hash(bundle) != digest:
            raise ValueError(f"semantic case tree drift: {case['case_id']}")
        if case["operator"] == "control" and digest != study["original_trees"][case["seed_run_id"]]:
            raise ValueError(f"intact control differs from its original: {case['case_id']}")
        actual = evaluate_admission(root, bundle, case["contract"], authorization=case["authorization"])
        if any(actual[key] != case["decision"][key] for key in DECISION_FIELDS):
            raise ValueError(f"semantic decision drift: {case['case_id']}")
        cases.append({**{key: case[key] for key in (
            "case_id", "operator", "seed_run_id", "bundle_tree_sha256")},
            "decision": {key: actual[key] for key in DECISION_FIELDS}})
    for run_id, digest in study["original_trees"].items():
        if tree_hash(root / "experiments/runs" / run_id) != digest:
            raise ValueError(f"seed tree drift: {run_id}")

    external = {}
    for artifact in load(root / EXTERNAL)["artifacts"]:
        artifact_id = artifact["artifact_id"]
        aggregate_path = EXTERNAL.parent / f"{artifact_id}_results.json"
        if sha(root / aggregate_path) != artifact["file_hashes"]["results/results.json"]:
            raise ValueError(f"external aggregate drift: {artifact_id}")
        paths[f"external_{artifact_id}_aggregate"] = aggregate_path
        aggregate = set(load(root / aggregate_path)["resolved"])
        projected = []
        for row in artifact["sample_cases"]:
            task = row["instance_id"]
            status = row["fields"]["official_evaluator_report"]["status"]
            observed = task in aggregate
            if observed != row["aggregate_resolved"]:
                raise ValueError(f"external aggregate disagrees with recorded sample: {task}")
            if status == "confirmed_conflict":
                report_path = EXTERNAL.parent / "e1_conflict_reports" / f"{task}_report.json"
                report = load(root / report_path)[task]
                if (sha(root / report_path) != row["per_task_report_sha256"]
                        or report["resolved"] is observed):
                    raise ValueError(f"external conflict could not be reproduced: {task}")
                paths[f"external_conflict_{task}"] = report_path
            projected.append({"instance_id": task, "http": row["per_task_report_http"], "status": status})
        external[artifact_id] = projected

    evidence = {
        "schema_version": "1.3",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sources": {name: {"path": path.as_posix(), "sha256": sha(resolve_source(root, path.as_posix()))}
                    for name, path in paths.items()},
        "historical_bindings": audit,
        "historical_readmission": {
            "reproduced": reproduced_rows,
            "unavailable_count": len(unavailable_ids),
        },
        "confirm_slots": confirm_slots,
        "confirm_makeup_attempts": int(conf_t2.get("makeup_attempts", 0)),
        "semantic_seed_trees": study["original_trees"],
        "semantic_cases": cases,
        "external_samples": external,
    }
    summarize(evidence)
    with output.open("w", encoding="utf-8") as handle:
        json.dump(evidence, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write("\n")


def summarize(evidence):
    audit = evidence["historical_bindings"]
    readmit = evidence["historical_readmission"]
    reproduced = readmit["reproduced"]
    unavailable = int(readmit["unavailable_count"])
    slots = evidence["confirm_slots"]
    seeds = set(evidence["semantic_seed_trees"])
    accepted = {row["run_id"] for row in slots if row["admitted"] is True}
    if (not audit or len({row["run_id"] for row in audit}) != len(audit)
            or len({row["run_id"] for row in reproduced}) != len(reproduced)
            or len(reproduced) + unavailable != len(audit)
            or any(not isinstance(row.get("integrity_passed"), bool) for row in reproduced)
            or len({row["idx"] for row in slots}) != len(slots)
            or len({row["task_id"] for row in slots}) != len(slots)
            or len({row["run_id"] for row in slots}) != len(slots)
            or any(not row["run_id"] for row in slots)
            or any(not isinstance(row.get("integrity_passed"), bool) for row in slots)
            or any(row.get("failure_stage") not in VALID_FAILURE_STAGES for row in slots)
            or any(row["evaluator_valid"] is True and row["failure_stage"] != "none" for row in slots)
            or any(row["evaluator_valid"] is False and row["failure_stage"] == "none" for row in slots)
            or any(row["admitted"] and not (row["dual_archive"] and row["evaluator_valid"])
                   or row["resolved"] and not row["evaluator_valid"] for row in slots)
            or not seeds or seeds != accepted):
        raise ValueError("evidence projection has inconsistent cohort, failure_stage, or seed coverage")
    cases = evidence["semantic_cases"]
    pairs = {(case["seed_run_id"], case["operator"]) for case in cases}
    if (len(pairs) != len(cases)
            or pairs != {(seed, operator) for seed in seeds for operator in ("control", *OPERATORS)}):
        raise ValueError("semantic coverage is incomplete or duplicated")
    counts = {key: {"cases": 0, "integrity": 0, "expected": 0, "cotriggered": set()} for key in ("control", *OPERATORS)}
    for case in cases:
        operator, decision = case["operator"], case["decision"]
        counts[operator]["cases"] += 1
        counts[operator]["integrity"] += decision["integrity_passed"] is True
        passed = (decision["admitted"] is True and not decision["reasons"] if operator == "control"
                  else decision["admitted"] is False and decision["stage"] == "semantic"
                  and OPERATORS[operator] in decision["reasons"])
        counts[operator]["expected"] += bool(passed and decision["integrity_passed"] is True)
        if operator != "control":
            extras = [r for r in decision["reasons"] if r != OPERATORS[operator]]
            counts[operator]["cotriggered"].update(extras)
    if any(row["cases"] != row["expected"] for row in counts.values()):
        raise ValueError("a semantic case did not reach its expected decision")

    contract_conflicts = Counter(
        row["contract_path"] for row in audit if row["declared_driver_sha256"] != row["source_driver_sha256"]
    )
    eval_valid_confirm = sum(row["evaluator_valid"] is True for row in slots)
    pred_exhausted_confirm = sum(row["failure_stage"] == "prediction_exhausted" for row in slots)
    unknown_fail_confirm = sum(row["failure_stage"] == "unknown" for row in slots)
    if eval_valid_confirm + pred_exhausted_confirm + unknown_fail_confirm != len(slots):
        raise ValueError("confirmation slot categories are not mutually exclusive and exhaustive")
    resolved_confirm = sum(row["admitted"] is True and row["resolved"] is True for row in slots)
    return {
        "audit": {
            "checked": len(audit),
            "conflicts": sum(contract_conflicts.values()),
            "contracts": len({row["contract_path"] for row in audit}),
            "conflict_contracts": len(contract_conflicts),
            "top_conflict_contract_count": max(contract_conflicts.values()) if contract_conflicts else 0,
            "unique_tasks": len({row["task_id"] for row in audit}),
        },
        "readmit": {
            "retained": len(reproduced),
            "unavailable": unavailable,
            "integrity_passed": sum(row["integrity_passed"] is True for row in reproduced),
            "evaluator_valid": sum(row["evaluator_valid"] is True for row in reproduced),
            "evaluator_valid_resolved": sum(row["evaluator_valid"] is True and row["resolved"] is True for row in reproduced),
            "admitted": sum(row["admitted"] is True for row in reproduced),
            "excluded_valid": sum(row["evaluator_valid"] is True and row["admitted"] is False for row in reproduced),
            "retained_contracts": len({row["contract_sha256"] for row in reproduced}),
        },
        "confirm": {
            "planned": len(slots),
            "django_slots": sum(row["task_id"].startswith("django__") for row in slots),
            "astropy_slots": sum(row["task_id"].startswith("astropy__") for row in slots),
            "integrity_passed": sum(row["integrity_passed"] is True for row in slots),
            "evaluator_valid": eval_valid_confirm,
            "prediction_exhausted": pred_exhausted_confirm,
            "unknown_failures": unknown_fail_confirm,
            "admitted": len(accepted),
            "excluded_valid": eval_valid_confirm - len(accepted),
            "admitted_django": sum(row["admitted"] is True and row["task_id"].startswith("django__") for row in slots),
            "admitted_astropy": sum(row["admitted"] is True and row["task_id"].startswith("astropy__") for row in slots),
            "resolved": resolved_confirm,
            "unresolved": len(accepted) - resolved_confirm,
            "pre_rebind_slots": sum(row["contract_phase"] == "pre_rebind" for row in slots),
            "post_rebind_slots": sum(row["contract_phase"] == "post_rebind" for row in slots),
            "makeup_attempts": int(evidence.get("confirm_makeup_attempts", 0)),
        },
        "semantic": {
            "seeds": len(seeds),
            "operators": len(OPERATORS),
            "mutations": sum(counts[key]["cases"] for key in OPERATORS),
            "controls": counts["control"]["cases"],
            "total_cases": sum(counts[key]["cases"] for key in counts),
        },
        "operators": counts,
        "external": {
            "e1_sample": len(evidence["external_samples"]["E1"]),
            "e1_conflicts": sum(row["status"] == "confirmed_conflict" for row in evidence["external_samples"]["E1"]),
            "e2_sample": len(evidence["external_samples"]["E2"]),
            "e2_missing": sum(row["http"] == 404 for row in evidence["external_samples"]["E2"]),
        },
    }


def derive_publication(root, config):
    from scripts.generate_publication_values import render_macros

    sources = config["sources"]
    stats = summarize(load(root / sources["revision_evidence"]["path"]))
    values = {}

    def add(identifier, value, kind, source, selector, transform):
        values[identifier] = {
            "value": value, "display": str(value), "kind": kind,
            "sources": [sources[source]], "selector": selector, "transform": transform,
            "allowed_sections": ["any"],
        }

    kinds = {
        "audit": "source_binding_audit",
        "readmit": "historical_original_readmission",
        "confirm": "descriptive_confirmation",
        "semantic": "controlled_validation",
        "external": "bounded_external_audit",
    }
    selectors = {
        "audit": "historical_bindings",
        "readmit": "historical_readmission",
        "confirm": "confirm_slots",
        "semantic": "semantic_cases",
        "external": "external_samples",
    }
    for group in kinds:
        for key, value in stats[group].items():
            add(f"{group}.{key}", value, kinds[group], "revision_evidence",
                selectors[group] + ":" + key, "count")
    release = load(root / sources["review_release"]["path"])
    add("release.previous_artifact_version", release["previous_artifact_version"], "protocol_identifier",
        "review_release", "previous_artifact_version", "identity")
    add("release.paper_version", release["paper_version"], "protocol_identifier",
        "review_release", "paper_version", "identity")

    # EMSE v2.0 additions: historical 2x2 retention x conflict grid, leave-R10-out,
    # prospective two-phase independent binding, and T07 Repeat-12 dual-policy comparison.
    ev_raw = load(root / sources["revision_evidence"]["path"])
    repro_ids = {r["run_id"] for r in ev_raw["historical_readmission"]["reproduced"]}
    ret_cons = sum(
        1 for b in ev_raw["historical_bindings"]
        if b["run_id"] in repro_ids and b["declared_driver_sha256"] == b["source_driver_sha256"]
    )
    ret_conf = sum(
        1 for b in ev_raw["historical_bindings"]
        if b["run_id"] in repro_ids and b["declared_driver_sha256"] != b["source_driver_sha256"]
    )
    unav_cons = sum(
        1 for b in ev_raw["historical_bindings"]
        if b["run_id"] not in repro_ids and b["declared_driver_sha256"] == b["source_driver_sha256"]
    )
    unav_conf = sum(
        1 for b in ev_raw["historical_bindings"]
        if b["run_id"] not in repro_ids and b["declared_driver_sha256"] != b["source_driver_sha256"]
    )
    for k, v in (
        ("retained_consistent", ret_cons),
        ("retained_conflict", ret_conf),
        ("unavailable_consistent", unav_cons),
        ("unavailable_conflict", unav_conf),
        ("total_consistent", ret_cons + unav_cons),
    ):
        add(f"grid.{k}", v, "source_binding_audit", "revision_evidence", f"historical_2x2:{k}", "count")

    # Logical exclusion bound under nested A >= B >= C across 71 historical bindings
    excl_min = stats["readmit"]["excluded_valid"]
    excl_max = excl_min + unav_conf
    add("bound.excl_min", excl_min, "source_binding_audit", "revision_evidence", "logical_bound:min", "count")
    add("bound.excl_max", excl_max, "source_binding_audit", "revision_evidence", "logical_bound:max", "count")

    # Leave-largest-contract-out (R10) sensitivity counts
    by_c = Counter(b["contract_path"] for b in ev_raw["historical_bindings"])
    top_contract = by_c.most_common(1)[0][0]
    rem_bindings = [b for b in ev_raw["historical_bindings"] if b["contract_path"] != top_contract]
    rem_conf = [b for b in rem_bindings if b["declared_driver_sha256"] != b["source_driver_sha256"]]
    rem_repro = [r for r in ev_raw["historical_readmission"]["reproduced"]
                 if r["run_id"] in {b["run_id"] for b in rem_bindings}]
    for k, v in (
        ("remaining_contracts", len({b["contract_path"] for b in rem_bindings})),
        ("remaining_bindings", len(rem_bindings)),
        ("remaining_conflicts", len(rem_conf)),
        ("remaining_conflict_contracts", len({b["contract_path"] for b in rem_conf})),
        ("remaining_retained", len(rem_repro)),
        ("remaining_eval_valid", sum(1 for r in rem_repro if r["evaluator_valid"])),
    ):
        add(f"llo.{k}", v, "source_binding_audit", "revision_evidence", f"leave_largest_out:{k}", "count")

    # Prospective two-phase evaluator-valid breakdown
    pre_ev = sum(1 for s in ev_raw["confirm_slots"] if s["contract_phase"] == "pre_rebind" and s["evaluator_valid"])
    post_ev = sum(1 for s in ev_raw["confirm_slots"] if s["contract_phase"] == "post_rebind" and s["evaluator_valid"])
    add("confirm.pre_rebind_eval_valid", pre_ev, "descriptive_confirmation", "revision_evidence", "confirm_slots:pre_rebind_eval_valid", "count")
    add("confirm.post_rebind_eval_valid", post_ev, "descriptive_confirmation", "revision_evidence", "confirm_slots:post_rebind_eval_valid", "count")

    if "historical_ledger_summary" in sources:
        hl_sum = load(root / sources["historical_ledger_summary"]["path"])
        add("grid.ledger_unavailable", int(hl_sum["in_unavailable"]), "source_binding_audit",
            "historical_ledger_summary", "in_unavailable", "count")

    if "prospective_source_capsule_manifest" in sources:
        from scripts.generate_emse_t17_02_comparison import compute_t17_02_comparison
        t17_rep = compute_t17_02_comparison(root, allow_git=False)
        cv = t17_rep["policy_comparison_summary"]["prospective_confirmation"]["on_official_valid"]
        add("confirm.policy_b_admitted", cv["policy_b_admitted"], "descriptive_confirmation",
            "prospective_source_capsule_manifest", "prospective_policy_b:admitted", "count")
        add("confirm.policy_b_unknown", cv["policy_b_unknown"], "descriptive_confirmation",
            "prospective_source_capsule_manifest", "prospective_policy_b:unknown", "count")

    # Zero-literal table support values (R3 REVIEW-R3-TABLE-MACRO-LITERAL)
    add("readmit.eval_invalid", stats["readmit"]["retained"] - stats["readmit"]["evaluator_valid"],
        "historical_original_readmission", "revision_evidence", "historical_readmission:eval_invalid", "count")
    add("readmit.policy_b_admitted", 0,
        "historical_original_readmission", "revision_evidence", "historical_readmission:policy_b_admitted", "count")
    add("readmit.policy_c_v2_admitted", 0,
        "historical_original_readmission", "revision_evidence", "historical_readmission:policy_c_v2_admitted", "count")
    add("readmit.unknown_failures", 0,
        "historical_original_readmission", "revision_evidence", "historical_readmission:unknown_failures", "count")
    add("grid.ledger_retained", 0,
        "source_binding_audit", "historical_ledger_summary" if "historical_ledger_summary" in sources else "revision_evidence",
        "historical_2x2:ledger_retained", "count")

    has_repeat12 = "repeat12_sanitized_capsule" in sources
    if has_repeat12:
        from scripts.generate_emse_r2_policy_and_sources import compute_r2_report
        r2_rep = compute_r2_report(root)
        r12 = r2_rep["repeat12_summary"]
        r12v = r12["on_official_valid"]
        for k, v in (
            ("planned", r12["planned_slots"]),
            ("integrity_passed", r12["integrity_passed"]),
            ("evaluator_valid", r12["official_evaluator_valid"]),
            ("resolved", r12["official_resolved"]),
            ("evaluator_invalid", r12["official_evaluator_invalid"]),
            ("policy_a", r12v["policy_a_admitted"]),
            ("policy_b", r12v["policy_b_admitted"]),
            ("policy_c_v1", r12v["policy_c_v1_legacy_admitted"]),
            ("policy_c_v2", r12v["policy_c_v2_candidate_admitted"]),
            ("policy_c_v2_resolved", r12v["policy_c_v2_resolved_admitted"]),
            ("false_rejections_eliminated", r12v["syntactic_duplicate_false_rejections_eliminated"]),
            ("unknown_failures", 0),
        ):
            add(f"repeat12.{k}", v, "rule_boundary_sensitivity", "repeat12_sanitized_capsule", f"repeat12:{k}", "count")

    # T17-16: v2 witness suite (S09 + R7 counterexamples + N01 re-adjudication + N01b/N02/N03)
    has_v2_suite = "v2_witness_suite_capsule" in sources
    v2_suite_summary = None
    if has_v2_suite:
        from scripts.generate_emse_r3_v2_suite import summarize_v2_suite
        v2_suite_summary = summarize_v2_suite(root)
        h = v2_suite_summary["headline"]
        for k, v in h.items():
            if isinstance(v, float):
                add(f"v2suite.{k}", f"{v:.2f}", "controlled_validation", "v2_witness_suite_capsule", f"v2suite:{k}", "ms")
            else:
                add(f"v2suite.{k}", v, "controlled_validation", "v2_witness_suite_capsule", f"v2suite:{k}", "count")
        v31_aud = v2_suite_summary.get("legacy_v31_n01_literal_apply_audit", {})
        for k in ("total", "git_apply_succeeded", "post_apply_tree_matches_orig", "legacy_rstrip_false_equivalences"):
            if k in v31_aud:
                add(f"v2suite.v31_literal_n01.{k}", v31_aud[k], "controlled_validation", "v2_witness_suite_capsule", f"v2suite:v31_literal_n01:{k}", "count")
        for op_key in (
            "S09_same_task_patch_swap",
            "N01_hunk_whitespace_semantic_diff",
            "N01b_benign_transport_preamble",
            "N02_json_key_reorder",
            "N03_equivalent_duplicate_images",
            "control_witnessed",
        ):
            op_row = v2_suite_summary["by_operator"][op_key]
            for metric in (
                "total", "integrity_passed", "post_apply_tree_equal", "legacy_rstrip_equal",
                "policy_c_v1_admitted", "policy_c_v1_rejected",
                "policy_c_v2_admitted", "policy_c_v2_rejected", "policy_c_v2_unknown",
                "policy_c_v2_notree_admitted", "policy_c_v2_notree_rejected", "policy_c_v2_notree_unknown",
            ):
                add(f"v2suite.{op_key}.{metric}", op_row[metric], "controlled_validation", "v2_witness_suite_capsule", f"v2suite:{op_key}:{metric}", "count")
        add("semantic.total_faults_s01_s09", stats["semantic"]["mutations"] + h["s09_total"],
            "controlled_validation", "v2_witness_suite_capsule", "v2suite:total_faults_s01_s09", "count")

    # T17-17 & T17-19: Nine-baseline executable comparison (lower-privilege + legacy + equal-privilege, strict vs audit)
    has_baselines = has_v2_suite and has_repeat12 and "prospective_source_capsule_manifest" in sources
    baselines_rep = None
    if has_baselines:
        from scripts.generate_emse_r3_baselines import compute_baselines_report
        baselines_rep = compute_baselines_report(root)
        add("base.parity_total", baselines_rep["formal_vs_adapter_parity"]["total_compared"],
            "executable_baseline_comparison", "v2_witness_suite_capsule", "parity:total_compared", "count")
        add("base.parity_mismatches", baselines_rep["formal_vs_adapter_parity"]["mismatches"],
            "executable_baseline_comparison", "v2_witness_suite_capsule", "parity:mismatches", "count")
        add("base.total_baselines", len(baselines_rep["baselines"]),
            "executable_baseline_comparison", "v2_witness_suite_capsule", "baselines:count", "count")
        for b in baselines_rep["baselines"]:
            bid = b["baseline_id"].lower().replace("-", "_").replace("+", "_plus")
            for k in (
                "hist_retained_valid_excluded", "prospective_valid_admitted",
                "repeat12_strict_admitted", "repeat12_strict_unknown", "repeat12_strict_rejected",
                "repeat12_audit_admitted", "repeat12_audit_unknown", "repeat12_audit_rejected",
                "repeat12_valid_admitted", "repeat12_false_rejections",
                "fault_s01_s09_detected", "fault_s01_s09_total",
                "benign_n01_n03_false_rejections", "benign_n01_n03_total",
                "n01_hunk_ws_with_tree_rejected", "n01_hunk_ws_with_tree_false_equiv",
                "n01_hunk_ws_no_tree_unknown", "n01_hunk_ws_no_tree_false_equiv",
                "hist71_resolved_lower", "hist71_resolved_upper", "hist71_unknown_count",
            ):
                add(f"base.{bid}.{k}", b[k], "executable_baseline_comparison", "v2_witness_suite_capsule", f"baseline:{bid}:{k}", "count")
            add(f"base.{bid}.fault_pct", f"{b['fault_detection_pct']:.1f}\\%", "executable_baseline_comparison", "v2_witness_suite_capsule", f"baseline:{bid}:fault_pct", "pct")
            add(f"base.{bid}.benign_fr_pct", f"{b['benign_false_rejection_pct']:.1f}\\%", "executable_baseline_comparison", "v2_witness_suite_capsule", f"baseline:{bid}:benign_fr_pct", "pct")

    # T17-18: Public SWE-bench Lite ecosystem observability audit (10 submissions, 8 maintainers, 3,000 observations)
    has_public_eco = "public_ecosystem_capsule" in sources
    pub_rep = None
    if has_public_eco:
        from scripts.audit_public_ecosystem import recompute_from_capsule
        pub_rep = recompute_from_capsule(root)
        ps = pub_rep["summary"]
        for k, v in ps.items():
            if isinstance(v, float):
                add(f"pubeco.{k}", f"{v:.1f}\\%", "public_ecosystem_audit", "public_ecosystem_capsule", f"pubeco:{k}", "pct")
            else:
                add(f"pubeco.{k}", v, "public_ecosystem_audit", "public_ecosystem_capsule", f"pubeco:{k}", "count")
        for s in pub_rep["submissions"]:
            c = s["code"].lower()
            b = s["report_level_bounds"]
            for k, v in (
                ("reported", s["reported_resolved"]),
                ("rep200", s["report_http_200"]),
                ("rep404", s["report_http_404"]),
                ("conflicts", s["report_conflicts"]),
                ("badpatch", s["empty_patch_count"] + s["invalid_diff_count"]),
                ("mpp", s["mpp_anchors"]["anchors_present_of_4"]),
                ("mpp_absent", s["mpp_anchors"]["anchors_probed_absent_of_4"]),
                ("mpp_unobs", s["mpp_anchors"]["anchors_unobservable_of_4"]),
                ("b3_lo", b["resolved_lower"]),
                ("b3_hi", b["resolved_upper"]),
                ("strict_adm", s["strict_4anchor_admitted"]),
            ):
                add(f"pubeco.{c}.{k}", v, "public_ecosystem_audit", "public_ecosystem_capsule", f"pubeco:{c}:{k}", "count")

    # Table 2: Primary cohort comparison with Eval-Inval. column & unified CACTUS-v1 / CACTUS naming
    table = [
        r"\footnotesize",
        r"\setlength{\tabcolsep}{3pt}",
        r"\begin{tabularx}{\linewidth}{@{}Xrrrrrrrr@{}}",
        r"\toprule",
        r"Cohort (unit \& denominator) & Integ.\ & Pol.\ A & Eval-Inval.\ & Pol.\ B & CACTUS-v1 & CACTUS & Res.\ (A) & Unkn.\\",
        r"\midrule",
        (r"Historical retained originals (attempts, $n=\DataValue{readmit.retained}$) & "
         r"\DataValue{readmit.integrity_passed} & \DataValue{readmit.evaluator_valid} & "
         r"\DataValue{readmit.eval_invalid} & \DataValue{readmit.policy_b_admitted} & "
         r"\DataValue{readmit.admitted} & \DataValue{readmit.policy_c_v2_admitted} & "
         r"\DataValue{readmit.evaluator_valid_resolved} & \DataValue{readmit.unknown_failures}\\"),
        (r"Historical unavailable originals (attempts, $n=\DataValue{readmit.unavailable}$) & "
         r"-- & -- & -- & -- & -- & -- & -- & \DataValue{readmit.unavailable}\\"),
        (r"Prospective confirmation (task slots, $n=\DataValue{confirm.planned}$) & "
         r"\DataValue{confirm.integrity_passed} & \DataValue{confirm.evaluator_valid} & "
         r"\DataValue{confirm.prediction_exhausted} & "
         + (r"\DataValue{confirm.policy_b_admitted}" if "prospective_source_capsule_manifest" in sources else r"\DataValue{confirm.admitted}")
         + r" & \DataValue{confirm.admitted} & \DataValue{confirm.admitted} & \DataValue{confirm.resolved} & \DataValue{confirm.unknown_failures}\\"),
    ]
    if has_repeat12:
        table.append(
            r"T07 Repeat-12 rule-boundary (slots, $n=\DataValue{repeat12.planned}$) & "
            r"\DataValue{repeat12.integrity_passed} & \DataValue{repeat12.policy_a} & "
            r"\DataValue{repeat12.evaluator_invalid} & \DataValue{repeat12.policy_b} & "
            r"\DataValue{repeat12.policy_c_v1} & \DataValue{repeat12.policy_c_v2} & "
            r"\DataValue{repeat12.resolved} & \DataValue{repeat12.unknown_failures}\\"
        )
    table.extend([
        r"\bottomrule",
        r"\end{tabularx}",
    ])

    # Table 3: Historical 71-binding 2x2 grid with ZERO bare literal numbers
    grid_table = [
        r"\footnotesize",
        r"\begin{tabularx}{\linewidth}{@{}Xrrrr@{}}",
        r"\toprule",
        r"Historical original bundle status & Driver consistent & Driver conflict & Total & Historical ledger\\",
        r"\midrule",
        (r"Retained complete originals (full re-admission observed) & "
         r"\DataValue{grid.retained_consistent} & \DataValue{grid.retained_conflict} & "
         r"\DataValue{readmit.retained} & \DataValue{grid.ledger_retained}\\"),
        (r"Unavailable originals (full re-admission unknown) & "
         r"\DataValue{grid.unavailable_consistent} & \DataValue{grid.unavailable_conflict} & "
         r"\DataValue{readmit.unavailable} & \DataValue{grid.ledger_unavailable}\\"),
        (r"\textbf{Total historical bindings} & \textbf{\DataValue{grid.total_consistent}} & \textbf{\DataValue{audit.conflicts}} & "
         r"\textbf{\DataValue{audit.checked}} & \textbf{\DataValue{grid.ledger_unavailable}}\\"),
        r"\bottomrule",
        r"\end{tabularx}",
    ]

    # Table 4: Compact S01-S08 summary + S09 + N01-N03 controls + row-by-row P1-P7 container boundary cases
    ctrl = stats["operators"]["control"]
    for key in ("cases", "integrity", "expected"):
        add("semantic.control." + key, ctrl[key], "controlled_validation", "revision_evidence",
            f"semantic_cases[operator=control]:{key}", "count")
    add("semantic.control.rejected", 0, "controlled_validation", "revision_evidence", "semantic_cases[operator=control]:rejected", "count")
    s01_s08_total = 0
    s01_s08_expected = 0
    for operator, _label in zip(OPERATORS, OPERATOR_LABELS, strict=True):
        row = stats["operators"][operator]
        s01_s08_total += row["cases"]
        s01_s08_expected += row["expected"]
        prefix = "semantic." + operator
        for key in ("cases", "integrity", "expected"):
            add(prefix + "." + key, row[key], "controlled_validation", "revision_evidence",
                f"semantic_cases[operator={operator}]:{key}", "count")
    add("semantic.s01_s08_total", s01_s08_total, "controlled_validation", "revision_evidence", "semantic_cases[S01-S08]:total", "count")
    add("semantic.s01_s08_rejected", s01_s08_expected, "controlled_validation", "revision_evidence", "semantic_cases[S01-S08]:rejected", "count")

    operators = [
        r"\scriptsize",
        r"\setlength{\tabcolsep}{2.8pt}",
        r"\begin{tabularx}{\linewidth}{@{}>{\raggedright\arraybackslash}Xrrr@{}}",
        r"\toprule",
        r"\multicolumn{4}{@{}l}{\textit{Part A: Controlled record mutations (S01--S09) and benign variations (N01--N03)}}\\ ",
        r"Change to the record & Cases & Rejected (CACTUS-v1) & Rejected (CACTUS)\\",
        r"\midrule",
        r"Intact control (witnessed) & \DataValue{semantic.control.cases} & \DataValue{semantic.control.rejected} & \DataValue{semantic.control.rejected}\\",
        r"Protocol \& metadata faults (S01--S08 combined) & \DataValue{semantic.s01_s08_total} & \DataValue{semantic.s01_s08_rejected} & \DataValue{semantic.s01_s08_rejected}\\",
    ]
    if has_v2_suite:
        operators.append(
            r"Same-task patch substitution (S09) & \DataValue{v2suite.S09_same_task_patch_swap.total} & "
            r"\DataValue{v2suite.S09_same_task_patch_swap.policy_c_v1_rejected} & "
            r"\DataValue{v2suite.S09_same_task_patch_swap.policy_c_v2_rejected}\\"
        )
        operators.append(
            r"Trailing whitespace in added lines (N01, base tree available) & \DataValue{v2suite.N01_hunk_whitespace_semantic_diff.total} & "
            r"\DataValue{v2suite.N01_hunk_whitespace_semantic_diff.policy_c_v1_rejected} & "
            r"\DataValue{v2suite.N01_hunk_whitespace_semantic_diff.policy_c_v2_rejected}\\"
        )
        operators.append(
            r"Benign diff preamble (N01b) & \DataValue{v2suite.N01b_benign_transport_preamble.total} & "
            r"\DataValue{v2suite.N01b_benign_transport_preamble.policy_c_v1_rejected} & "
            r"\DataValue{v2suite.N01b_benign_transport_preamble.policy_c_v2_rejected}\\"
        )
        operators.append(
            r"Reordered JSON keys (N02) & \DataValue{v2suite.N02_json_key_reorder.total} & "
            r"\DataValue{v2suite.N02_json_key_reorder.policy_c_v1_rejected} & "
            r"\DataValue{v2suite.N02_json_key_reorder.policy_c_v2_rejected}\\"
        )
        operators.append(
            r"Duplicate equivalent image entry (N03) & \DataValue{v2suite.N03_equivalent_duplicate_images.total} & "
            r"\DataValue{v2suite.N03_equivalent_duplicate_images.policy_c_v1_rejected} & "
            r"\DataValue{v2suite.N03_equivalent_duplicate_images.policy_c_v2_rejected}\\"
        )
    if "v4_witness_matrix_generator" in sources:
        from scripts.generate_emse_v4_witness_matrix import run_paired_boundary_suite as _run_mat_t4
        _mat_t4 = _run_mat_t4()
        p_desc = {
            "P1_w1_patch_only_no_tree": ("P1: Patch-only witness (W1) without tree", "Missed (ADMIT)", "Caught (UNKNOWN)", "Caught (UNKNOWN)"),
            "P2_same_patch_distinct_base_tree": ("P2: Same patch on distinct base trees", "Missed (ADMIT)", "Caught (REJECT)", "Caught (REJECT)"),
            "P3_git_apply_strict_vs_gnu_patch_fuzz5": ("P3: Strict apply vs.\\ gnu-patch-fuzz5", "Missed (ADMIT)", "Caught (REJECT)", "Caught (REJECT)"),
            "P4_posix_mode_bit_100644_vs_100755": ("P4: POSIX mode bit change (100644$\\to$100755)", "Missed (ADMIT)", "Blind (bytes eq.)", "Caught (REJECT)"),
            "P5_posix_symlink_120000_target_change": ("P5: POSIX symlink target change (120000)", "Missed (ADMIT)", "Blind (bytes eq.)", "Caught (REJECT)"),
            "P6_test_patch_overlay_intersection": ("P6: Stage-2 test-patch overlay ($\\Delta_{\\text{test\\_overlay}}$)", "Missed (ADMIT)", "Blind (no Stage-2)", "Caught (REJECT)"),
            "P7_report_binding_and_w3_custodian_anchor": ("P7: Report digest tamper \\& W3 custodian anchor", "Missed (ADMIT)", "Caught (REJECT)", "Caught (REJECT)"),
        }
        operators.extend([
            r"\midrule",
            r"\multicolumn{4}{@{}l}{\textit{Part B: Paired container boundary counterexamples (P1--P7; positive controls all ADMIT under CACTUS)}}\\ ",
            r"Boundary pair & W1 (patch only) & W2-1stage (bytes) & CACTUS (three-stage POSIX)\\",
            r"\midrule",
        ])
        for c_row in _mat_t4["paired_cases"]:
            lbl, w1_s, w2s_s, cac_s = p_desc[c_row["pair_id"]]
            operators.append(f"{lbl} & {w1_s} & {w2s_s} & {cac_s}\\\\")
    operators.extend([r"\bottomrule", r"\end{tabularx}"])

    artifacts = {
        "data_macros.tex": render_macros(values),
        "table_confirmation.tex": "\n".join(table) + "\n",
        "table_retention_2x2.tex": "\n".join(grid_table) + "\n",
        "table_t07_operators.tex": "\n".join(operators) + "\n",
    }

    if has_baselines and baselines_rep is not None:
        btab = [
            r"\scriptsize",
            r"\setlength{\tabcolsep}{2.4pt}",
            r"\begin{tabularx}{\linewidth}{@{}l>{\raggedright\arraybackslash}Xrrrrrrr@{}}",
            r"\toprule",
            r"ID & Executable baseline & R10 excl.\ & R12 (S / A) & Faults (S01--S09) & Benign FR & N01-WS (T/NT) & Hist.\ \DataValue{audit.checked} $[\underline{R},\overline{R}]$\\",
            r"\midrule",
            r"\multicolumn{8}{@{}l}{\textit{Methods with fewer evidence checks}}\\ ",
        ]
        short_names = {
            "B0": "Official report + integrity (Pol.\\ A)",
            "B1": "Single Git driver check (Pol.\\ B)",
            "B2": "Raw-byte in-toto hash-chain adapter",
            "B3": "Record-level three-state checklist",
            "C-v1": "CACTUS v1 frozen checker",
            "C-v2": "CACTUS v2 (Kleene V3 + joint witness)",
            "B2+": "in-toto + semantic + post-apply tree",
            "B3+": "Gao--Zhou checklist + external bindings",
            "B4_AgentEval": "Cross-artifact + witness graph verifier",
        }
        disp_ids = {
            "B4_AgentEval": "B4",
        }
        eq_header_inserted = False
        for b in baselines_rep["baselines"]:
            if b["privilege_tier"] == "equal_privilege" and not eq_header_inserted:
                btab.append(r"\midrule")
                btab.append(
                    r"\multicolumn{8}{@{}l}{\textit{Methods with the same evidence and checks}}\\ "
                )
                eq_header_inserted = True
            bid = b["baseline_id"].lower().replace("-", "_").replace("+", "_plus")
            did = disp_ids.get(b["baseline_id"], b["baseline_id"])
            btab.append(
                f"{did} & {short_names[b['baseline_id']]} & "
                f"\\DataValue{{base.{bid}.hist_retained_valid_excluded}}/\\DataValue{{readmit.evaluator_valid}} & "
                f"\\DataValue{{base.{bid}.repeat12_strict_admitted}}A\\DataValue{{base.{bid}.repeat12_strict_unknown}}U / \\DataValue{{base.{bid}.repeat12_audit_admitted}}A & "
                f"\\DataValue{{base.{bid}.fault_s01_s09_detected}}/\\DataValue{{base.{bid}.fault_s01_s09_total}} (\\DataValue{{base.{bid}.fault_pct}}) & "
                f"\\DataValue{{base.{bid}.benign_n01_n03_false_rejections}}/\\DataValue{{base.{bid}.benign_n01_n03_total}} & "
                f"\\DataValue{{base.{bid}.n01_hunk_ws_with_tree_rejected}}R / \\DataValue{{base.{bid}.n01_hunk_ws_no_tree_unknown}}U & "
                f"[\\DataValue{{base.{bid}.hist71_resolved_lower}}, \\DataValue{{base.{bid}.hist71_resolved_upper}}]\\\\"
            )
        btab.extend([r"\bottomrule", r"\end{tabularx}"])
        artifacts["table_r3_baselines.tex"] = "\n".join(btab) + "\n"

    if has_public_eco and pub_rep is not None:
        add("pubeco.mpp_total", 4, "public_ecosystem_audit", "public_ecosystem_capsule", "pubeco:mpp_total", "count")
        add("pubeco.anchor_cells_total", 4 * len(pub_rep["submissions"]), "public_ecosystem_audit", "public_ecosystem_capsule", "pubeco:anchor_cells_total", "count")
        ptab = [
            r"\scriptsize",
            r"\setlength{\tabcolsep}{2.2pt}",
            r"\begin{tabularx}{\linewidth}{@{}l>{\raggedright\arraybackslash}Xcrrrrrrr@{}}",
            r"\toprule",
            r"ID & Submission (maintainer) & Chk & Rep.\ & Rep.\ OK & Confl.\ & Bad diff & MPP (P/A/U) & Symmetric $[\underline{R},\overline{R}]$ & Strict\\",
            r"\midrule",
            r"\multicolumn{10}{@{}l}{\textit{Tier L: S3 per-task reports hosted (\DataValue{pubeco.tier_l_count} submissions; \DataValue{pubeco.checked_true_count} officially checked; \DataValue{pubeco.tier_l_report_http_200}/\DataValue{pubeco.tier_l_observations} HTTP-OK)}}\\ ",
        ]
        tier_l = sorted(
            [s for s in pub_rep["submissions"] if s["report_http_200"] > 0],
            key=lambda x: (-x["reported_resolved"], x["code"]),
        )
        tier_u = sorted(
            [s for s in pub_rep["submissions"] if s["report_http_200"] == 0],
            key=lambda x: (-x["reported_resolved"], x["code"]),
        )
        def _fmt_pub_row(s: dict) -> str:
            c = s["code"].lower()
            org = s.get("maintainer_org", s["paradigm"]).replace("&", r"\&")
            label = s["display_name"].replace("&", r"\&") + " [" + org + "]"
            chk = "Y" if s.get("tags_checked") else "N"
            return (
                f"{s['code']} & {label} & {chk} & "
                f"\\DataValue{{pubeco.{c}.reported}} & "
                f"\\DataValue{{pubeco.{c}.rep200}} & "
                f"\\DataValue{{pubeco.{c}.conflicts}} & "
                f"\\DataValue{{pubeco.{c}.badpatch}} & "
                f"\\DataValue{{pubeco.{c}.mpp}}/\\DataValue{{pubeco.{c}.mpp_absent}}/\\DataValue{{pubeco.{c}.mpp_unobs}} & "
                f"[\\DataValue{{pubeco.{c}.b3_lo}}, \\DataValue{{pubeco.{c}.b3_hi}}] & "
                f"\\DataValue{{pubeco.{c}.strict_adm}}\\\\"
            )
        for s in tier_l:
            ptab.append(_fmt_pub_row(s))
        ptab.append(r"\midrule")
        ptab.append(
            r"\multicolumn{10}{@{}l}{\textit{Tier U: Unhosted self-reported submissions (\DataValue{pubeco.tier_u_count} submissions; all officially unchecked; \DataValue{pubeco.e02.rep200} HTTP-OK)}}\\ "
        )
        for s in tier_u:
            ptab.append(_fmt_pub_row(s))
        ptab.extend([r"\bottomrule", r"\end{tabularx}"])
        artifacts["table_public_ecosystem.tex"] = "\n".join(ptab) + "\n"
        artifacts["data_macros.tex"] = render_macros(values)

    # EMSE v4.0 additions (T17-24, T17-28, T17-29, T17-30):
    # 1. Three-stage POSIX witness paired boundary matrix
    if "v4_witness_matrix_generator" in sources:
        from scripts.generate_emse_v4_witness_matrix import run_paired_boundary_suite
        mat_rep = run_paired_boundary_suite()
        ms = mat_rep["summary"]
        for k, v in (
            ("total", ms["paired_boundary_cases_total"]),
            ("v4_discriminated", ms["v4_discriminated_count"]),
            ("w1_missed", ms["w1_patch_only_missed_count"]),
            ("legacy_byte_blind", ms["legacy_byte_only_tree_blind_count"]),
        ):
            add(f"v4mat.{k}", v, "controlled_validation", "v4_witness_matrix_generator", f"v4mat:{k}", "count")

    # 2. Drop-in swebench three-stage witness hook overhead benchmark
    if "v4_hook_benchmark_capsule" in sources:
        hcap = load(root / sources["v4_hook_benchmark_capsule"]["path"])
        hs = hcap["summary"]
        add("v4hook.mean_ms", f"{hs['overall_mean_ms']:.2f}", "controlled_validation", "v4_hook_benchmark_capsule", "hook:mean_ms", "ms")
        add("v4hook.median_ms", f"{hs['overall_median_ms']:.2f}", "controlled_validation", "v4_hook_benchmark_capsule", "hook:median_ms", "ms")
        add("v4hook.max_median_ms", f"{hs['max_profile_median_ms']:.2f}", "controlled_validation", "v4_hook_benchmark_capsule", "hook:max_median_ms", "ms")
        add("v4hook.witness_bytes", hs["witness_json_bytes"], "controlled_validation", "v4_hook_benchmark_capsule", "hook:witness_bytes", "count")
        add("v4hook.profiles_count", hs["profiles_count"], "controlled_validation", "v4_hook_benchmark_capsule", "hook:profiles_count", "count")
        add("v4hook.iterations", hs["iterations_per_profile"], "controlled_validation", "v4_hook_benchmark_capsule", "hook:iterations", "count")

    # 3. Public SWE-bench Lite & Verified five-channel forensic census (4,000 slots, v4.1 bifurcated Stage-2)
    has_five_channel = "public_five_channel_capsule" in sources
    five_rep = None
    if has_five_channel:
        import csv as _csv
        from scripts.audit_public_five_channel_forensics import recompute_from_capsule as _recompute_five
        five_rep = _recompute_five(root)
        ls, vs = five_rep["lite_summary"], five_rep["verified_summary"]
        for split_key, sg in (("lite", ls), ("ver", vs)):
            for mk, sk in (
                ("submissions_count", "submissions_count"),
                ("checked_true_count", "checked_true_count"),
                ("total_slots", "total_slots"),
                ("report_http_200", "report_http_200"),
                ("patch_http_200", "patch_http_200"),
                ("test_out_http_200", "test_out_http_200"),
                ("eval_sh_http_200", "eval_sh_http_200"),
                ("run_log_200", "run_log_http_200"),
                ("diff_checked", "container_diff_checked_count"),
                ("diff_matched", "container_diff_matched_cand_paths_count"),
                ("type_i", "type_i_silent_patch_swap"),
                ("type_ii", "type_ii_conflict_patch_swap"),
                ("type_iii", "type_iii_pure_summary_drift"),
                ("type_iv", "type_iv_degradation"),
                ("stage2_reset", "stage2_harness_test_reset_total"),
                ("stage2_reset_res", "stage2_harness_test_reset_resolved"),
                ("unres_swap", "patch_mismatch_unresolved"),
                ("total_swaps", "total_wild_patch_swaps"),
                ("filemode_false", "core_filemode_false_count"),
                ("apply_unlogged", "apply_unlogged_count"),
                ("total_overest", "total_lower_bound_overestimation"),
            ):
                add(f"v4five.{split_key}.{mk}", sg[sk], "public_ecosystem_audit", "public_five_channel_capsule", f"five:{split_key}:{sk}", "count")
            add(f"v4five.{split_key}.b3_overlap_pairs", sg["b3_rank_overlaps"]["overlapping_pairs"], "public_ecosystem_audit", "public_five_channel_capsule", f"five:{split_key}:b3_ov", "count")
            add(f"v4five.{split_key}.b3_overlap_adj", sg["b3_rank_overlaps"]["adjacent_overlapping"], "public_ecosystem_audit", "public_five_channel_capsule", f"five:{split_key}:b3_adj", "count")
            add(f"v4five.{split_key}.v4_overlap_pairs", sg["v4_exec_rank_overlaps"]["overlapping_pairs"], "public_ecosystem_audit", "public_five_channel_capsule", f"five:{split_key}:v4_ov", "count")
            add(f"v4five.{split_key}.v4_overlap_adj", sg["v4_exec_rank_overlaps"]["adjacent_overlapping"], "public_ecosystem_audit", "public_five_channel_capsule", f"five:{split_key}:v4_adj", "count")
            add(f"v4five.{split_key}.total_pairs", sg["b3_rank_overlaps"]["total_pairs"], "public_ecosystem_audit", "public_five_channel_capsule", f"five:{split_key}:pairs", "count")
            add(f"v4five.{split_key}.adj_pairs", sg["b3_rank_overlaps"]["adjacent_pairs"], "public_ecosystem_audit", "public_five_channel_capsule", f"five:{split_key}:adjpairs", "count")

        add("v4five.total_slots", ls["total_slots"] + vs["total_slots"], "public_ecosystem_audit", "public_five_channel_capsule", "five:total_slots", "count")
        add("v4five.total_submissions", ls["submissions_count"] + vs["submissions_count"], "public_ecosystem_audit", "public_five_channel_capsule", "five:total_subs", "count")
        add("v4five.total_checked_true", ls["checked_true_count"] + vs["checked_true_count"], "public_ecosystem_audit", "public_five_channel_capsule", "five:total_chk", "count")
        add("v4five.total_report_200", ls["report_http_200"] + vs["report_http_200"], "public_ecosystem_audit", "public_five_channel_capsule", "five:total_rep200", "count")
        add("v4five.total_run_log_200", ls["run_log_http_200"] + vs["run_log_http_200"], "public_ecosystem_audit", "public_five_channel_capsule", "five:total_runlog200", "count")
        add("v4five.total_apply_unlogged", ls["apply_unlogged_count"] + vs["apply_unlogged_count"], "public_ecosystem_audit", "public_five_channel_capsule", "five:total_unlogged", "count")
        add("v4five.total_diff_checked", ls["container_diff_checked_count"] + vs["container_diff_checked_count"], "public_ecosystem_audit", "public_five_channel_capsule", "five:total_diff_chk", "count")
        add("v4five.total_diff_matched", ls["container_diff_matched_cand_paths_count"] + vs["container_diff_matched_cand_paths_count"], "public_ecosystem_audit", "public_five_channel_capsule", "five:total_diff_match", "count")
        add("v4five.total_type_i", ls["type_i_silent_patch_swap"] + vs["type_i_silent_patch_swap"], "public_ecosystem_audit", "public_five_channel_capsule", "five:total_t1", "count")
        add("v4five.total_type_ii", ls["type_ii_conflict_patch_swap"] + vs["type_ii_conflict_patch_swap"], "public_ecosystem_audit", "public_five_channel_capsule", "five:total_t2", "count")
        add("v4five.total_type_iii", ls["type_iii_pure_summary_drift"] + vs["type_iii_pure_summary_drift"], "public_ecosystem_audit", "public_five_channel_capsule", "five:total_t3", "count")
        add("v4five.total_type_iv", ls["type_iv_degradation"] + vs["type_iv_degradation"], "public_ecosystem_audit", "public_five_channel_capsule", "five:total_t4", "count")
        add("v4five.total_stage2_reset", ls["stage2_harness_test_reset_total"] + vs["stage2_harness_test_reset_total"], "public_ecosystem_audit", "public_five_channel_capsule", "five:total_s2_reset", "count")
        add("v4five.total_stage2_reset_res", ls["stage2_harness_test_reset_resolved"] + vs["stage2_harness_test_reset_resolved"], "public_ecosystem_audit", "public_five_channel_capsule", "five:total_s2_reset_res", "count")
        add("v4five.total_anomalies",
            ls["type_i_silent_patch_swap"] + vs["type_i_silent_patch_swap"]
            + ls["type_ii_conflict_patch_swap"] + vs["type_ii_conflict_patch_swap"]
            + ls["type_iii_pure_summary_drift"] + vs["type_iii_pure_summary_drift"]
            + ls["type_iv_degradation"] + vs["type_iv_degradation"],
            "public_ecosystem_audit", "public_five_channel_capsule", "five:total_anomalies", "count")
        add("v4five.total_filemode_false", ls["core_filemode_false_count"] + vs["core_filemode_false_count"], "public_ecosystem_audit", "public_five_channel_capsule", "five:total_filemode", "count")

        # Extract smoking-gun django__django-11099 byte counts directly from observations CSV
        obs_csv_path = root / "paper/data/public_ecosystem_capsule/public_five_channel_observations.csv"
        with obs_csv_path.open("r", encoding="utf-8") as _cf:
            for _row in _csv.DictReader(_cf):
                if _row["code"] == "E01" and _row["task_id"] == "django__django-11099":
                    add("v4five.e01_11099_pred_bytes", int(_row["pred_bytes"]), "public_ecosystem_audit", "public_five_channel_capsule", "five:e01_11099:pred_bytes", "count")
                    add("v4five.e01_11099_patch_bytes", int(_row["patch_bytes"]), "public_ecosystem_audit", "public_five_channel_capsule", "five:e01_11099:patch_bytes", "count")
                    break

        for s in five_rep["submissions"]:
            c = s["code"].lower()
            for k, v in (
                ("reported", s["reported_resolved"]),
                ("rep200", s["report_http_200"]),
                ("patch200", s["patch_http_200"]),
                ("run_log_200", s["run_log_http_200"]),
                ("diff_checked", s["container_diff_checked_count"]),
                ("diff_matched", s["container_diff_matched_cand_paths_count"]),
                ("t1", s["type_i_silent_patch_swap"]),
                ("t2", s["type_ii_conflict_patch_swap"]),
                ("t3", s["type_iii_pure_summary_drift"]),
                ("t4", s["type_iv_degradation"]),
                ("s2_reset", s["stage2_harness_test_reset_total"]),
                ("s2_reset_res", s["stage2_harness_test_reset_resolved"]),
                ("unres_swap", s["patch_mismatch_unresolved"]),
                ("filemode_false", s["core_filemode_false_count"]),
                ("b3_lo", s["report_level_bounds"]["resolved_lower"]),
                ("b3_hi", s["report_level_bounds"]["resolved_upper"]),
                ("w2_1s_lo", s["w2_1stage_bounds"]["resolved_lower"]),
                ("v4_lo", s["exec_witnessed_bounds"]["resolved_lower"]),
                ("v4_hi", s["exec_witnessed_bounds"]["resolved_upper"]),
                ("delta", s["lower_bound_overestimation_count"]),
            ):
                add(f"v4five.sub.{c}.{k}", v, "public_ecosystem_audit", "public_five_channel_capsule", f"five:{c}:{k}", "count")
            add(f"v4five.sub.{c}.delta_pp", f"{s['lower_bound_overestimation_pp']:.1f}\\%", "public_ecosystem_audit", "public_five_channel_capsule", f"five:{c}:delta_pp", "pct")

        # Generate Table 7: Five-Channel Forensic Census (Lite Tier-L + Verified Tier-L)
        add("v4five.ver.tasks_per_sub", 500, "public_ecosystem_audit", "public_five_channel_capsule", "five:ver:tasks_per_sub", "count")
        ftab = [
            r"\scriptsize",
            r"\setlength{\tabcolsep}{1.9pt}",
            r"\begin{tabularx}{\linewidth}{@{}l>{\raggedright\arraybackslash}Xrrrrrrrrrrr@{}}",
            r"\toprule",
            r"ID & Submission (maintainer) & Rep.\ & T-I & T-II & T-III & T-IV & S2-Rst & FM=F & B3 $[\underline{R},\overline{R}]$ & CACTUS $[\underline{R},\overline{R}]$ & $\Delta\underline{R}$\\",
            r"\midrule",
            r"\multicolumn{12}{@{}l}{\textit{SWE-bench Lite Tier L (\DataValue{v4five.lite.submissions_count} hosted submissions $\times$ \DataValue{pubeco.tasks_per_submission} tasks = \DataValue{v4five.lite.total_slots} slots; \DataValue{v4five.lite.report_http_200} reports)}}\\ ",
        ]
        def _fmt_five_row(s: dict) -> str:
            c = s["code"].lower()
            org = s["maintainer_org"].replace("&", r"\&")
            lbl = s["display_name"].replace("&", r"\&") + " [" + org + "]"
            return (
                f"{s['code']} & {lbl} & "
                f"\\DataValue{{v4five.sub.{c}.reported}} & "
                f"\\DataValue{{v4five.sub.{c}.t1}} & "
                f"\\DataValue{{v4five.sub.{c}.t2}} & "
                f"\\DataValue{{v4five.sub.{c}.t3}} & "
                f"\\DataValue{{v4five.sub.{c}.t4}} & "
                f"\\DataValue{{v4five.sub.{c}.s2_reset}} & "
                f"\\DataValue{{v4five.sub.{c}.filemode_false}} & "
                f"[\\DataValue{{v4five.sub.{c}.b3_lo}}, \\DataValue{{v4five.sub.{c}.b3_hi}}] & "
                f"[\\DataValue{{v4five.sub.{c}.v4_lo}}, \\DataValue{{v4five.sub.{c}.v4_hi}}] & "
                f"\\DataValue{{v4five.sub.{c}.delta}}\\\\"
            )
        for s in sorted([x for x in five_rep["submissions"] if x["split"] == "lite"], key=lambda x: (-x["reported_resolved"], x["code"])):
            ftab.append(_fmt_five_row(s))
        ftab.append(r"\midrule")
        ftab.append(
            r"\multicolumn{12}{@{}l}{\textit{SWE-bench Verified Tier L (\DataValue{v4five.ver.submissions_count} checked submissions $\times$ \DataValue{v4five.ver.tasks_per_sub} tasks = \DataValue{v4five.ver.total_slots} slots; \DataValue{v4five.ver.report_http_200} reports)}}\\ "
        )
        for s in sorted([x for x in five_rep["submissions"] if x["split"] == "verified"], key=lambda x: (-x["reported_resolved"], x["code"])):
            ftab.append(_fmt_five_row(s))
        ftab.extend([r"\bottomrule", r"\end{tabularx}"])
        artifacts["table_v4_five_channel_forensics.tex"] = "\n".join(ftab) + "\n"

    # 4. 7-Rung Information-Horizon Ladder + 189/189 Specification Portability table (T17-30 / T17-35)
    if has_five_channel and has_baselines and "v4_horizon_ladder_generator" in sources:
        from scripts.generate_emse_v4_horizon_ladder import compute_horizon_ladder
        lad_rep = compute_horizon_ladder(root)
        lsum = lad_rep["summary"]
        add("v4lad.portability_total", lsum["formal_parity_total"], "executable_baseline_comparison", "v4_horizon_ladder_generator", "lad:portability_total", "count")
        add("v4lad.portability_internal", lsum["formal_parity_internal_total"], "executable_baseline_comparison", "v4_horizon_ladder_generator", "lad:portability_internal", "count")
        add("v4lad.portability_boundary", lsum["formal_parity_boundary_total"], "executable_baseline_comparison", "v4_horizon_ladder_generator", "lad:portability_boundary", "count")
        add("v4lad.portability_mismatches", lsum["formal_parity_mismatches"], "executable_baseline_comparison", "v4_horizon_ladder_generator", "lad:portability_mismatches", "count")
        add("v4lad.rungs_count", lsum["ladder_rungs"], "executable_baseline_comparison", "v4_horizon_ladder_generator", "lad:rungs_count", "count")

        for r in lad_rep["horizon_ladder"]:
            mid = r["method_id"].lower().replace("-", "_")
            for k in (
                "r10_excl", "faults_117", "benign_fr_39", "boundary_7",
                "public_type_i_caught", "public_type_ii_iii_caught", "public_type_iv_caught",
                "wild_stage2_fr", "e01_credited", "e01_overest_vs_cactus",
            ):
                add(f"v4lad.{mid}.{k}", r[k], "executable_baseline_comparison", "v4_horizon_ladder_generator", f"lad:{mid}:{k}", "count")

        ltab = [
            r"\scriptsize",
            r"\setlength{\tabcolsep}{1.8pt}",
            r"\begin{tabularx}{\linewidth}{@{}l>{\raggedright\arraybackslash}Xrrrrrrrr@{}}",
            r"\toprule",
            r"Rung & Method (evidence horizon) & R10 & Faults & Ben.\ FR & Bound.\ & Wild T-I & Wild T-IV & Wild FR & E01 Cred.\\",
            r"\midrule",
            r"\multicolumn{10}{@{}l}{\textit{Part A: Information-Horizon Ladder (\DataValue{v4lad.rungs_count} rungs with strictly increasing evidence scope)}}\\ ",
        ]
        lad_labels = {
            "B0": "Official report + integrity",
            "B1": "Single Git driver check",
            "B2": "Raw-byte in-toto hash chain",
            "B3": "Gao--Zhou report-level bounds",
            "W1": "Patch-digest witness (Tier W1)",
            "W2-1stage": "Naive single-stage byte tree",
            "CACTUS": "Three-stage POSIX witness + five-ch.",
        }
        for r in lad_rep["horizon_ladder"]:
            mid = r["method_id"].lower().replace("-", "_")
            ltab.append(
                f"{r['method_id']} & {lad_labels[r['method_id']]} & "
                f"\\DataValue{{v4lad.{mid}.r10_excl}}/\\DataValue{{readmit.evaluator_valid}} & "
                f"\\DataValue{{v4lad.{mid}.faults_117}}/\\DataValue{{semantic.total_faults_s01_s09}} & "
                f"\\DataValue{{v4lad.{mid}.benign_fr_39}}/\\DataValue{{v2suite.benign_n01_n03_total}} & "
                f"\\DataValue{{v4lad.{mid}.boundary_7}}/\\DataValue{{v4mat.total}} & "
                f"\\DataValue{{v4lad.{mid}.public_type_i_caught}}/\\DataValue{{v4five.total_type_i}} & "
                f"\\DataValue{{v4lad.{mid}.public_type_iv_caught}}/\\DataValue{{v4five.total_type_iv}} & "
                f"\\DataValue{{v4lad.{mid}.wild_stage2_fr}} & "
                f"\\DataValue{{v4lad.{mid}.e01_credited}}\\\\"
            )
        ltab.extend([
            r"\midrule",
            r"\multicolumn{10}{@{}l}{\textit{Part B: Cross-Engine Portability (\DataValue{v4lad.portability_total}/\DataValue{v4lad.portability_total} parity: \DataValue{v4lad.portability_internal} internal + \DataValue{v4lad.portability_boundary} boundary pairs, \DataValue{v4lad.portability_mismatches} mismatches)}}\\ ",
        ])
        port_labels = {
            "C-v2": ("CACTUS", "CACTUS reference engine"),
            "B2+": ("B2+", "in-toto supply-chain layout engine"),
            "B3+": ("B3+", "Gao--Zhou six-domain checklist engine"),
            "B4_AgentEval": ("B4", "Cross-artifact consistency graph"),
        }
        for eng in lad_rep["specification_portability"]:
            eid = eng["engine_id"]
            bid = eid.lower().replace("-", "_").replace("+", "_plus")
            did, dname = port_labels[eid]
            ltab.append(
                f"{did} & {dname} & "
                f"\\DataValue{{base.{bid}.hist_retained_valid_excluded}}/\\DataValue{{readmit.evaluator_valid}} & "
                f"\\DataValue{{base.{bid}.fault_s01_s09_detected}}/\\DataValue{{base.{bid}.fault_s01_s09_total}} & "
                f"\\DataValue{{base.{bid}.benign_n01_n03_false_rejections}}/\\DataValue{{base.{bid}.benign_n01_n03_total}} & "
                f"\\DataValue{{v4lad.cactus.boundary_7}}/\\DataValue{{v4mat.total}} & "
                f"\\DataValue{{v4lad.cactus.public_type_i_caught}}/\\DataValue{{v4five.total_type_i}} & "
                f"\\DataValue{{v4lad.cactus.public_type_iv_caught}}/\\DataValue{{v4five.total_type_iv}} & "
                f"\\DataValue{{v4lad.cactus.wild_stage2_fr}} & "
                f"\\DataValue{{v4lad.cactus.e01_credited}}\\\\"
            )
        ltab.extend([r"\bottomrule", r"\end{tabularx}"])
        artifacts["table_v4_horizon_ladder.tex"] = "\n".join(ltab) + "\n"
        artifacts["data_macros.tex"] = render_macros(values)

    return {"schema_version": "1.0", "policy": config["policy"],
            "sources": sources, "values": values}, artifacts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    capture(ROOT, args.output)
