"""Tier-2 custodian read-only re-admission verifier for IST v1.56.

Re-evaluates retained historical RUNs, prospective confirmation slots (including
per-slot integrity and primary-evidence prediction-exhaustion checks), and the
paired same-task representative cases (django__django-11039) using the shared
production checker ``cactus.governance.admission.evaluate_admission``.

Verdict & exit code contract (exit code 2 is reserved for CLI argument errors):
  - PASS (0): All required original RUNs for the selected mode were re-evaluated
    and matched expected identities, digests, and frozen verdicts.
  - PARTIAL (3): At least one required original RUN was re-evaluated, but one or
    more required RUNs or external authorizations were unavailable.
  - NO_ARCHIVES (4): Zero required original RUNs for the selected mode were
    re-evaluated (source-binding checks are still recorded separately).
  - FAIL (1): Any source, identity, duplicate/ambiguous RUN conflict, digest
    drift, verdict mismatch, or I/O error occurred (takes precedence over
    PARTIAL / NO_ARCHIVES).

Never modifies bundles, never starts model or evaluator runs, and refuses to
overwrite an existing output file.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from cactus.governance.admission import evaluate_admission, read_json, source_hash  # noqa: E402
from cactus.governance.canonical import canonical_json  # noqa: E402
from cactus.governance.evidence_locations import resolve_source  # noqa: E402
from cactus.runner.bundle_validator import validate_bundle  # noqa: E402
from scripts.import_formal_run_bundles import tree_hash  # noqa: E402

INVENTORY_REL = Path("experiments/derived/lite50_retry_integration_20261002T225306Z/run_inventory.jsonl")
CONFIRM_RECEIPT_REL = Path("docs-md/v1.0_20261123-133117_T07确认30批次验收回执.json")
CONFIRM_CONTRACT_REL = Path("experiments/contracts/EXP-CACTUS-SWEBENCH-T07-CONFIRM30-OFFICIAL-FLASH-20261123T094448Z.json")
EXPECTED_SETS_REL = Path("paper/data/tier2_expected_sets.json")
EXHAUSTION_MARKER = "FAIL: prediction generation exhausted after 3 attempt(s)"

EXIT_CODES = {
    "PASS": 0,
    "FAIL": 1,
    "PARTIAL": 3,
    "NO_ARCHIVES": 4,
}


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _canonical_sha256(obj: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def _index_runs(roots: list[Path], prefixes: tuple[str, ...]) -> tuple[dict[str, Path], list[str]]:
    """Index RUN-* directories across roots; deduplicate equal tree hashes, fail on conflicts."""
    found: dict[str, Path] = {}
    hashes: dict[str, str] = {}
    conflicts: list[str] = []
    for base in roots:
        if not base.exists():
            continue
        for prefix in prefixes:
            for candidate in sorted(base.rglob(f"{prefix}*")):
                if not (candidate.is_dir() and (candidate / "run_manifest.json").is_file()):
                    continue
                rid = candidate.name
                if rid not in found:
                    found[rid] = candidate
                else:
                    if found[rid].resolve() == candidate.resolve():
                        continue
                    first_hash = hashes.setdefault(rid, tree_hash(found[rid]))
                    other_hash = tree_hash(candidate)
                    if other_hash != first_hash:
                        conflicts.append(f"ambiguous_duplicate_run_tree:{rid}")
    return found, sorted(set(conflicts))


def _load_extra_authorizations(paths: list[Path]) -> dict[str, dict[str, Any]]:
    by_contract_sha: dict[str, dict[str, Any]] = {}
    for p in paths:
        if p.is_file():
            doc = read_json(p)
            csha = doc.get("contract_sha256")
            if isinstance(csha, str) and len(csha) == 64:
                by_contract_sha[csha] = doc
    return by_contract_sha


def _classify_confirm_failure(
    bundle: Path,
    integrity_passed: bool,
    evaluator_valid: bool,
) -> tuple[str, dict[str, Any]]:
    """Classify confirmation failure strictly from primary sealed evidence.

    Requires verified bundle integrity, explicit key presence with JSON null for
    both prediction_hash and evaluator_exit_code, exhaustion marker in
    logs/predict.stderr.log, and zero evaluation/*.json files. Otherwise returns
    'unknown'.
    """
    if not integrity_passed:
        return "unknown", {"integrity_passed": False}
    if evaluator_valid:
        return "none", {"integrity_passed": True, "evaluator_invoked": True}
    raw_path = bundle / "raw/result.json"
    stderr_path = bundle / "logs/predict.stderr.log"
    eval_dir = bundle / "evaluation"
    eval_jsons = sorted(eval_dir.glob("*.json")) if eval_dir.is_dir() else []
    if not raw_path.is_file() or not stderr_path.is_file():
        return "unknown", {
            "integrity_passed": True,
            "raw_present": raw_path.is_file(),
            "predict_stderr_present": stderr_path.is_file(),
        }
    raw_doc = read_json(raw_path)
    raw_data = raw_doc.get("data")
    if not isinstance(raw_data, dict):
        return "unknown", {"integrity_passed": True, "raw_data_is_dict": False}
    stderr_text = stderr_path.read_text(encoding="utf-8", errors="replace")
    has_marker = EXHAUSTION_MARKER in stderr_text
    pred_key_present = "prediction_hash" in raw_data
    pred_is_null = pred_key_present and raw_data["prediction_hash"] is None
    eval_key_present = "evaluator_exit_code" in raw_data
    eval_exit_is_null = eval_key_present and raw_data["evaluator_exit_code"] is None
    no_eval_json = len(eval_jsons) == 0
    evidence = {
        "integrity_passed": True,
        "predict_stderr_sha256": _sha256_file(stderr_path),
        "raw_result_sha256": _sha256_file(raw_path),
        "exhaustion_marker_found": has_marker,
        "prediction_hash_key_present": pred_key_present,
        "prediction_hash_is_null": pred_is_null,
        "evaluator_exit_code_key_present": eval_key_present,
        "evaluator_exit_code_is_null": eval_exit_is_null,
        "evaluation_json_count": len(eval_jsons),
    }
    if has_marker and pred_is_null and eval_exit_is_null and no_eval_json:
        return "prediction_exhausted", evidence
    return "unknown", evidence


def _verify_historical(
    root: Path,
    run_index: dict[str, Path],
    expected_sets: dict[str, Any],
    *,
    required_ids: set[str],
    check_all_sources: bool = True,
) -> tuple[dict[str, Any], list[str]]:
    failures: list[str] = []
    inv_path = resolve_source(root, INVENTORY_REL.as_posix())
    inv_sha = _sha256_file(inv_path)
    if inv_sha != expected_sets["historical_inventory_sha256"]:
        failures.append("historical_inventory_sha256_mismatch")

    rows = [json.loads(line) for line in inv_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    known_unavail = set(expected_sets["historical_known_unavailable_run_ids"])
    all_expected_hist = set(expected_sets["historical_required_run_ids"]) | known_unavail
    if (len(rows) != 71
            or (set(expected_sets["historical_required_run_ids"]) & known_unavail)
            or {r["run_id"] for r in rows} != all_expected_hist):
        failures.append("historical_expected_set_partition_mismatch")

    driver_checked = 0
    driver_conflicts = 0
    reproduced: list[dict[str, Any]] = []
    missing_required: list[str] = []
    unexpected_recovered: list[str] = []

    for row in rows:
        rid = row["run_id"]
        in_scope = rid in required_ids
        if check_all_sources or in_scope:
            try:
                contract_path = resolve_source(root, row["contract_path"])
                contract = read_json(contract_path)
                actual_driver = source_hash(root, row["source_commit"], contract["workload"]["driver"])
                driver_checked += 1
                if (actual_driver != row["source_driver_sha256"]
                        or contract["workload"]["sha256"] != row["declared_driver_sha256"]):
                    failures.append(f"historical_driver_source_drift:{rid}")
                if row["declared_driver_sha256"] != actual_driver:
                    driver_conflicts += 1
            except Exception as exc:
                failures.append(f"historical_source_check_error:{rid}:{type(exc).__name__}")
                continue

        if rid in known_unavail and rid in run_index:
            unexpected_recovered.append(rid)

        if not in_scope:
            continue

        bundle = run_index.get(rid)
        if bundle is None:
            missing_required.append(rid)
            continue

        try:
            observed_tree = tree_hash(bundle)
            if observed_tree != row["bundle_tree_sha256"]:
                failures.append(f"historical_bundle_tree_drift:{rid}")
                continue
            contract_path = resolve_source(root, row["contract_path"])
            contract = read_json(contract_path)
            auth_path = contract_path.with_name(contract_path.stem + ".session_authorization.json")
            if not auth_path.is_file():
                missing_required.append(rid)
                continue
            auth = read_json(auth_path)
            dec = evaluate_admission(root, bundle, contract, authorization=auth)
            if (bool(dec["evaluator_valid"]) != bool(row["evaluator_valid"])
                    or bool(dec["resolved"]) != bool(row["resolved"])
                    or bool(dec["admitted"]) != bool(row["admitted"])):
                failures.append(f"historical_verdict_drift:{rid}")
            reproduced.append({
                "run_id": rid,
                "task_id": row["task_id"],
                "contract_sha256": _canonical_sha256(contract),
                "authorization_sha256": _canonical_sha256(auth),
                "bundle_tree_sha256": observed_tree,
                "source_commit": row["source_commit"],
                "integrity_passed": bool(dec["integrity_passed"]),
                "evaluator_valid": bool(dec["evaluator_valid"]),
                "resolved": bool(dec["resolved"]),
                "admitted": bool(dec["admitted"]),
                "stage": str(dec["stage"]),
                "reasons": list(dec["reasons"]),
            })
        except Exception as exc:
            failures.append(f"historical_readmission_error:{rid}:{type(exc).__name__}")

    section = {
        "inventory_sha256": inv_sha,
        "recorded_attempts": len(rows),
        "source_bindings_checked": driver_checked,
        "driver_conflicts": driver_conflicts,
        "expected_required_count": len(required_ids),
        "reproduced_count": len(reproduced),
        "missing_required_run_ids": sorted(set(missing_required)),
        "known_unavailable_run_ids": sorted(known_unavail),
        "unavailable_run_ids": sorted(known_unavail),
        "unexpected_recovered_run_ids": sorted(unexpected_recovered),
        "reproduced": reproduced,
    }
    return section, failures


def _verify_confirmation(
    root: Path,
    run_index: dict[str, Path],
    extra_auths: dict[str, dict[str, Any]],
    expected_sets: dict[str, Any],
    *,
    required_run_ids: set[str],
) -> tuple[dict[str, Any], list[str]]:
    failures: list[str] = []
    receipt_path = root / CONFIRM_RECEIPT_REL
    receipt_sha = _sha256_file(receipt_path)
    if receipt_sha != expected_sets["confirm_receipt_sha256"]:
        failures.append("confirm_receipt_sha256_mismatch")

    confirmation = read_json(receipt_path)
    default_auth_path = (root / CONFIRM_CONTRACT_REL).with_name(
        CONFIRM_CONTRACT_REL.stem + ".session_authorization.json"
    )
    auth_map = dict(extra_auths)
    if default_auth_path.is_file():
        doc = read_json(default_auth_path)
        if isinstance(doc.get("contract_sha256"), str):
            auth_map[doc["contract_sha256"]] = doc

    slots_by_idx = {row["idx"]: dict(row) for row in confirmation["slots"]}
    postbatch = confirmation.get("postbatch")
    if isinstance(postbatch, list):
        postbatch = postbatch[0] if postbatch else None
    makeup_attempts = 0
    if postbatch:
        makeup_attempts = 1
        orig_idx = postbatch["idx"].removesuffix("R")
        orig = slots_by_idx[orig_idx]
        if orig["task_id"] != postbatch["task_id"] or orig["run_id"] is not None:
            failures.append("confirm_postbatch_slot_mismatch")
        else:
            slots_by_idx[orig_idx] = {**orig, **postbatch, "idx": orig_idx, "admitted": False, "makeup": True}

    expected_slot_map = {s["idx"]: (s["task_id"], s["run_id"]) for s in expected_sets["confirmation_slots"]}
    actual_slot_map = {idx: (r["task_id"], r["run_id"]) for idx, r in slots_by_idx.items()}
    if expected_slot_map != actual_slot_map:
        failures.append("confirm_expected_slot_map_mismatch")

    verified_slots: list[dict[str, Any]] = []
    missing_required: list[str] = []
    missing_auth_ids: list[str] = []
    contract_shas_seen: set[str] = set()

    for idx in sorted(slots_by_idx):
        row = slots_by_idx[idx]
        rid = row["run_id"]
        if rid not in required_run_ids:
            continue
        bundle = run_index.get(rid)
        if bundle is None:
            missing_required.append(rid)
            verified_slots.append({
                "idx": idx,
                "task_id": row["task_id"],
                "run_id": rid,
                "bundle_available": False,
                "integrity_passed": None,
                "evaluator_valid": None,
                "resolved": None,
                "admitted": None,
                "dual_archive": bool(row.get("dual_archive", False)),
                "stage": "unavailable",
                "reasons": ["bundle_unavailable"],
                "failure_stage": "unknown",
                "failure_evidence": {},
                "makeup": bool(row.get("makeup", False)),
            })
            continue

        try:
            contract = read_json(bundle / "contract.json")
            csha = _canonical_sha256(contract)
            contract_shas_seen.add(csha)
            auth = auth_map.get(csha)
            if auth is None:
                missing_auth_ids.append(rid)
                missing_required.append(rid)
                verified_slots.append({
                    "idx": idx,
                    "task_id": row["task_id"],
                    "run_id": rid,
                    "bundle_available": True,
                    "bundle_tree_sha256": tree_hash(bundle),
                    "contract_sha256": csha,
                    "authorization_sha256": None,
                    "integrity_passed": None,
                    "evaluator_valid": None,
                    "resolved": None,
                    "admitted": None,
                    "dual_archive": bool(row.get("dual_archive", False)),
                    "stage": "missing_authorization",
                    "reasons": ["missing_external_authorization"],
                    "failure_stage": "unknown",
                    "failure_evidence": {},
                    "contract_phase": "pre_rebind" if csha.startswith("0b88bb") else "post_rebind",
                    "makeup": bool(row.get("makeup", False)),
                })
                continue

            integrity_errors = validate_bundle(bundle)
            dec = evaluate_admission(root, bundle, contract, authorization=auth)
            integ_ok = bool(dec["integrity_passed"])
            if integ_ok != (len(integrity_errors) == 0):
                failures.append(f"confirm_integrity_disagreement:{rid}")
            if (bool(dec["evaluator_valid"]) != bool(row["evaluator_valid"])
                    or bool(dec["resolved"]) != bool(row["resolved"])
                    or bool(dec["admitted"]) != bool(row.get("admitted", False))):
                failures.append(f"confirm_verdict_drift:{rid}")
            failure_stage, failure_evidence = _classify_confirm_failure(bundle, integ_ok, bool(dec["evaluator_valid"]))
            verified_slots.append({
                "idx": idx,
                "task_id": row["task_id"],
                "run_id": rid,
                "bundle_available": True,
                "bundle_tree_sha256": tree_hash(bundle),
                "contract_sha256": csha,
                "authorization_sha256": _canonical_sha256(auth),
                "integrity_passed": integ_ok,
                "evaluator_valid": bool(dec["evaluator_valid"]),
                "resolved": bool(dec["resolved"]),
                "admitted": bool(dec["admitted"]),
                "dual_archive": bool(row.get("dual_archive", False)),
                "stage": str(dec["stage"]),
                "reasons": list(dec["reasons"]),
                "failure_stage": failure_stage,
                "failure_evidence": failure_evidence,
                "contract_phase": "pre_rebind" if csha.startswith("0b88bb") else "post_rebind",
                "makeup": bool(row.get("makeup", False)),
            })
        except Exception as exc:
            failures.append(f"confirm_readmission_error:{rid}:{type(exc).__name__}")

    reproduced_count = sum(1 for s in verified_slots if s["bundle_available"] and s["stage"] != "missing_authorization")
    section = {
        "confirm_receipt_sha256": receipt_sha,
        "planned_slots": len(slots_by_idx),
        "expected_required_count": len(required_run_ids),
        "reproduced_count": reproduced_count,
        "missing_required_run_ids": sorted(set(missing_required)),
        "missing_authorization_run_ids": sorted(set(missing_auth_ids)),
        "makeup_attempts": makeup_attempts,
        "distinct_contract_sha256s": sorted(contract_shas_seen),
        "slots": verified_slots,
    }
    return section, failures


def _decide_verdict(expected_total: int, reproduced_total: int, failures: list[str]) -> tuple[str, int]:
    if failures:
        return "FAIL", EXIT_CODES["FAIL"]
    if expected_total <= 0:
        return "FAIL", EXIT_CODES["FAIL"]
    if reproduced_total == 0:
        return "NO_ARCHIVES", EXIT_CODES["NO_ARCHIVES"]
    if reproduced_total < expected_total:
        return "PARTIAL", EXIT_CODES["PARTIAL"]
    return "PASS", EXIT_CODES["PASS"]


def run_verification(
    *,
    root: Path,
    archive_roots: list[Path],
    extra_auth_paths: list[Path],
    mode: str,
    output: Path,
) -> tuple[dict[str, Any], int]:
    if output.exists():
        raise FileExistsError(f"refusing to overwrite existing output: {output}")

    expected_path = root / EXPECTED_SETS_REL
    expected_sets = read_json(expected_path)
    run_index, index_conflicts = _index_runs(archive_roots, ("RUN-20261002", "RUN-20261123"))
    extra_auths = _load_extra_authorizations(extra_auth_paths)
    failures: list[str] = list(index_conflicts)

    result: dict[str, Any] = {
        "schema_version": "2.0",
        "candidate_version": "1.56",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": mode,
        "admission_core_sha256": _sha256_file(root / "src/cactus/governance/admission.py"),
        "bundle_validator_sha256": _sha256_file(root / "src/cactus/runner/bundle_validator.py"),
        "verifier_script_sha256": _sha256_file(Path(__file__)),
        "expected_sets_sha256": _sha256_file(expected_path),
        "python_version": sys.version.split()[0],
    }

    expected_total = 0
    reproduced_total = 0
    missing_all: list[str] = []
    source_check: dict[str, Any] = {}

    if mode == "paired":
        paired_hist_id = expected_sets["paired"]["historical_rejection_run_id"]
        paired_conf_id = expected_sets["paired"]["confirmation_acceptance_run_id"]
        hist, h_fail = _verify_historical(
            root, run_index, expected_sets, required_ids={paired_hist_id}, check_all_sources=False
        )
        conf, c_fail = _verify_confirmation(
            root, run_index, extra_auths, expected_sets, required_run_ids={paired_conf_id}
        )
        failures.extend(h_fail)
        failures.extend(c_fail)

        h_case = hist["reproduced"][0] if hist["reproduced"] else None
        c_case = conf["slots"][0] if (conf["slots"] and conf["slots"][0]["bundle_available"] and conf["slots"][0]["stage"] != "missing_authorization") else None
        if h_case is not None and not (
            h_case["integrity_passed"] and h_case["evaluator_valid"] and h_case["resolved"]
            and not h_case["admitted"] and h_case["reasons"] == ["contract_driver_source_hash_mismatch"]
        ):
            failures.append("paired_historical_verdict_mismatch")
        if c_case is not None and not (
            c_case["integrity_passed"] and c_case["evaluator_valid"] and c_case["resolved"]
            and c_case["admitted"] and not c_case["reasons"]
        ):
            failures.append("paired_confirmation_verdict_mismatch")

        expected_total = 2
        reproduced_total = (1 if h_case is not None else 0) + (1 if c_case is not None else 0)
        missing_all = sorted(set(hist["missing_required_run_ids"]) | set(conf["missing_required_run_ids"]))
        source_check = {"historical_source_bindings_checked": hist["source_bindings_checked"]}
        result["paired_cases"] = {
            "historical_rejection": h_case,
            "confirmation_acceptance": c_case,
        }
    else:
        if mode in ("historical", "all"):
            hist_req = set(expected_sets["historical_required_run_ids"])
            hist, h_fail = _verify_historical(
                root, run_index, expected_sets, required_ids=hist_req, check_all_sources=True
            )
            failures.extend(h_fail)
            result["historical"] = hist
            expected_total += hist["expected_required_count"]
            reproduced_total += hist["reproduced_count"]
            missing_all.extend(hist["missing_required_run_ids"])
            source_check["historical_source_bindings_checked"] = hist["source_bindings_checked"]
            source_check["historical_driver_conflicts"] = hist["driver_conflicts"]
        if mode in ("confirm", "all"):
            conf_req = {s["run_id"] for s in expected_sets["confirmation_slots"]}
            conf, c_fail = _verify_confirmation(
                root, run_index, extra_auths, expected_sets, required_run_ids=conf_req
            )
            failures.extend(c_fail)
            result["confirmation"] = conf
            expected_total += conf["expected_required_count"]
            reproduced_total += conf["reproduced_count"]
            missing_all.extend(conf["missing_required_run_ids"])

    verdict, exit_code = _decide_verdict(expected_total, reproduced_total, failures)
    result["source_check"] = source_check
    result["coverage"] = {
        "expected_required": expected_total,
        "reproduced_required": reproduced_total,
        "missing_required_ids": sorted(set(missing_all)),
        "known_unavailable_historical_ids": (
            sorted(expected_sets["historical_known_unavailable_run_ids"])
            if mode in ("historical", "all") else []
        ),
    }
    result["failures"] = sorted(set(failures))
    result["verdict"] = verdict
    result["exit_code"] = exit_code

    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8") as handle:
        json.dump(result, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write("\n")
    return result, exit_code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--archive-root",
        action="append",
        type=Path,
        default=[],
        help="Read-only root directory containing RUN-* bundles (repeatable).",
    )
    parser.add_argument(
        "--extra-auth",
        action="append",
        type=Path,
        default=[],
        help="Additional external session authorization JSON (repeatable, e.g., pre-rebind confirmation auth).",
    )
    parser.add_argument(
        "--mode",
        choices=("paired", "historical", "confirm", "all"),
        default="paired",
        help="Verification scope: paired same-task cases, historical 71, confirm 30, or all.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        required=True,
        help="Path to write a new sanitized JSON receipt (refuses to overwrite).",
    )
    args = parser.parse_args(argv)
    search_roots = list(args.archive_root) or [ROOT / "experiments/runs"]
    result, exit_code = run_verification(
        root=ROOT,
        archive_roots=search_roots,
        extra_auth_paths=list(args.extra_auth),
        mode=args.mode,
        output=args.output,
    )
    print(json.dumps({
        "output": args.output.as_posix(),
        "mode": args.mode,
        "verdict": result["verdict"],
        "exit_code": exit_code,
        "coverage": {
            "expected_required": result["coverage"]["expected_required"],
            "reproduced_required": result["coverage"]["reproduced_required"],
            "missing_count": len(result["coverage"]["missing_required_ids"]),
        },
        "failure_count": len(result["failures"]),
    }, indent=2))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
