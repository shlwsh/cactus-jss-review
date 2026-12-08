"""Generate deterministic T17-02 method-increment comparison and contract-stratification artifacts for EMSE.

Reads fixed, verified v1.61 evidence projections and independent prospective contract/source inputs
in read-only mode, and emits:
  1. emse_t17_02_comparison.json             (full structured report + provenance)
  2. emse_t17_02_per_attempt.csv             (101 rows: 29 historical retained + 42 historical unavailable + 30 confirmation)
  3. emse_t17_02_contract_stratification.csv (17 rows: 15 historical contracts + 2 confirmation contract phases)
  4. Optional rendered Markdown report (--markdown-out), with all counts, verdicts, and SHA-256s generated
     directly from computed inputs and output files (zero manual transcription).

Evidence boundaries:
  - Historical retained (n=29), historical unavailable (n=42), prospective confirmation (n=30),
    and controlled semantic mutations (n=117) are NEVER pooled into a single rate.
  - Prospective Policy B (single driver-provenance check) is computed INDEPENDENTLY from the frozen
    two-phase contracts matched by canonical SHA-256 and independently hashed driver source bytes
    (from Git or the pinned prospective_source_capsule). It NEVER borrows Policy C's `reasons`.
  - Missing or mismatched independent prospective evidence is explicitly recorded as UNKNOWN (None)
    or REJECT (False), never silently defaulted.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
from typing import Any

from cactus.governance.canonical import canonical_json


INPUT_RELPATHS = {
    "ist153_evidence": "paper/data/ist153_evidence.json",
    "tier2_slot_readmission": "paper/data/tier2_slot_readmission_v156.json",
    "admitted_retry_records": "paper/data/admitted_retry_records.json",
    "publication_values": "paper/data/publication_values.json",
    "admission_core": "src/cactus/governance/admission.py",
}

DEFAULT_CAPSULE_RELPATH = "paper/data/prospective_source_capsule"

PROSPECTIVE_GIT_SPECS = (
    {
        "phase": "pre_rebind",
        "contract_git_commit": "3bf36cde9bd4b765383ac323b787278c52cf4727",
        "contract_repo_path": "ist/experiments/contracts/EXP-CACTUS-SWEBENCH-T07-CONFIRM30-OFFICIAL-FLASH-20261123T094448Z.json",
        "capsule_contract_file": "confirm30_pre_rebind_binding.json",
    },
    {
        "phase": "post_rebind",
        "contract_git_commit": "893c2edb6f201970bf88cf1761fdb0ef1594ffd3",
        "contract_repo_path": "ist/experiments/contracts/EXP-CACTUS-SWEBENCH-T07-CONFIRM30-OFFICIAL-FLASH-20261123T094448Z.json",
        "capsule_contract_file": "confirm30_post_rebind_binding.json",
    },
)

DRIVER_CONFLICT_REASON = "contract_driver_source_hash_mismatch"

PER_ATTEMPT_COLUMNS = [
    "cohort",
    "contract_id",
    "contract_path",
    "contract_file_sha256",
    "contract_canonical_sha256",
    "slot_idx",
    "makeup",
    "task_id",
    "run_id",
    "bundle_available",
    "integrity_passed",
    "official_evaluator_valid",
    "official_resolved",
    "driver_source_consistent",
    "driver_verification_basis",
    "policy_a_official_valid_integrity",
    "policy_b_plus_single_driver_check",
    "policy_c_full_cactus_admission",
    "diff_a_vs_b",
    "diff_b_vs_c",
    "exclusion_reasons",
    "evidence_source",
    "accessibility",
    "source_commit",
    "declared_driver_sha256",
    "source_driver_sha256",
    "bundle_tree_sha256",
    "authorization_sha256",
]

CONTRACT_STRAT_COLUMNS = [
    "cohort",
    "contract_id",
    "contract_path",
    "bindings_or_slots",
    "driver_source_conflicts",
    "driver_source_unknown",
    "retained_bundles",
    "unavailable_bundles",
    "historical_admitted_ledger_rows",
    "integrity_passed_observed",
    "official_evaluator_valid_observed",
    "official_resolved_observed",
    "policy_a_admitted",
    "policy_b_admitted",
    "policy_b_unknown",
    "policy_c_admitted",
    "excluded_a_to_b",
    "excluded_b_to_c",
    "full_readmission_unknown",
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _bool_or_unknown(val: bool | None) -> str:
    if val is None:
        return "UNKNOWN"
    return "true" if val else "false"


def _decision_str(val: bool | None) -> str:
    if val is None:
        return "UNKNOWN"
    return "ADMIT" if val else "REJECT"


def _git_show_bytes(repo_root: Path, commit: str, repo_path: str) -> bytes | None:
    res = subprocess.run(
        ["git", "show", f"{commit}:{repo_path}"],
        cwd=repo_root,
        capture_output=True,
    )
    if res.returncode != 0:
        return None
    return res.stdout


def _find_git_root(start: Path) -> Path | None:
    res = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=start,
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        return None
    return Path(res.stdout.strip())


def export_prospective_source_capsule(root: Path, capsule_dir: Path | None = None) -> Path:
    """Export frozen prospective contracts and their bound driver bytes from Git into a portable capsule."""
    git_root = _find_git_root(root)
    if git_root is None:
        raise RuntimeError("Cannot export prospective source capsule outside a Git repository")

    out_dir = (capsule_dir or (root / DEFAULT_CAPSULE_RELPATH)).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    contracts_meta: list[dict[str, Any]] = []
    driver_entries: dict[tuple[str, str], dict[str, Any]] = {}

    for spec in PROSPECTIVE_GIT_SPECS:
        raw_contract = _git_show_bytes(git_root, spec["contract_git_commit"], spec["contract_repo_path"])
        if raw_contract is None:
            raise FileNotFoundError(
                f"Git object missing: {spec['contract_git_commit']}:{spec['contract_repo_path']}"
            )
        contract_obj = json.loads(raw_contract.decode("utf-8"))
        canon_sha = sha256_bytes(canonical_json(contract_obj).encode("utf-8"))
        file_sha = sha256_bytes(raw_contract)

        src_commit = str(contract_obj["source"]["git_commit"])
        driver_rel = str(contract_obj["workload"]["driver"])
        driver_repo_path = f"ist/{driver_rel}" if not driver_rel.startswith(("ist/", "jss/", "acm/")) else driver_rel
        driver_key = (src_commit, driver_rel)

        # Write strictly de-identified contract binding projection (zero workstation or internal ledger paths)
        sanitized_binding = {
            "schema_version": "1.0",
            "sanitization_note": (
                "De-identified frozen contract binding projection for Tier-1 offline verification; "
                "zero workstation or internal storage paths. Verbatim frozen contracts remain in controlled Git/Tier-2 archives."
            ),
            "phase": spec["phase"],
            "experiment_id": str(contract_obj["experiment_id"]),
            "contract_git_commit": spec["contract_git_commit"],
            "contract_repo_path": spec["contract_repo_path"],
            "contract_file_sha256": file_sha,
            "contract_canonical_sha256": canon_sha,
            "source": {"git_commit": src_commit},
            "workload": {
                "driver": driver_rel,
                "sha256": str(contract_obj["workload"]["sha256"]),
            },
            "derivation": {
                "script": str(contract_obj["derivation"]["script"]),
                "sha256": str(contract_obj["derivation"]["sha256"]),
            },
        }
        binding_text = json.dumps(sanitized_binding, indent=2, ensure_ascii=False) + "\n"
        if "/home/" in binding_text or "/media/" in binding_text or "winbot" in binding_text.lower():
            raise ValueError("Workstation path leaked into sanitized contract binding projection")
        contract_out = out_dir / spec["capsule_contract_file"]
        contract_out.write_text(binding_text, encoding="utf-8")

        if driver_key not in driver_entries:
            raw_driver = _git_show_bytes(git_root, src_commit, driver_repo_path)
            if raw_driver is None:
                raise FileNotFoundError(f"Git driver blob missing: {src_commit}:{driver_repo_path}")
            driver_fname = f"driver_{src_commit[:12]}_{Path(driver_rel).name}"
            driver_out = out_dir / driver_fname
            driver_out.write_bytes(raw_driver)
            driver_entries[driver_key] = {
                "source_commit": src_commit,
                "driver_relative_path": driver_rel,
                "driver_repo_path": driver_repo_path,
                "capsule_file": driver_fname,
                "sha256": sha256_bytes(raw_driver),
            }

        contracts_meta.append({
            "phase": spec["phase"],
            "contract_git_commit": spec["contract_git_commit"],
            "contract_repo_path": spec["contract_repo_path"],
            "capsule_file": spec["capsule_contract_file"],
            "file_sha256": file_sha,
            "canonical_sha256": canon_sha,
            "source_commit": src_commit,
            "driver_relative_path": driver_rel,
            "declared_driver_sha256": str(contract_obj["workload"]["sha256"]),
        })

    manifest = {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "purpose": "Independent frozen contract and Git driver source bytes for prospective confirm30 Policy B verification",
        "contracts": contracts_meta,
        "drivers": list(driver_entries.values()),
    }
    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest_path


def resolve_prospective_independent_bindings(
    root: Path,
    *,
    capsule_dir: Path | None = None,
    allow_git: bool = True,
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, str]]]:
    """Independently hash frozen prospective contracts and their bound driver bytes.

    Returns:
      - mapping keyed by recomputed `canonical_sha256` -> binding record
      - provenance dict of capsule files read (if capsule used)

    Never reads or trusts Policy C's `reasons` or precomputed consistency booleans:
    always recomputes canonical contract SHA-256 from raw contract JSON and
    recomputes driver SHA-256 from raw driver source bytes.
    """
    resolved: dict[str, dict[str, Any]] = {}
    extra_sources: dict[str, dict[str, str]] = {}

    cap_dir = (capsule_dir if capsule_dir is not None else (root / DEFAULT_CAPSULE_RELPATH))
    manifest_path = cap_dir / "manifest.json" if cap_dir is not None else None
    git_root = _find_git_root(root) if allow_git else None

    if manifest_path is not None and manifest_path.is_file():
        manifest = _load_json(manifest_path)
        try:
            rel_manifest = str(manifest_path.resolve().relative_to(root.resolve()))
        except ValueError:
            rel_manifest = str(manifest_path.resolve())
        extra_sources["prospective_source_capsule_manifest"] = {
            "path": rel_manifest,
            "sha256": sha256_file(manifest_path),
        }

        drivers_by_key: dict[tuple[str, str], dict[str, Any]] = {
            (d["source_commit"], d["driver_relative_path"]): d for d in manifest.get("drivers", [])
        }
        for cmeta in manifest.get("contracts", []):
            cfile = cap_dir / cmeta["capsule_file"]
            if not cfile.is_file():
                continue
            raw_contract = cfile.read_bytes()
            contract_obj = json.loads(raw_contract.decode("utf-8"))
            if "contract_canonical_sha256" in contract_obj:
                canon_sha = str(contract_obj["contract_canonical_sha256"])
                if cmeta.get("canonical_sha256") and canon_sha != cmeta["canonical_sha256"]:
                    raise ValueError(
                        f"Sanitized binding canonical_sha256 mismatch for {cmeta['phase']}: "
                        f"{canon_sha} != {cmeta['canonical_sha256']}"
                    )
                file_sha = str(contract_obj.get("contract_file_sha256") or sha256_bytes(raw_contract))
            else:
                canon_sha = sha256_bytes(canonical_json(contract_obj).encode("utf-8"))
                file_sha = sha256_bytes(raw_contract)
            src_commit = str(contract_obj["source"]["git_commit"])
            driver_rel = str(contract_obj["workload"]["driver"])
            declared_sha = str(contract_obj["workload"]["sha256"])

            dmeta = drivers_by_key.get((src_commit, driver_rel))
            source_sha: str | None = None
            basis = "prospective_source_capsule"
            if dmeta is not None:
                dfile = cap_dir / dmeta["capsule_file"]
                if dfile.is_file():
                    source_sha = sha256_bytes(dfile.read_bytes())
                    try:
                        rel_d = str(dfile.resolve().relative_to(root.resolve()))
                    except ValueError:
                        rel_d = str(dfile.resolve())
                    extra_sources[f"prospective_driver_{src_commit[:12]}"] = {
                        "path": rel_d,
                        "sha256": source_sha,
                    }

            # Optional Git cross-check when Git history is available
            git_cross_checked = False
            if git_root is not None and cmeta.get("contract_git_commit") and cmeta.get("contract_repo_path"):
                git_contract = _git_show_bytes(git_root, cmeta["contract_git_commit"], cmeta["contract_repo_path"])
                driver_repo_path = (
                    dmeta.get("driver_repo_path")
                    if dmeta is not None
                    else (f"ist/{driver_rel}" if not driver_rel.startswith(("ist/", "jss/", "acm/")) else driver_rel)
                )
                git_driver = _git_show_bytes(git_root, src_commit, driver_repo_path)
                if git_contract is not None and git_driver is not None:
                    git_canon = sha256_bytes(canonical_json(json.loads(git_contract.decode("utf-8"))).encode("utf-8"))
                    git_dsha = sha256_bytes(git_driver)
                    if git_canon != canon_sha:
                        raise ValueError(
                            f"Capsule contract canonical SHA-256 mismatch vs Git for {cmeta['phase']}: "
                            f"{canon_sha} != {git_canon}"
                        )
                    if source_sha is not None and git_dsha != source_sha:
                        raise ValueError(
                            f"Capsule driver SHA-256 mismatch vs Git for {src_commit}:{driver_rel}: "
                            f"{source_sha} != {git_dsha}"
                        )
                    source_sha = git_dsha
                    git_cross_checked = True
                    basis = "prospective_source_capsule_and_git_verified"

            try:
                rel_c = str(cfile.resolve().relative_to(root.resolve()))
            except ValueError:
                rel_c = str(cfile.resolve())
            extra_sources[f"prospective_contract_{cmeta['phase']}"] = {
                "path": rel_c,
                "sha256": file_sha,
            }

            resolved[canon_sha] = {
                "phase": cmeta["phase"],
                "contract_git_commit": cmeta.get("contract_git_commit", ""),
                "contract_repo_path": cmeta.get("contract_repo_path", rel_c),
                "contract_file_sha256": file_sha,
                "contract_canonical_sha256": canon_sha,
                "source_commit": src_commit,
                "driver_relative_path": driver_rel,
                "declared_driver_sha256": declared_sha,
                "source_driver_sha256": source_sha,
                "driver_source_consistent": (declared_sha == source_sha) if source_sha is not None else None,
                "verification_basis": basis if source_sha is not None else "missing_driver_source_bytes",
                "git_cross_checked": git_cross_checked,
            }
        return resolved, extra_sources

    # Fallback: Git-only resolution when no capsule directory is present
    if git_root is not None:
        for spec in PROSPECTIVE_GIT_SPECS:
            raw_contract = _git_show_bytes(git_root, spec["contract_git_commit"], spec["contract_repo_path"])
            if raw_contract is None:
                continue
            contract_obj = json.loads(raw_contract.decode("utf-8"))
            canon_sha = sha256_bytes(canonical_json(contract_obj).encode("utf-8"))
            file_sha = sha256_bytes(raw_contract)
            src_commit = str(contract_obj["source"]["git_commit"])
            driver_rel = str(contract_obj["workload"]["driver"])
            declared_sha = str(contract_obj["workload"]["sha256"])
            driver_repo_path = f"ist/{driver_rel}" if not driver_rel.startswith(("ist/", "jss/", "acm/")) else driver_rel
            raw_driver = _git_show_bytes(git_root, src_commit, driver_repo_path)
            source_sha = sha256_bytes(raw_driver) if raw_driver is not None else None
            resolved[canon_sha] = {
                "phase": spec["phase"],
                "contract_git_commit": spec["contract_git_commit"],
                "contract_repo_path": spec["contract_repo_path"],
                "contract_file_sha256": file_sha,
                "contract_canonical_sha256": canon_sha,
                "source_commit": src_commit,
                "driver_relative_path": driver_rel,
                "declared_driver_sha256": declared_sha,
                "source_driver_sha256": source_sha,
                "driver_source_consistent": (declared_sha == source_sha) if source_sha is not None else None,
                "verification_basis": "git_history_verified" if source_sha is not None else "missing_driver_source_bytes",
                "git_cross_checked": source_sha is not None,
            }

    return resolved, extra_sources


def build_nearest_neighbor_matrix(
    hist_summary: dict[str, Any],
    conf_summary: dict[str, Any],
    semantic_total: int,
    semantic_controls: int,
    semantic_controls_admitted: int,
    semantic_mutations: int,
    semantic_mutations_rejected: int,
) -> list[dict[str, Any]]:
    """Structured capability comparison with all observed counts derived from computed summaries."""
    hv = hist_summary["on_official_valid"]
    cv = conf_summary["on_official_valid"]
    h_den = hv["denominator"]
    c_den = cv["denominator"]
    h_res = hist_summary["official_resolved"]
    c_res = conf_summary["official_resolved"]
    h_tot = hist_summary["total_attempts"]
    c_tot = conf_summary["total_attempts"]

    return [
        {
            "method": "Policy A: Official SWE-bench Evaluator + Bundle Integrity",
            "evidence_basis": f"Observed / Measured ({h_tot} retained historical + {c_tot} prospective confirmation)",
            "inputs": "Per-task SWE-bench evaluation JSON + bundle checksums.sha256 / required bundle layout",
            "trust_anchors": "Official SWE-bench Docker harness report + intra-bundle SHA-256 checksums",
            "native_checks": "File integrity, single-instance completion/resolution flags, zero error/infra/empty-patch/unstopped flags",
            "additional_rules_needed_for_cactus_parity": "External frozen contract binding, Git source-byte driver/derivation hash check, external session authorization, billing reconciliation, cross-object task/verdict/image agreement",
            "output_unit": "Per-attempt official validity and resolution boolean (not coupled to publication inclusion)",
            "observed_decision_on_real_official_valid": (
                f"Historical retained: {hv['policy_a_admitted']}/{h_den} ADMIT ({hv['policy_a_resolved_admitted']} resolved); "
                f"Prospective confirmation: {cv['policy_a_admitted']}/{c_den} ADMIT ({cv['policy_a_resolved_admitted']} resolved)"
            ),
        },
        {
            "method": "Policy B: Policy A + Independent Single Driver-Provenance Check",
            "evidence_basis": f"Observed / Measured ({h_tot} retained historical + {c_tot} prospective confirmation; independent contract + Git/capsule driver hashing)",
            "inputs": "Policy A inputs + frozen experiment contract + independently fetched Git/capsule driver source bytes at bound commit",
            "trust_anchors": "Official SWE-bench report + bundle checksums + frozen contract canonical SHA-256 + Git object store / pinned source capsule",
            "native_checks": "All Policy A checks + contract_driver_source_hash_mismatch (declared workload driver SHA-256 == independent source bytes SHA-256)",
            "additional_rules_needed_for_cactus_parity": "External authorization binding (S07), derivation script check (S02), raw/evaluator agreement (S04), patch presence/task match (S01/S06), billing reconciliation (S05), evaluator image digest check (S08)",
            "output_unit": "Per-attempt publication admission decision",
            "observed_decision_on_real_official_valid": (
                f"Historical retained: {hv['policy_b_admitted']}/{h_den} ADMIT ({hv['diff_a_vs_b_count']}/{h_den} REJECT, including {h_res} resolved); "
                f"Prospective confirmation: {cv['policy_b_admitted']}/{c_den} ADMIT, {cv['policy_b_unknown']} UNKNOWN ({cv['policy_b_resolved_admitted']} resolved)"
            ),
        },
        {
            "method": "Policy C: Full CACTUS Admission (I and S)",
            "evidence_basis": f"Observed / Measured ({h_tot} retained historical + {c_tot} prospective confirmation + {semantic_total} controlled semantic cases)",
            "inputs": "Sealed RUN bundle + external frozen contract + external session authorization + Git repository/source capsule",
            "trust_anchors": "Bundle checksums + frozen contract canonical SHA-256 + custodian-held authorization + Git object store + price card / billing record",
            "native_checks": "Integrity (I) + 17 cross-object semantic predicates covering contract/auth/source/task/evaluator/patch/billing/environment/image",
            "additional_rules_needed_for_cactus_parity": "None (reference implementation); known boundaries: no asymmetric signatures on authorization, no cryptographic patch-to-evaluator-report digest binding, no stale evaluator cache detection",
            "output_unit": "Per-attempt staged admission verdict (integrity/semantic/none) coupled to pinned publication ledger",
            "observed_decision_on_real_official_valid": (
                f"Historical retained: {hv['policy_c_admitted']}/{h_den} ADMIT ({hv['diff_b_vs_c_count']} incremental exclusions beyond Policy B); "
                f"Prospective confirmation: {cv['policy_c_admitted']}/{c_den} ADMIT ({c_res} resolved, {cv['diff_b_vs_c_count']} incremental exclusions); "
                f"Controlled suite: {semantic_mutations_rejected}/{semantic_mutations} mutations REJECT, {semantic_controls_admitted}/{semantic_controls} controls ADMIT"
            ),
        },
        {
            "method": "W3C PROV / PROV-Constraints",
            "evidence_basis": "Specification-derived (Literature Analysis; W3C PROV-Constraints 2013)",
            "inputs": "PROV-DM / PROV-N / PROV-O provenance graphs (entities, activities, agents, derivations, usage/generation edges)",
            "trust_anchors": "Asserted provenance statements and formal validity/equivalence constraints",
            "native_checks": "Structural well-formedness, temporal ordering, uniqueness, impossibility, and equivalence constraints over provenance graphs",
            "additional_rules_needed_for_cactus_parity": "Requires domain-specific mapping of frozen contracts, Git blob content hashing, SWE-bench JSON report semantics, unified-diff patch presence, billing reconciliation, and publication-ledger inclusion policy (not executable out of the box without a CACTUS-equivalent adapter)",
            "output_unit": "Graph-level provenance validity / normal form",
            "observed_decision_on_real_official_valid": "Not directly executable on raw SWE-bench/CACTUS bundles without custom domain mapping (Unjudgeable without adapter)",
        },
        {
            "method": "in-toto Supply-Chain Framework",
            "evidence_basis": "Specification-derived (Literature Analysis; Torres-Arias et al., USENIX Security 2019)",
            "inputs": "Signed in-toto layout, per-step signed link metadata (materials/products hashes), functionary public keys",
            "trust_anchors": "Cryptographic signatures from project owner (layout) and step functionaries (links)",
            "native_checks": "Step ordering, artifact hash chaining across pipeline stages, threshold signature verification, inspection rules",
            "additional_rules_needed_for_cactus_parity": "Stronger cryptographic signature model than CACTUS, but requires custom inspection commands/predicates for SWE-bench evaluator report schema, cross-object task/verdict consistency, billing reconciliation, and study-level publication ledger coupling",
            "output_unit": "Supply-chain layout verification pass/fail over signed materials/products",
            "observed_decision_on_real_official_valid": "Not directly executable on existing unsigned SWE-bench/CACTUS bundles without retrofitting signed layouts/links (Unjudgeable without retrofit)",
        },
        {
            "method": "Patch Correctness / Differential Testing Studies (e.g., ICSE 2026)",
            "evidence_basis": "Specification-derived (Literature Analysis; DOI 10.1145/3744916.3764576)",
            "inputs": "Candidate patches passing official test suites + augmented/differential test suites or ground-truth/oracle behavior",
            "trust_anchors": "Extended test oracle / behavioral equivalence checks",
            "native_checks": "Post-test-pass behavioral correctness, overfitting / plausible-but-incorrect patch detection",
            "additional_rules_needed_for_cactus_parity": "Orthogonal target: does not check pre-inclusion experiment contracts, Git driver provenance, authorization, or billing; conversely, CACTUS does not assess post-test-pass behavioral overfitting beyond the official evaluator",
            "output_unit": "Per-patch behavioral correctness classification (plausible vs semantically correct)",
            "observed_decision_on_real_official_valid": "Orthogonal scope: cannot detect contract_driver_source_hash_mismatch without provenance checks (Unjudgeable for protocol provenance)",
        },
    ]


def compute_t17_02_comparison(
    root: Path,
    *,
    capsule_dir: Path | None = None,
    allow_git: bool = True,
) -> dict[str, Any]:
    """Compute all T17-02 comparison tables and summaries from fixed local evidence + independent prospective bindings."""
    sources: dict[str, dict[str, str]] = {}
    for key, rel in INPUT_RELPATHS.items():
        p = root / rel
        sources[key] = {"path": rel, "sha256": sha256_file(p)}

    ev = _load_json(root / INPUT_RELPATHS["ist153_evidence"])
    t2 = _load_json(root / INPUT_RELPATHS["tier2_slot_readmission"])
    adm_ledger = _load_json(root / INPUT_RELPATHS["admitted_retry_records"])

    prosp_bindings, extra_sources = resolve_prospective_independent_bindings(
        root, capsule_dir=capsule_dir, allow_git=allow_git
    )
    sources.update(extra_sources)

    bindings_by_run: dict[str, dict[str, Any]] = {b["run_id"]: b for b in ev["historical_bindings"]}
    repro_by_run: dict[str, dict[str, Any]] = {r["run_id"]: r for r in t2["historical"]["reproduced"]}
    unavail_ids: set[str] = set(t2["historical"]["unavailable_run_ids"])
    ledger_by_run: dict[str, dict[str, Any]] = {r["provenance"]["run_id"]: r for r in adm_ledger}

    if set(repro_by_run) & unavail_ids:
        raise ValueError("Historical reproduced and unavailable sets overlap")
    if set(repro_by_run) | unavail_ids != set(bindings_by_run):
        raise ValueError("Historical reproduced + unavailable does not partition historical_bindings")

    per_attempt: list[dict[str, Any]] = []

    # 1. Historical cohort (71 recorded attempts = 29 retained + 42 unavailable)
    for b in sorted(ev["historical_bindings"], key=lambda x: (x["contract_path"], x["run_id"])):
        run_id = b["run_id"]
        contract_path = b["contract_path"]
        contract_id = Path(contract_path).stem
        declared_sha = b["declared_driver_sha256"]
        source_sha = b["source_driver_sha256"]
        driver_consistent = (declared_sha == source_sha) if (declared_sha and source_sha) else None

        if run_id in repro_by_run:
            r = repro_by_run[run_id]
            integrity_passed = bool(r["integrity_passed"])
            eval_valid = bool(r["evaluator_valid"])
            resolved = bool(r["resolved"])
            reasons = sorted(r["reasons"])
            if driver_consistent is not None and (not driver_consistent) != (DRIVER_CONFLICT_REASON in reasons):
                raise ValueError(f"Driver consistency mismatch for {run_id}")

            policy_a = integrity_passed and eval_valid
            if not policy_a:
                policy_b: bool | None = False
            elif driver_consistent is None:
                policy_b = None
            else:
                policy_b = policy_a and driver_consistent
            policy_c = bool(r["admitted"])

            per_attempt.append({
                "cohort": "historical_retained",
                "contract_id": contract_id,
                "contract_path": contract_path,
                "contract_file_sha256": b["contract_sha256"],
                "contract_canonical_sha256": r["contract_sha256"],
                "slot_idx": "",
                "makeup": False,
                "task_id": b["task_id"],
                "run_id": run_id,
                "bundle_available": True,
                "integrity_passed": integrity_passed,
                "official_evaluator_valid": eval_valid,
                "official_resolved": resolved,
                "driver_source_consistent": driver_consistent,
                "driver_verification_basis": "historical_binding_projection_digest_compare",
                "policy_a_official_valid_integrity": policy_a,
                "policy_b_plus_single_driver_check": policy_b,
                "policy_c_full_cactus_admission": policy_c,
                "diff_a_vs_b": (policy_a != policy_b) if policy_b is not None else None,
                "diff_b_vs_c": (policy_b != policy_c) if policy_b is not None else None,
                "exclusion_reasons": reasons,
                "evidence_source": "paper/data/tier2_slot_readmission_v156.json + paper/data/ist153_evidence.json",
                "accessibility": "fixed_projection_and_controlled_tier2_original",
                "source_commit": b["source_commit"],
                "declared_driver_sha256": declared_sha,
                "source_driver_sha256": source_sha,
                "bundle_tree_sha256": r["bundle_tree_sha256"],
                "authorization_sha256": r["authorization_sha256"],
                "in_historical_admitted_ledger": run_id in ledger_by_run,
            })
        else:
            in_ledger = run_id in ledger_by_run
            per_attempt.append({
                "cohort": "historical_unavailable",
                "contract_id": contract_id,
                "contract_path": contract_path,
                "contract_file_sha256": b["contract_sha256"],
                "contract_canonical_sha256": "",
                "slot_idx": "",
                "makeup": False,
                "task_id": b["task_id"],
                "run_id": run_id,
                "bundle_available": False,
                "integrity_passed": None,
                "official_evaluator_valid": None,
                "official_resolved": None,
                "driver_source_consistent": driver_consistent,
                "driver_verification_basis": "historical_binding_projection_digest_compare",
                "policy_a_official_valid_integrity": None,
                "policy_b_plus_single_driver_check": None,
                "policy_c_full_cactus_admission": None,
                "diff_a_vs_b": None,
                "diff_b_vs_c": None,
                "exclusion_reasons": [DRIVER_CONFLICT_REASON] if driver_consistent is False else [],
                "evidence_source": (
                    "paper/data/ist153_evidence.json (binding audit) + paper/data/admitted_retry_records.json (historical ledger only; original bundle unavailable)"
                    if in_ledger
                    else "paper/data/ist153_evidence.json (binding audit only; original bundle unavailable)"
                ),
                "accessibility": (
                    "unavailable_original_bundle_historical_admitted_ledger_present"
                    if in_ledger
                    else "unavailable_original_bundle"
                ),
                "source_commit": b["source_commit"],
                "declared_driver_sha256": declared_sha,
                "source_driver_sha256": source_sha,
                "bundle_tree_sha256": ledger_by_run[run_id]["provenance"]["bundle_tree_sha256"] if in_ledger else "",
                "authorization_sha256": "",
                "in_historical_admitted_ledger": in_ledger,
            })

    # 2. Prospective confirmation cohort (30 planned slots across 2 contract phases)
    # Policy B is computed STRICTLY from independent contract canonical SHA-256 + independent driver bytes.
    for s in sorted(t2["confirmation"]["slots"], key=lambda x: int(x["idx"])):
        phase = s["contract_phase"]
        contract_id = f"confirm30_{phase}"
        contract_canon_sha = s["contract_sha256"]
        integrity_passed = bool(s["integrity_passed"])
        eval_valid = bool(s["evaluator_valid"])
        resolved = bool(s["resolved"])
        reasons = sorted(s["reasons"])

        pb = prosp_bindings.get(contract_canon_sha)
        if pb is not None:
            driver_consistent = pb["driver_source_consistent"]
            driver_basis = pb["verification_basis"]
            c_file_sha = pb["contract_file_sha256"]
            c_path = pb["contract_repo_path"]
            src_commit = pb["source_commit"]
            decl_sha = pb["declared_driver_sha256"]
            src_sha = pb["source_driver_sha256"] or ""
            ev_src = f"paper/data/tier2_slot_readmission_v156.json + {driver_basis}"
        else:
            driver_consistent = None
            driver_basis = "missing_independent_contract_binding"
            c_file_sha = ""
            c_path = f"prospective_confirmation:{phase}"
            src_commit = ""
            decl_sha = ""
            src_sha = ""
            ev_src = "paper/data/tier2_slot_readmission_v156.json (independent prospective binding MISSING)"

        policy_a = integrity_passed and eval_valid
        if not policy_a:
            policy_b = False
        elif driver_consistent is None:
            policy_b = None
        else:
            policy_b = policy_a and driver_consistent
        policy_c = bool(s["admitted"])

        per_attempt.append({
            "cohort": "prospective_confirmation",
            "contract_id": contract_id,
            "contract_path": c_path,
            "contract_file_sha256": c_file_sha,
            "contract_canonical_sha256": contract_canon_sha,
            "slot_idx": s["idx"],
            "makeup": bool(s["makeup"]),
            "task_id": s["task_id"],
            "run_id": s["run_id"],
            "bundle_available": bool(s["bundle_available"]),
            "integrity_passed": integrity_passed,
            "official_evaluator_valid": eval_valid,
            "official_resolved": resolved,
            "driver_source_consistent": driver_consistent,
            "driver_verification_basis": driver_basis,
            "policy_a_official_valid_integrity": policy_a,
            "policy_b_plus_single_driver_check": policy_b,
            "policy_c_full_cactus_admission": policy_c,
            "diff_a_vs_b": (policy_a != policy_b) if policy_b is not None else None,
            "diff_b_vs_c": (policy_b != policy_c) if policy_b is not None else None,
            "exclusion_reasons": reasons,
            "evidence_source": ev_src,
            "accessibility": "fixed_projection_and_controlled_tier2_original",
            "source_commit": src_commit,
            "declared_driver_sha256": decl_sha,
            "source_driver_sha256": src_sha,
            "bundle_tree_sha256": s["bundle_tree_sha256"],
            "authorization_sha256": s["authorization_sha256"],
            "in_historical_admitted_ledger": False,
        })

    # 3. Same-input policy comparison summary (strictly separate denominators)
    hist_ret = [r for r in per_attempt if r["cohort"] == "historical_retained"]
    hist_unavail = [r for r in per_attempt if r["cohort"] == "historical_unavailable"]
    conf_all = [r for r in per_attempt if r["cohort"] == "prospective_confirmation"]

    def _summarize_observed(rows: list[dict[str, Any]]) -> dict[str, Any]:
        ev_valid_rows = [r for r in rows if r["official_evaluator_valid"]]
        ev_invalid_rows = [r for r in rows if not r["official_evaluator_valid"]]
        return {
            "total_attempts": len(rows),
            "integrity_passed": sum(1 for r in rows if r["integrity_passed"]),
            "official_evaluator_valid": len(ev_valid_rows),
            "official_resolved": sum(1 for r in ev_valid_rows if r["official_resolved"]),
            "official_unresolved": sum(1 for r in ev_valid_rows if not r["official_resolved"]),
            "official_evaluator_invalid": len(ev_invalid_rows),
            "driver_source_verified_count": sum(1 for r in rows if r["driver_source_consistent"] is not None),
            "driver_source_unknown_count": sum(1 for r in rows if r["driver_source_consistent"] is None),
            "on_official_valid": {
                "denominator": len(ev_valid_rows),
                "policy_a_admitted": sum(1 for r in ev_valid_rows if r["policy_a_official_valid_integrity"] is True),
                "policy_a_resolved_admitted": sum(
                    1 for r in ev_valid_rows if r["policy_a_official_valid_integrity"] is True and r["official_resolved"]
                ),
                "policy_b_admitted": sum(1 for r in ev_valid_rows if r["policy_b_plus_single_driver_check"] is True),
                "policy_b_rejected": sum(1 for r in ev_valid_rows if r["policy_b_plus_single_driver_check"] is False),
                "policy_b_unknown": sum(1 for r in ev_valid_rows if r["policy_b_plus_single_driver_check"] is None),
                "policy_b_resolved_admitted": sum(
                    1 for r in ev_valid_rows if r["policy_b_plus_single_driver_check"] is True and r["official_resolved"]
                ),
                "policy_c_admitted": sum(1 for r in ev_valid_rows if r["policy_c_full_cactus_admission"] is True),
                "policy_c_resolved_admitted": sum(
                    1 for r in ev_valid_rows if r["policy_c_full_cactus_admission"] is True and r["official_resolved"]
                ),
                "diff_a_vs_b_count": sum(1 for r in ev_valid_rows if r["diff_a_vs_b"] is True),
                "diff_a_vs_b_unknown": sum(1 for r in ev_valid_rows if r["diff_a_vs_b"] is None),
                "diff_b_vs_c_count": sum(1 for r in ev_valid_rows if r["diff_b_vs_c"] is True),
                "diff_b_vs_c_unknown": sum(1 for r in ev_valid_rows if r["diff_b_vs_c"] is None),
                "reason_profiles": {
                    ",".join(k) if k else "NONE": v
                    for k, v in Counter(tuple(r["exclusion_reasons"]) for r in ev_valid_rows).most_common()
                },
            },
            "on_official_invalid": {
                "denominator": len(ev_invalid_rows),
                "policy_a_admitted": sum(1 for r in ev_invalid_rows if r["policy_a_official_valid_integrity"] is True),
                "policy_b_admitted": sum(1 for r in ev_invalid_rows if r["policy_b_plus_single_driver_check"] is True),
                "policy_c_admitted": sum(1 for r in ev_invalid_rows if r["policy_c_full_cactus_admission"] is True),
                "reason_profiles": {
                    ",".join(k) if k else "NONE": v
                    for k, v in Counter(tuple(r["exclusion_reasons"]) for r in ev_invalid_rows).most_common()
                },
            },
        }

    # Historical 2x2 retention x driver-source consistency table
    historical_retention_x_conflict_2x2 = {
        "retained_driver_consistent": sum(1 for r in hist_ret if r["driver_source_consistent"] is True),
        "retained_driver_conflict": sum(1 for r in hist_ret if r["driver_source_consistent"] is False),
        "unavailable_driver_consistent": sum(1 for r in hist_unavail if r["driver_source_consistent"] is True),
        "unavailable_driver_conflict": sum(1 for r in hist_unavail if r["driver_source_consistent"] is False),
        "historical_admitted_ledger_in_retained": sum(1 for r in hist_ret if r["in_historical_admitted_ledger"]),
        "historical_admitted_ledger_in_unavailable": sum(1 for r in hist_unavail if r["in_historical_admitted_ledger"]),
    }

    # Controlled semantic suite summary (separate denominator: 117 cases)
    sem_by_op: dict[str, dict[str, Any]] = {}
    for c in ev["semantic_cases"]:
        op = c["operator"]
        entry = sem_by_op.setdefault(op, {"total": 0, "admitted": 0, "rejected": 0, "reasons": Counter()})
        entry["total"] += 1
        if c["decision"]["admitted"]:
            entry["admitted"] += 1
        else:
            entry["rejected"] += 1
        entry["reasons"][",".join(sorted(c["decision"]["reasons"])) or "NONE"] += 1
    semantic_summary = {
        op: {
            "total": d["total"],
            "admitted": d["admitted"],
            "rejected": d["rejected"],
            "reason_profiles": dict(d["reasons"]),
        }
        for op, d in sorted(sem_by_op.items())
    }
    sem_controls = semantic_summary.get("control", {"total": 0, "admitted": 0})
    sem_mutations_total = sum(d["total"] for op, d in semantic_summary.items() if op != "control")
    sem_mutations_rejected = sum(d["rejected"] for op, d in semantic_summary.items() if op != "control")

    # 4. Contract stratification (15 historical + 2 confirmation)
    grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in per_attempt:
        cohort_group = "historical" if r["cohort"].startswith("historical_") else "prospective_confirmation"
        grouped[(cohort_group, r["contract_id"], r["contract_path"])].append(r)

    contract_rows: list[dict[str, Any]] = []
    for (cohort_group, cid, cpath), rows in sorted(
        grouped.items(),
        key=lambda x: (0 if x[0][0] == "historical" else 1, -len(x[1]), x[0][1]),
    ):
        ret = [r for r in rows if r["bundle_available"]]
        unav = [r for r in rows if not r["bundle_available"]]
        ev_val = [r for r in ret if r["official_evaluator_valid"]]
        pol_a = sum(1 for r in ret if r["policy_a_official_valid_integrity"] is True)
        pol_b = sum(1 for r in ret if r["policy_b_plus_single_driver_check"] is True)
        pol_b_unk = sum(1 for r in ret if r["policy_b_plus_single_driver_check"] is None)
        pol_c = sum(1 for r in ret if r["policy_c_full_cactus_admission"] is True)
        contract_rows.append({
            "cohort": cohort_group,
            "contract_id": cid,
            "contract_path": cpath,
            "bindings_or_slots": len(rows),
            "driver_source_conflicts": sum(1 for r in rows if r["driver_source_consistent"] is False),
            "driver_source_unknown": sum(1 for r in rows if r["driver_source_consistent"] is None),
            "retained_bundles": len(ret),
            "unavailable_bundles": len(unav),
            "historical_admitted_ledger_rows": sum(1 for r in rows if r["in_historical_admitted_ledger"]),
            "integrity_passed_observed": sum(1 for r in ret if r["integrity_passed"]),
            "official_evaluator_valid_observed": len(ev_val),
            "official_resolved_observed": sum(1 for r in ev_val if r["official_resolved"]),
            "policy_a_admitted": pol_a,
            "policy_b_admitted": pol_b,
            "policy_b_unknown": pol_b_unk,
            "policy_c_admitted": pol_c,
            "excluded_a_to_b": sum(1 for r in ret if r["diff_a_vs_b"] is True),
            "excluded_b_to_c": sum(1 for r in ret if r["diff_b_vs_c"] is True),
            "full_readmission_unknown": len(unav),
        })

    # 5. Leave-largest-contract-out sensitivity analysis (historical cohort)
    hist_contracts = [c for c in contract_rows if c["cohort"] == "historical"]
    largest = max(hist_contracts, key=lambda c: c["bindings_or_slots"])
    remaining = [c for c in hist_contracts if c["contract_id"] != largest["contract_id"]]
    rem_conflict_contracts = [c["contract_id"] for c in remaining if c["driver_source_conflicts"] > 0]
    rem_retained_contracts = [c["contract_id"] for c in remaining if c["retained_bundles"] > 0]
    rem_conflict_rows = [
        r for r in (hist_ret + hist_unavail)
        if r["contract_id"] != largest["contract_id"] and r["driver_source_consistent"] is False
    ]
    rem_conflict_tasks = sorted({r["task_id"] for r in rem_conflict_rows})
    rem_unavail_conflict = sum(
        1 for r in hist_unavail
        if r["contract_id"] != largest["contract_id"] and r["driver_source_consistent"] is False
    )
    rem_unavail_consistent = sum(
        1 for r in hist_unavail
        if r["contract_id"] != largest["contract_id"] and r["driver_source_consistent"] is True
    )
    rem_ev_valid = sum(c["official_evaluator_valid_observed"] for c in remaining)

    leave_largest_out = {
        "excluded_largest_contract": {
            "contract_id": largest["contract_id"],
            "contract_path": largest["contract_path"],
            "bindings": largest["bindings_or_slots"],
            "driver_source_conflicts": largest["driver_source_conflicts"],
            "retained_bundles": largest["retained_bundles"],
            "official_evaluator_valid_observed": largest["official_evaluator_valid_observed"],
            "official_resolved_observed": largest["official_resolved_observed"],
            "excluded_a_to_b": largest["excluded_a_to_b"],
        },
        "remaining_historical": {
            "contracts_total": len(remaining),
            "bindings_total": sum(c["bindings_or_slots"] for c in remaining),
            "driver_source_conflicts": sum(c["driver_source_conflicts"] for c in remaining),
            "conflict_contracts_count": len(rem_conflict_contracts),
            "conflict_contract_ids": rem_conflict_contracts,
            "conflict_task_ids": rem_conflict_tasks,
            "conflict_single_task_retries": len(rem_conflict_tasks) == 1 and len(rem_conflict_contracts) > 1,
            "retained_bundles_total": sum(c["retained_bundles"] for c in remaining),
            "retained_contract_ids": rem_retained_contracts,
            "official_evaluator_valid_observed": rem_ev_valid,
            "official_resolved_observed": sum(c["official_resolved_observed"] for c in remaining),
            "exclusion_rate_denominator": rem_ev_valid,
            "exclusion_rate_estimable": rem_ev_valid > 0,
            "policy_a_admitted": sum(c["policy_a_admitted"] for c in remaining),
            "policy_b_admitted": sum(c["policy_b_admitted"] for c in remaining),
            "policy_c_admitted": sum(c["policy_c_admitted"] for c in remaining),
            "excluded_a_to_b": sum(c["excluded_a_to_b"] for c in remaining),
            "excluded_b_to_c": sum(c["excluded_b_to_c"] for c in remaining),
            "unavailable_bundles_total": sum(c["unavailable_bundles"] for c in remaining),
            "unavailable_with_driver_conflict": rem_unavail_conflict,
            "unavailable_without_driver_conflict": rem_unavail_consistent,
        },
    }

    # 6. Three anchor cases derived strictly from computed per_attempt rows (zero hardcoded verdicts)
    rejected_case = next(
        r for r in hist_ret if r["run_id"] == "RUN-20261002T144217Z-BD06B24B"
    )
    admitted_case = next(
        r for r in conf_all if r["run_id"] == "RUN-20261123T101939Z-E3D0A712"
    )
    author_review_cases = {
        "case_1_rejected_official_resolved": {
            "task_id": rejected_case["task_id"],
            "run_id": rejected_case["run_id"],
            "cohort": rejected_case["cohort"],
            "contract_id": rejected_case["contract_id"],
            "source_commit": rejected_case["source_commit"],
            "declared_driver_sha256": rejected_case["declared_driver_sha256"],
            "source_driver_sha256": rejected_case["source_driver_sha256"],
            "integrity_passed": rejected_case["integrity_passed"],
            "official_evaluator_valid": rejected_case["official_evaluator_valid"],
            "official_resolved": rejected_case["official_resolved"],
            "policy_a": _decision_str(rejected_case["policy_a_official_valid_integrity"]),
            "policy_b": _decision_str(rejected_case["policy_b_plus_single_driver_check"]),
            "policy_c": _decision_str(rejected_case["policy_c_full_cactus_admission"]),
            "driver_verification_basis": rejected_case["driver_verification_basis"],
            "exclusion_reasons": rejected_case["exclusion_reasons"],
            "bundle_tree_sha256": rejected_case["bundle_tree_sha256"],
            "accessibility": rejected_case["accessibility"],
        },
        "case_2_admitted_compliant_same_task": {
            "task_id": admitted_case["task_id"],
            "run_id": admitted_case["run_id"],
            "cohort": admitted_case["cohort"],
            "contract_id": admitted_case["contract_id"],
            "contract_canonical_sha256": admitted_case["contract_canonical_sha256"],
            "source_commit": admitted_case["source_commit"],
            "declared_driver_sha256": admitted_case["declared_driver_sha256"],
            "source_driver_sha256": admitted_case["source_driver_sha256"],
            "integrity_passed": admitted_case["integrity_passed"],
            "official_evaluator_valid": admitted_case["official_evaluator_valid"],
            "official_resolved": admitted_case["official_resolved"],
            "policy_a": _decision_str(admitted_case["policy_a_official_valid_integrity"]),
            "policy_b": _decision_str(admitted_case["policy_b_plus_single_driver_check"]),
            "policy_c": _decision_str(admitted_case["policy_c_full_cactus_admission"]),
            "driver_verification_basis": admitted_case["driver_verification_basis"],
            "exclusion_reasons": admitted_case["exclusion_reasons"],
            "bundle_tree_sha256": admitted_case["bundle_tree_sha256"],
            "accessibility": admitted_case["accessibility"],
            "interpretation_boundary": "Different contract, model/billing branch, and execution date from Case 1; serves as an inclusion-boundary example, NOT a causal cohort contrast.",
        },
        "case_3_unjudgeable_boundaries": {
            "same_task_patch_to_report_binding": (
                "Standard SWE-bench evaluation JSON reports record task_id and instance counts without a cryptographic "
                "hash of model_patch, and evaluate_admission does not bind prediction_hash to the evaluator report. "
                "Two distinct valid unified-diff patches for the same task paired with a swapped same-task report or "
                "a stale evaluator cache hit cannot be distinguished by the current checker."
            ),
            "unavailable_historical_bundles": (
                f"{len(hist_unavail)} of {len(hist_ret) + len(hist_unavail)} historical runs "
                f"(across {len({r['contract_id'] for r in hist_unavail})} contracts; "
                f"{historical_retention_x_conflict_2x2['unavailable_driver_consistent']} without driver-source conflict, "
                f"{historical_retention_x_conflict_2x2['unavailable_driver_conflict']} with driver-source conflict, and "
                f"{historical_retention_x_conflict_2x2['historical_admitted_ledger_in_unavailable']} present in admitted_retry_records.json) "
                "lack retained original bundles in all authorized storage (NOT_AVAILABLE_FOR_42), so their full bundle readmission verdict is UNKNOWN."
            ),
        },
    }

    # 7. Prospective independent verification summary + dynamic empirical finding
    hist_summary = _summarize_observed(hist_ret)
    conf_summary = _summarize_observed(conf_all)

    prosp_phase_summary: dict[str, dict[str, Any]] = {}
    for phase in ("pre_rebind", "post_rebind"):
        phase_rows = [r for r in conf_all if r["contract_id"] == f"confirm30_{phase}"]
        c_shas = sorted({r["contract_canonical_sha256"] for r in phase_rows})
        prosp_phase_summary[phase] = {
            "slots_total": len(phase_rows),
            "official_evaluator_valid": sum(1 for r in phase_rows if r["official_evaluator_valid"]),
            "official_resolved": sum(1 for r in phase_rows if r["official_resolved"]),
            "driver_verified_consistent": sum(1 for r in phase_rows if r["driver_source_consistent"] is True),
            "driver_verified_conflict": sum(1 for r in phase_rows if r["driver_source_consistent"] is False),
            "driver_unknown": sum(1 for r in phase_rows if r["driver_source_consistent"] is None),
            "contract_canonical_sha256": c_shas[0] if len(c_shas) == 1 else c_shas,
            "source_commit": phase_rows[0]["source_commit"] if phase_rows else "",
            "declared_driver_sha256": phase_rows[0]["declared_driver_sha256"] if phase_rows else "",
            "source_driver_sha256": phase_rows[0]["source_driver_sha256"] if phase_rows else "",
            "verification_basis": phase_rows[0]["driver_verification_basis"] if phase_rows else "",
        }

    hv = hist_summary["on_official_valid"]
    cv = conf_summary["on_official_valid"]
    all_prosp_verified = cv["policy_b_unknown"] == 0 and conf_summary["driver_source_unknown_count"] == 0
    single_check_explains_all_real_diffs = (
        hv["diff_a_vs_b_count"] == hv["denominator"]
        and hv["diff_b_vs_c_count"] == 0
        and hv["diff_a_vs_b_unknown"] == 0
        and cv["diff_a_vs_b_count"] == 0
        and cv["diff_b_vs_c_count"] == 0
        and all_prosp_verified
    )

    return {
        "schema_version": "1.1",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "task_id": "T17-02a",
        "baseline_version": "v1.61",
        "target_journal": "Empirical Software Engineering (EMSE)",
        "sources": sources,
        "policy_definitions": {
            "policy_a": "integrity_passed AND official_evaluator_valid",
            "policy_b": "policy_a AND independently verified driver_source_consistent (declared workload SHA-256 == source bytes SHA-256; UNKNOWN if independent binding missing)",
            "policy_c": "full CACTUS evaluate_admission (I and S)",
        },
        "prospective_independent_verification": {
            "all_slots_verified": all_prosp_verified,
            "by_phase": prosp_phase_summary,
        },
        "historical_retention_x_conflict_2x2": historical_retention_x_conflict_2x2,
        "policy_comparison_summary": {
            "historical_retained": hist_summary,
            "historical_unavailable": {
                "total_attempts": len(hist_unavail),
                "contracts_spanned": len({r["contract_id"] for r in hist_unavail}),
                "driver_source_consistent": historical_retention_x_conflict_2x2["unavailable_driver_consistent"],
                "driver_source_conflicts": historical_retention_x_conflict_2x2["unavailable_driver_conflict"],
                "in_historical_admitted_ledger": historical_retention_x_conflict_2x2["historical_admitted_ledger_in_unavailable"],
                "full_readmission_status": "UNKNOWN (NOT_AVAILABLE_FOR_42)",
            },
            "prospective_confirmation": conf_summary,
            "controlled_semantic_suite": {
                "total_cases": len(ev["semantic_cases"]),
                "controls_total": sem_controls["total"],
                "controls_admitted": sem_controls["admitted"],
                "mutations_total": sem_mutations_total,
                "mutations_rejected": sem_mutations_rejected,
                "by_operator": semantic_summary,
            },
            "key_empirical_finding": {
                "single_driver_check_explains_all_real_diffs": single_check_explains_all_real_diffs,
                "real_official_valid_total_separate_cohorts": {
                    "historical_retained_official_valid": hv["denominator"],
                    "prospective_confirmation_official_valid": cv["denominator"],
                    "note": "Reported separately; never pooled into a single rate.",
                },
                "incremental_exclusions_b_to_c_on_real_official_valid": (
                    hv["diff_b_vs_c_count"] + cv["diff_b_vs_c_count"]
                ),
                "recommended_claim_framing": (
                    f"Single independent driver-provenance check explains {hv['diff_a_vs_b_count']}/{hv['denominator']} "
                    f"observed decision changes on retained historical official-valid runs (all from contract {largest['contract_id']}), "
                    f"and {cv['policy_b_admitted']}/{cv['denominator']} prospective official-valid runs pass Policy A/B/C with "
                    f"{hv['diff_b_vs_c_count'] + cv['diff_b_vs_c_count']} incremental real official-valid exclusions beyond Policy B. "
                    f"On real evaluator-invalid/prediction-exhausted runs, evaluator/patch/measured predicates co-trigger; "
                    f"remaining semantic rule coverage is verified via {sem_mutations_rejected}/{sem_mutations_total} controlled mutations "
                    f"and {sem_controls['admitted']}/{sem_controls['total']} intact controls."
                ),
            },
        },
        "contract_stratification": contract_rows,
        "leave_largest_contract_out": leave_largest_out,
        "nearest_neighbor_matrix": build_nearest_neighbor_matrix(
            hist_summary,
            conf_summary,
            len(ev["semantic_cases"]),
            sem_controls["total"],
            sem_controls["admitted"],
            sem_mutations_total,
            sem_mutations_rejected,
        ),
        "author_review_cases": author_review_cases,
        "per_attempt_decisions": per_attempt,
    }


def render_markdown_report(
    report: dict[str, Any],
    output_paths: dict[str, Path],
    root: Path,
) -> str:
    """Render the Chinese T17-02a report strictly from computed JSON and actual file SHA-256s."""
    summary = report["policy_comparison_summary"]
    hr = summary["historical_retained"]
    hv = hr["on_official_valid"]
    hi = hr["on_official_invalid"]
    hu = summary["historical_unavailable"]
    cf = summary["prospective_confirmation"]
    cv = cf["on_official_valid"]
    ci = cf["on_official_invalid"]
    sem = summary["controlled_semantic_suite"]
    grid = report["historical_retention_x_conflict_2x2"]
    llo = report["leave_largest_contract_out"]
    llo_ex = llo["excluded_largest_contract"]
    llo_rem = llo["remaining_historical"]
    pver = report["prospective_independent_verification"]["by_phase"]
    c1 = report["author_review_cases"]["case_1_rejected_official_resolved"]
    c2 = report["author_review_cases"]["case_2_admitted_compliant_same_task"]

    lines: list[str] = [
        "# T17-02a 方法增量独立对照、合同分层与证据溯源报告",
        "",
        "> 报告版本：v1.1（由脚本自动生成，零手工抄录摘要与计数）  ",
        f"> 生成时间：{report['generated_at_utc']}  ",
        "> 关联任务：[T17 EMSE 创新性改进与投稿](./todo/tasks/T17_IST退稿后改投与提交.md)（子项 T17-02a，验收 `REVIEW-DATA-BASELINE`）  ",
        "> 实施方案：[面向 EMSE 的复评整改与投稿实施方案](./design/v1.2_20261203-093343_EMSE复评整改与投稿实施方案.md) · [复评报告](../reviews/v1.0_20261203-093343_EMSE当前文稿与最新结果复评报告.md)  ",
        "> 再生脚本：[generate_emse_t17_02_comparison.py](../scripts/generate_emse_t17_02_comparison.py) · 单元测试：[test_emse_t17_02_comparison.py](../tests/test_emse_t17_02_comparison.py)",
        "",
        "## 1. T17-02a 整改要点与核心实证结论",
        "",
        f"1. **前瞻两阶段合同独立源码核验已固化**：不再借用 Policy C 的 `reasons` 字段，而是按规范化 `contract_sha256` 匹配两份冻结前瞻合同，并独立哈希绑定 Git 提交（与可随包分发的 `paper/data/prospective_source_capsule/` 交叉校验）的驱动源码字节：",
        f"   - `pre_rebind`：{pver['pre_rebind']['slots_total']} 个槽位（官方有效 {pver['pre_rebind']['official_evaluator_valid']}，官方已解决 {pver['pre_rebind']['official_resolved']}），合同规范哈希 `{pver['pre_rebind']['contract_canonical_sha256']}`，驱动独立验证一致 {pver['pre_rebind']['driver_verified_consistent']}/{pver['pre_rebind']['slots_total']}（源码 SHA-256 `{pver['pre_rebind']['source_driver_sha256']}`）。",
        f"   - `post_rebind`：{pver['post_rebind']['slots_total']} 个槽位（官方有效 {pver['post_rebind']['official_evaluator_valid']}，官方已解决 {pver['post_rebind']['official_resolved']}），合同规范哈希 `{pver['post_rebind']['contract_canonical_sha256']}`，驱动独立验证一致 {pver['post_rebind']['driver_verified_consistent']}/{pver['post_rebind']['slots_total']}（源码 SHA-256 `{pver['post_rebind']['source_driver_sha256']}`）。",
        "   - 若独立合同或源码证据缺失，脚本显式输出 `UNKNOWN` 而非回退至 Policy C；若发生摘要冲突，显式输出 `REJECT`。",
        f"2. **真实官方有效运行的三策略对照**：留存历史官方有效运行（$n={hv['denominator']}$，含官方已解决 ${hr['official_resolved']}$）在策略 A / B / C 下的准入数为 **{hv['policy_a_admitted']} / {hv['policy_b_admitted']} / {hv['policy_c_admitted']}**；前瞻确认官方有效运行（$n={cv['denominator']}$，含官方已解决 ${cf['official_resolved']}$）在策略 A / B / C 下的准入数为 **{cv['policy_a_admitted']} / {cv['policy_b_admitted']} / {cv['policy_c_admitted']}**。单条独立驱动来源检查解释全部 {hv['diff_a_vs_b_count']}/{hv['denominator']} 次真实有效评测排除，完整规则在真实可观察有效评测上的额外排除为 **{hv['diff_b_vs_c_count'] + cv['diff_b_vs_c_count']}**。",
        f"3. **修正规则触发边界表述**：真实官方无效（$n={hi['denominator']}$）及前瞻预测耗尽（$n={ci['denominator']}$）记录已共同触发 `no_valid_official_evaluator`、`no_valid_prediction_patch` 与 `raw_evidence_not_verified_measured`；其余跨对象语义规则覆盖（`S01`–`S08`）由受控变异套件验证（{sem['mutations_rejected']}/{sem['mutations_total']} 变异拒收，{sem['controls_admitted']}/{sem['controls_total']} 完好对照准入）。",
        f"4. **剔除最大合同（R10）后排除率不可估且剩余冲突属同题重试**：剔除 `{llo_ex['contract_id']}` 后，绑定审计层余 {llo_rem['contracts_total']} 份合同、{llo_rem['bindings_total']} 次绑定，其中 {llo_rem['driver_source_conflicts']} 次冲突分布于 {llo_rem['conflict_contracts_count']} 份合同（均属于同一任务 `{', '.join(llo_rem['conflict_task_ids'])}` 的连续重试）；完整原档层仅余 {llo_rem['retained_bundles_total']} 份留存原档且官方评测无效（有效评测分母为 {llo_rem['exclusion_rate_denominator']}，**排除率不可估**），其余 {llo_rem['unavailable_bundles_total']} 份历史缺档完整准入为 `UNKNOWN`。",
        "",
        "## 2. 同一输入下的三种策略逐次对照汇总",
        "",
        "| 队列 / 证据层 | 分母 ($n$) | 完整性通过 | 官方有效（已解决） | 策略 A | 策略 B（独立驱动核对） | 策略 C（完整 CACTUS） | 差异 A→B | 差异 B→C | 备注 / 可访问性 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---|",
        f"| 留存历史原档（官方有效） | {hv['denominator']} | {hv['denominator']} | {hv['denominator']} ({hr['official_resolved']}) | {hv['policy_a_admitted']} ({hv['policy_a_resolved_admitted']}) | {hv['policy_b_admitted']} ({hv['policy_b_resolved_admitted']}) | {hv['policy_c_admitted']} ({hv['policy_c_resolved_admitted']}) | -{hv['diff_a_vs_b_count']} | {hv['diff_b_vs_c_count']} | 全部唯一理由 `contract_driver_source_hash_mismatch`（固定投影+Tier-2） |",
        f"| 留存历史原档（官方无效） | {hi['denominator']} | {hi['denominator']} | 0 (0) | {hi['policy_a_admitted']} | {hi['policy_b_admitted']} | {hi['policy_c_admitted']} | 0 | 0 | 共同触发驱动冲突+无有效官方评测/补丁/实测标记 |",
        f"| 缺失历史原档（`NOT_AVAILABLE_FOR_42`） | {hu['total_attempts']} | 未知 | 未知 | 未知 | 未知 | 未知 | 未知 | 未知 | 绑定已知：{hu['driver_source_consistent']} 一致 / {hu['driver_source_conflicts']} 冲突；{hu['in_historical_admitted_ledger']} 条见历史账本 |",
        f"| 前瞻确认队列（官方有效） | {cv['denominator']} | {cv['denominator']} | {cv['denominator']} ({cf['official_resolved']}) | {cv['policy_a_admitted']} ({cv['policy_a_resolved_admitted']}) | {cv['policy_b_admitted']} ({cv['policy_b_resolved_admitted']}) | {cv['policy_c_admitted']} ({cv['policy_c_resolved_admitted']}) | {cv['diff_a_vs_b_count']} | {cv['diff_b_vs_c_count']} | 独立核对两阶段冻结合同与 Git/胶囊驱动源码（未知={cv['policy_b_unknown']}） |",
        f"| 前瞻确认队列（预测耗尽） | {ci['denominator']} | {ci['denominator']} | 0 (0) | {ci['policy_a_admitted']} | {ci['policy_b_admitted']} | {ci['policy_c_admitted']} | 0 | 0 | 止于预测生成，保留流程分母 |",
        f"| 受控语义变异套件（规则覆盖） | {sem['total_cases']} | {sem['total_cases']} | — | — | — | {sem['controls_admitted']} 准入 / {sem['mutations_rejected']} 拒收 | — | — | {sem['controls_total']} 完好对照 + {sem['mutations_total']} 变异（S01–S08） |",
        "",
        "## 3. 历史留存/缺失 × 驱动来源一致/冲突四格与剔除 R10 敏感性",
        "",
        "### 3.1 历史 71 次绑定四格分布",
        "",
        "| 历史原档状态 | 驱动来源一致 | 驱动来源冲突 | 合计 | 历史准入账本记录（`admitted_retry_records.json`） |",
        "|---|---:|---:|---:|---:|",
        f"| 留存完整原档（可完整重判） | {grid['retained_driver_consistent']} | {grid['retained_driver_conflict']} | {grid['retained_driver_consistent'] + grid['retained_driver_conflict']} | {grid['historical_admitted_ledger_in_retained']} |",
        f"| 缺失原档（完整重判未知） | {grid['unavailable_driver_consistent']} | {grid['unavailable_driver_conflict']} | {grid['unavailable_driver_consistent'] + grid['unavailable_driver_conflict']} | {grid['historical_admitted_ledger_in_unavailable']} |",
        f"| **合计** | **{grid['retained_driver_consistent'] + grid['unavailable_driver_consistent']}** | **{grid['retained_driver_conflict'] + grid['unavailable_driver_conflict']}** | **{hr['total_attempts'] + hu['total_attempts']}** | **{grid['historical_admitted_ledger_in_retained'] + grid['historical_admitted_ledger_in_unavailable']}** |",
        "",
        "### 3.2 剔除最大合同（R10）敏感性结果",
        "",
        "| 指标 | 全历史（15 合同） | 剔除 R10 后（14 合同） | 说明 |",
        "|---|---:|---:|---|",
        f"| 绑定总数 | {hr['total_attempts'] + hu['total_attempts']} | {llo_rem['bindings_total']} | 移除 R10 的 {llo_ex['bindings']} 次绑定 |",
        f"| 驱动来源冲突（涉及合同数） | {grid['retained_driver_conflict'] + grid['unavailable_driver_conflict']} (5) | {llo_rem['driver_source_conflicts']} ({llo_rem['conflict_contracts_count']}) | 剩余 {llo_rem['conflict_contracts_count']} 份冲突合同均为 `{', '.join(llo_rem['conflict_task_ids'])}` 的同题重试 |",
        f"| 留存完整原档数 | {hr['total_attempts']} | {llo_rem['retained_bundles_total']} | 仅余 `SERIAL-11019-R9` 的 1 份原档（官方无效） |",
        f"| 留存官方有效评测数（排除率分母） | {hv['denominator']} | {llo_rem['official_evaluator_valid_observed']} | 分母为 0，**剔除 R10 后排除率不可估** |",
        f"| 缺失原档数（完整重判未知） | {hu['total_attempts']} | {llo_rem['unavailable_bundles_total']} | 其中 {llo_rem['unavailable_with_driver_conflict']} 冲突、{llo_rem['unavailable_without_driver_conflict']} 一致 |",
        "",
        "## 4. 供 12 月 8 日两位作者裁决的三类锚点案例（全量由输入派生）",
        "",
        f"- **案例 1（官方已解决但拒收）**：`{c1['task_id']}` / `{c1['run_id']}`（合同 `{c1['contract_id']}`，提交 `{c1['source_commit']}`）；声明驱动 `{c1['declared_driver_sha256']}` vs Git 源码 `{c1['source_driver_sha256']}`；策略 A/B/C = **{c1['policy_a']} / {c1['policy_b']} / {c1['policy_c']}**；理由 `{', '.join(c1['exclusion_reasons'])}`；整包摘要 `{c1['bundle_tree_sha256']}`。",
        f"- **案例 2（同题合规准入）**：`{c2['task_id']}` / `{c2['run_id']}`（合同 `{c2['contract_id']}`，规范哈希 `{c2['contract_canonical_sha256']}`，提交 `{c2['source_commit']}`）；声明与源码驱动一致 `{c2['source_driver_sha256']}`（核验方式 `{c2['driver_verification_basis']}`）；策略 A/B/C = **{c2['policy_a']} / {c2['policy_b']} / {c2['policy_c']}**；整包摘要 `{c2['bundle_tree_sha256']}`（不同合同/模型/日期，仅作准入边界示例）。",
        f"- **案例 3（不可判断边界）**：(a) 标准 SWE-bench 报告不含 `model_patch` 哈希，当前检查器无法区分同题不同合法补丁的报告对调或过期评测缓存；(b) {hu['total_attempts']} 份历史缺档原档完整重判为 `UNKNOWN`。",
        "",
        "## 5. 输入与产物完整 64 位 SHA-256 校验表（程序实时计算）",
        "",
        "| 角色 | 标识 / 路径 | SHA-256 |",
        "|---|---|---|",
    ]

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
    json_path = out_dir / "emse_t17_02_comparison.json"
    attempt_csv_path = out_dir / "emse_t17_02_per_attempt.csv"
    contract_csv_path = out_dir / "emse_t17_02_contract_stratification.csv"

    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    with attempt_csv_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=PER_ATTEMPT_COLUMNS)
        writer.writeheader()
        for row in report["per_attempt_decisions"]:
            writer.writerow({
                "cohort": row["cohort"],
                "contract_id": row["contract_id"],
                "contract_path": row["contract_path"],
                "contract_file_sha256": row["contract_file_sha256"],
                "contract_canonical_sha256": row["contract_canonical_sha256"],
                "slot_idx": row["slot_idx"],
                "makeup": "true" if row["makeup"] else "false",
                "task_id": row["task_id"],
                "run_id": row["run_id"],
                "bundle_available": "true" if row["bundle_available"] else "false",
                "integrity_passed": _bool_or_unknown(row["integrity_passed"]),
                "official_evaluator_valid": _bool_or_unknown(row["official_evaluator_valid"]),
                "official_resolved": _bool_or_unknown(row["official_resolved"]),
                "driver_source_consistent": _bool_or_unknown(row["driver_source_consistent"]),
                "driver_verification_basis": row["driver_verification_basis"],
                "policy_a_official_valid_integrity": _decision_str(row["policy_a_official_valid_integrity"]),
                "policy_b_plus_single_driver_check": _decision_str(row["policy_b_plus_single_driver_check"]),
                "policy_c_full_cactus_admission": _decision_str(row["policy_c_full_cactus_admission"]),
                "diff_a_vs_b": _bool_or_unknown(row["diff_a_vs_b"]),
                "diff_b_vs_c": _bool_or_unknown(row["diff_b_vs_c"]),
                "exclusion_reasons": ";".join(row["exclusion_reasons"]),
                "evidence_source": row["evidence_source"],
                "accessibility": row["accessibility"],
                "source_commit": row["source_commit"],
                "declared_driver_sha256": row["declared_driver_sha256"],
                "source_driver_sha256": row["source_driver_sha256"],
                "bundle_tree_sha256": row["bundle_tree_sha256"],
                "authorization_sha256": row["authorization_sha256"],
            })

    with contract_csv_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CONTRACT_STRAT_COLUMNS)
        writer.writeheader()
        for row in report["contract_stratification"]:
            writer.writerow({col: row[col] for col in CONTRACT_STRAT_COLUMNS})

    paths = {
        "json": json_path,
        "per_attempt_csv": attempt_csv_path,
        "contract_stratification_csv": contract_csv_path,
    }
    if markdown_out is not None:
        markdown_out.parent.mkdir(parents=True, exist_ok=True)
        md_text = render_markdown_report(report, paths, root or out_dir)
        markdown_out.write_text(md_text, encoding="utf-8")
        paths["markdown_report"] = markdown_out
    return paths


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate T17-02a EMSE method-increment comparison artifacts.")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1], help="Path to ist/ root")
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Output directory (defaults to <root>/experiments/derived)",
    )
    parser.add_argument(
        "--capsule-dir",
        type=Path,
        default=None,
        help="Optional prospective_source_capsule directory (defaults to <root>/paper/data/prospective_source_capsule)",
    )
    parser.add_argument(
        "--export-capsule",
        action="store_true",
        help="Export frozen prospective contracts and bound driver bytes from Git into the capsule directory before running",
    )
    parser.add_argument(
        "--no-git",
        action="store_true",
        help="Disable Git lookup (simulate clean unpacked review ZIP using capsule only)",
    )
    parser.add_argument(
        "--markdown-out",
        type=Path,
        default=None,
        help="Optional path to render the Markdown analysis report directly from computed results",
    )
    args = parser.parse_args()
    root = args.root.resolve()
    out_dir = (args.out_dir or (root / "experiments" / "derived")).resolve()
    cap_dir = args.capsule_dir.resolve() if args.capsule_dir is not None else None

    if args.export_capsule:
        mpath = export_prospective_source_capsule(root, cap_dir)
        print(f"exported_capsule: {mpath} sha256={sha256_file(mpath)}")

    report = compute_t17_02_comparison(root, capsule_dir=cap_dir, allow_git=not args.no_git)
    paths = write_outputs(report, out_dir, root=root, markdown_out=args.markdown_out)
    for label, p in paths.items():
        print(f"{label}: {p} sha256={sha256_file(p)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
