"""Tier-2 controlled original RUN re-admission CLI v2 (EMSE v3.0: adds --mode repeat12 covering 29+30+12=71 retained originals).

Preserves frozen `scripts/verify_tier2_readmission.py` untouched for backward compatibility with
`paper/data/tier2_slot_readmission_v156.json`.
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

from cactus.governance.admission import evaluate_admission  # noqa: E402
from cactus.governance.admission_v2 import evaluate_admission_v2  # noqa: E402
from scripts import verify_tier2_readmission as v1_verifier  # noqa: E402

REPEAT12_CONTRACT_REL = Path("experiments/contracts/EXP-CACTUS-SWEBENCH-T07-REPEAT12-OFFICIAL-FLASH-20261123T133155Z.json")
REPEAT12_AUTH_REL = Path("experiments/contracts/EXP-CACTUS-SWEBENCH-T07-REPEAT12-OFFICIAL-FLASH-20261123T133155Z.session_authorization.json")
REPEAT12_CAPSULE_REL = Path("paper/data/repeat12_policy_capsule/repeat12_sanitized_input.json")


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_repeat12(root: Path, archive_roots: list[Path], output: Path) -> int:
    if output.exists():
        raise FileExistsError(f"Refusing to overwrite existing receipt: {output}")

    capsule = json.loads((root / REPEAT12_CAPSULE_REL).read_text(encoding="utf-8"))
    contract_path = root / REPEAT12_CONTRACT_REL
    auth_path = root / REPEAT12_AUTH_REL

    expected_run_ids = [s["run_id"] for s in capsule["slots"]]
    found_runs: dict[str, Path] = {}
    for aroot in archive_roots:
        if not aroot.is_dir():
            continue
        for rid in expected_run_ids:
            if rid in found_runs:
                continue
            direct = aroot / rid
            if (direct / "run_manifest.json").is_file():
                found_runs[rid] = direct
                continue
            matches = [p.parent for p in aroot.rglob("run_manifest.json") if p.parent.name == rid]
            if len(matches) == 1:
                found_runs[rid] = matches[0]

    reproduced: list[dict[str, Any]] = []
    missing_ids: list[str] = []
    failures: list[str] = []

    if not found_runs:
        verdict, exit_code = "NO_ARCHIVES", 4
        missing_ids = list(expected_run_ids)
    elif not contract_path.is_file() or not auth_path.is_file():
        verdict, exit_code = "PARTIAL", 3
        missing_ids = [rid for rid in expected_run_ids if rid not in found_runs]
        failures.append("missing_repeat12_contract_or_authorization")
    else:
        contract = json.loads(contract_path.read_text(encoding="utf-8"))
        auth = json.loads(auth_path.read_text(encoding="utf-8"))
        repo_root = root.parent
        for slot in capsule["slots"]:
            rid = slot["run_id"]
            if rid not in found_runs:
                missing_ids.append(rid)
                continue
            bdir = found_runs[rid]
            dec_v1 = evaluate_admission(repo_root, bdir, contract, authorization=auth)
            dec_v2 = evaluate_admission_v2(
                repo_root, bdir, contract, authorization=auth, strict_witness=False
            )
            if bool(dec_v1["admitted"]) != bool(slot["legacy_frozen_admitted"]):
                failures.append(f"v1_verdict_drift:{rid}")
            reproduced.append({
                "idx": slot["idx"],
                "task_id": slot["task_id"],
                "run_id": rid,
                "evaluator_valid": bool(dec_v1["evaluator_valid"]),
                "resolved": bool(dec_v1["resolved"]),
                "v1_admitted": bool(dec_v1["admitted"]),
                "v1_reasons": sorted(dec_v1["reasons"]),
                "v2_verdict3": dec_v2["verdict3"],
                "v2_admitted": bool(dec_v2["admitted"]),
                "v2_audit_notes": sorted(dec_v2["audit_notes"]),
            })
        if failures:
            verdict, exit_code = "FAIL", 1
        elif missing_ids:
            verdict, exit_code = "PARTIAL", 3
        else:
            verdict, exit_code = "PASS", 0

    receipt = {
        "schema_version": "2.1",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": "repeat12",
        "verdict": verdict,
        "exit_code": exit_code,
        "expected_required_count": len(expected_run_ids),
        "reproduced_count": len(reproduced),
        "missing_required_ids": missing_ids,
        "failures": failures,
        "admission_v1_sha256": _sha256_file(root / "src/cactus/governance/admission.py"),
        "admission_v2_sha256": _sha256_file(root / "src/cactus/governance/admission_v2.py"),
        "slots": reproduced,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(receipt, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return exit_code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--mode",
        choices=("paired", "historical", "confirm", "all", "repeat12"),
        required=True,
    )
    parser.add_argument("--archive-root", action="append", type=Path, default=[])
    parser.add_argument("--extra-auth", action="append", type=Path, default=[])
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)

    if args.mode == "repeat12":
        return verify_repeat12(ROOT, args.archive_root, args.output)

    # Delegate standard modes to frozen v1 verifier
    fwd = ["--mode", args.mode, "--output", str(args.output)]
    for ar in args.archive_root:
        fwd.extend(["--archive-root", str(ar)])
    for ea in args.extra_auth:
        fwd.extend(["--extra-auth", str(ea)])
    return v1_verifier.main(fwd)


if __name__ == "__main__":
    raise SystemExit(main())
