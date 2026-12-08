# Tier-2 Controlled Original Archive Re-Admission Guide (EMSE v4.1)

> Document version: EMSE v4.1  
> Updated: 2026-12-07T14:20:00Z  
> Applies to: CACTUS EMSE v4.1 submission version (paired with sanitized Tier-1 review artifact)

## Scope and Frozen Expected Sets

The Tier-1 review ZIP bundles the pinned expected-set manifest (`paper/data/tier2_expected_sets.json`), the sanitized per-slot Tier-2 receipt (`paper/data/tier2_slot_readmission_v156.json`), the portable independent prospective source capsule (`paper/data/prospective_source_capsule/`), the de-identified Repeat-12 capsule (`paper/data/repeat12_policy_capsule/`), the bidirectional v2 witness suite capsule (`paper/data/v2_witness_suite_capsule/`), the zero-redistribution public ecosystem audit capsule (`paper/data/public_ecosystem_capsule/`), and both frozen `src/cactus/governance/admission.py` (v1) and candidate `src/cactus/governance/admission_v2.py` (v2). Reviewers can deterministically regenerate all derived comparisons, baseline tables, public-ecosystem tables, figures, and the manuscript PDF strictly offline without original RUN archives.

Independent Tier-2 re-admission of sealed original RUN bundles requires a custodian-authorized read-only session on the research checkout containing:
1. Historical Git objects (for `source_hash` driver and derivation blob verification across 71 historical attempts and prospective/Repeat-12 batches).
2. Frozen experiment contracts and external custodian-held session authorization records.
3. Read-only archive roots covering **71 retained complete original RUNs** across three strictly separated cohorts:
   - **29/71 retained historical complete original RUNs** (including the representative rejection case `RUN-20261002T144217Z-BD06B24B` for `django__django-11039`).
   - **30/30 prospective confirmation slot RUNs** (13 admitted runs including `RUN-20261123T101939Z-E3D0A712` for `django__django-11039`, plus 17 prediction-exhausted failure bundles with `06R` merged into slot `06`).
   - **12/12 T07 Repeat-12 rule-boundary slot RUNs** (`django__django-11001` × 4 + `django__django-11019` × 8; 5 official-valid, 3 resolved).
   - **Known unavailable historical originals (`NOT_AVAILABLE_FOR_42`)**: The remaining 42/71 historical complete RUN trees are unavailable across all authorized local, removable, and remote stores and are explicitly listed in `known_unavailable_historical_ids`.

Original bundles, approval text, private endpoints, and billing identities remain with the custodian and are never redistributed in the public Tier-1 package.

## Verdict and Exit-Code Contract

Exit code `2` is reserved for CLI argument parsing errors (`argparse`). Both `scripts/verify_tier2_readmission.py` (frozen v1) and `scripts/verify_tier2_readmission_v2.py` (v2 adding `--mode repeat12`) always write a sanitized JSON receipt (refusing to overwrite an existing file):

| Verdict | Exit code | Meaning |
|---|---:|---|
| `PASS` | `0` | All required original RUNs for the selected `--mode` were re-evaluated and matched expected identities, digests, and frozen verdicts. |
| `PARTIAL` | `3` | At least one required RUN was re-evaluated, but one or more required RUNs or authorizations were unavailable (`missing_required_ids`). |
| `NO_ARCHIVES` | `4` | Zero required original RUNs for the selected `--mode` were re-evaluated. |
| `FAIL` | `1` | Any source, identity, duplicate/ambiguous RUN conflict, digest drift, verdict mismatch, or I/O error occurred. |

## How Reviewers Request Access

Contact the corresponding author (`shihonglei0042@link.tyut.edu.cn`, ORCID `0009-0009-7640-0303`) citing:
- Manuscript version (`EMSE v4.1`) and `paper/publication_sources.json` SHA-256.
- Requested verification mode (`paired`, `historical`, `confirm`, `all`, or `repeat12`).

## Executable Custodian Commands

Run from the `ist/` directory of the authorized research checkout:

### 1. Re-evaluate the paired same-task cases (`django__django-11039`) or full 29+30 set (`all`)

```bash
PYTHONPATH=src:scripts:. python3 -m scripts.verify_tier2_readmission_v2 \
  --mode all \
  --archive-root /path/to/retained-historical-archive \
  --archive-root /path/to/confirmation-campaign-runs \
  --archive-root experiments/runs \
  --extra-auth /path/to/pre_rebind_session_authorization.json \
  --output /path/to/new_full_tier2_receipt.json
```

### 2. Re-evaluate the 12 T07 Repeat-12 rule-boundary originals (`repeat12`, dual v1/v2 output)

```bash
PYTHONPATH=src:scripts:. python3 -m scripts.verify_tier2_readmission_v2 \
  --mode repeat12 \
  --archive-root /path/to/repeat12-runs \
  --output /path/to/new_repeat12_tier2_receipt.json
```

Model execution and official SWE-bench Docker evaluation remain outside Tier-2 scope (Tier-3).
