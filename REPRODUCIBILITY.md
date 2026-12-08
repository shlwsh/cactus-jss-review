# CACTUS Reproducibility Guide (EMSE v4.1)

> Current submission version: **EMSE v4.1** (*Empirical Software Engineering*, Springer; previous public v1.52 review artifact remains archived at Zenodo DOI `10.5281/zenodo.24451705`, series concept DOI `10.5281/zenodo.23205936`).

## Three Verification Tiers

1. **Tier-1 (Offline manuscript, witness matrix, drop-in hook, ladder, figures, and five-channel ecosystem regeneration from the review ZIP)**  
   Regenerates all 101 per-attempt comparisons, 17 contract/phase stratifications, 12 Repeat-12 dual-policy comparisons, 78 R7-hardened joint post-apply-tree witness & `N01` cases, 7 three-stage POSIX container boundary pairs (`P1`–`P7`), the drop-in `swebench_witness_hook.py` overhead benchmark, the 7-rung Information-Horizon Ladder (including `W2-1stage` wild false-rejection contrast) + 4-engine Specification Portability verification (`189/189` formal parity: 182 internal + 7 boundary pairs), the 10-submission Lite observability sample (3,000 slots), the 10-submission Lite & Verified five-channel forensic census (4,000 hosted slots, bifurcated Stage-2 test reset vs. Type IV degradation, zero third-party patch text), the single-source value ledger (`paper/data/publication_values.json`), both vector figures (`fig_three_stage_forensics.pdf`, `fig_public_bounds_and_ladder.pdf`) with provenance sidecars, all generated LaTeX tables, and the compiled PDF strictly offline without Git, network, model, or Docker calls. Requires Python 3.11+ (`matplotlib`, `jsonschema`), `pdflatex`, `bibtex`, and Poppler (`pdftotext`).
2. **Tier-2 (Controlled original RUN re-admission)**  
   Re-runs `cactus.governance.admission.evaluate_admission` (frozen v1) and `cactus.governance.admission_v2.evaluate_admission_v2` (candidate v2) on custodian-held original RUNs (29 retained historical + 30 confirmation + 12 Repeat-12 = **71 retained originals**). See `paper/retry_archive_access.md` for `scripts.verify_tier2_readmission_v2` (`--mode all` and `--mode repeat12`) and the 42 unavailable historical originals (`NOT_AVAILABLE_FOR_42`).
3. **Tier-3 (Full experimental replay)**  
   Re-executing repair agents and the official SWE-bench evaluator (`swebench==5.0.2`, SWE-bench Lite revision `b0dde1093fe417d83b7184254edf8199c1f0dff5`) requires frozen task datasets, pinned container images, and authorized API credentials outside the offline review package.

---

## Tier-1 Commands

### A. Running from the Unpacked Review ZIP Root

Unzip `emse_review_artifact_v4.1.zip` into a clean directory (no `.git` required). Run from the unpacked root directly:

```bash
PYTHONPATH=src:. python3 scripts/generate_emse_t17_02_comparison.py --no-git
PYTHONPATH=src:. python3 scripts/generate_emse_r2_policy_and_sources.py
PYTHONPATH=src:. python3 scripts/generate_emse_r3_v2_suite.py
PYTHONPATH=src:. python3 scripts/generate_emse_r3_baselines.py
PYTHONPATH=src:. python3 scripts/generate_emse_v4_witness_matrix.py
PYTHONPATH=src:. python3 scripts/audit_public_ecosystem.py
PYTHONPATH=src:. python3 scripts/audit_public_five_channel_forensics.py
PYTHONPATH=src:. python3 scripts/generate_emse_v4_horizon_ladder.py
PYTHONPATH=src:. python3 scripts/paper_pipeline.py build
PYTHONPATH=src:. python3 scripts/paper_pipeline.py validate
PYTHONPATH=src:. python3 scripts/paper_pipeline.py audit
PYTHONPATH=src:. python3 scripts/check_publication_pdf.py --pdf paper/build/main.pdf --log paper/build/main.log --final
PYTHONPATH=src:. python3 -m unittest \
  tests/test_r3_pdf_and_table_gates.py \
  tests/test_admission_v2_and_s09.py \
  tests/test_emse_r3_baselines.py \
  tests/test_emse_r2_policy_and_sources.py \
  tests/test_public_ecosystem_audit.py -v
```

### B. Running from the Full Research Repository Checkout

Enter `ist/` first, then run the same Tier-1 commands plus schema and syntax checks:

```bash
cd ist
PYTHONPATH=src:. python3 -m cactus.cli validate-schemas
python3 -m compileall -q src scripts tests
```

## Evidence & Provenance Rules

- All persistent digests are complete 64-character lowercase SHA-256 hex strings; all timestamps are UTC to the second.
- Frozen `src/cactus/governance/admission.py` (v1), `scripts/verify_tier2_readmission.py`, and sealed original RUN bundles are preserved unmodified; v2 mechanisms live in versioned `admission_v2.py` and `verify_tier2_readmission_v2.py`.
- `simulated`, `inferred`, and `reconstructed` records are never upgraded to observed/measured results, and no third-party raw prediction text is redistributed in public capsules or review packages.
