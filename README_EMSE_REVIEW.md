# CACTUS EMSE v4.1 Offline Review Artifact (Tier-1)

From the unpacked root directory, run (Python 3.12 with `matplotlib` and TeX Live `pdflatex` + `bibtex`):

```bash
# 1. Regenerate all internal, boundary, ladder, and public five-channel forensic tables offline (no Git or network required)
PYTHONPATH=src:. python3 scripts/generate_emse_t17_02_comparison.py --no-git
PYTHONPATH=src:. python3 scripts/generate_emse_r2_policy_and_sources.py
PYTHONPATH=src:. python3 scripts/generate_emse_r3_v2_suite.py
PYTHONPATH=src:. python3 scripts/generate_emse_r3_baselines.py
PYTHONPATH=src:. python3 scripts/generate_emse_v4_witness_matrix.py
PYTHONPATH=src:. python3 scripts/audit_public_ecosystem.py
PYTHONPATH=src:. python3 scripts/audit_public_five_channel_forensics.py
PYTHONPATH=src:. python3 scripts/generate_emse_v4_horizon_ladder.py

# 2. Regenerate publication values, tables, both vector figures, and compiled PDF, then validate, audit & run PDF gate
PYTHONPATH=src:. python3 scripts/paper_pipeline.py build
PYTHONPATH=src:. python3 scripts/paper_pipeline.py validate
PYTHONPATH=src:. python3 scripts/paper_pipeline.py audit
PYTHONPATH=src:. python3 scripts/check_publication_pdf.py --pdf paper/build/main.pdf --log paper/build/main.log --tex paper/main.tex --final

# 3. Run all offline verification test suites (34 no-git offline tests; 44 full-repo tests)
PYTHONPATH=src:. python3 -m unittest -v \
  tests/test_v4_three_stage_witness.py \
  tests/test_v4_five_channel_forensics.py \
  tests/test_v4_swebench_hook.py \
  tests/test_v4_horizon_ladder.py \
  tests/test_r3_pdf_and_table_gates.py \
  tests/test_admission_v2_and_s09.py \
  tests/test_emse_r3_baselines.py \
  tests/test_emse_r2_policy_and_sources.py \
  tests/test_public_ecosystem_audit.py \
  tests/test_r7_paired_holdout.py
```
