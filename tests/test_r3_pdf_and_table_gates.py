"""Regression tests for T17-06: PDF lint-leak guard, nolinkurl space-swallowing guard, and table literal-number gate."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

IST_ROOT = Path(__file__).resolve().parents[1]
if str(IST_ROOT) not in sys.path:
    sys.path.insert(0, str(IST_ROOT))

from scripts import check_publication_pdf as pdf_check  # noqa: E402
from scripts import generate_publication_values as gen_vals  # noqa: E402


class TestR3PdfAndTableGates(unittest.TestCase):
    def test_prepare_tex_artifact_preserves_comments_and_escapes_numeric_percent(self) -> None:
        sample = (
            "% header comment\n"
            "\\setlength{\\tabcolsep}{3.5pt} % trailing comment\n"
            "Rate is 50% and already escaped 25\\%\n"
        )
        out = gen_vals._prepare_tex_artifact(sample)
        self.assertTrue(out.startswith("% header comment\n"))
        self.assertIn("% trailing comment\n", out)
        self.assertNotIn("\\% trailing comment", out)
        self.assertIn(r"50\%", out)
        self.assertIn(r"25\%", out)

    def test_pdf_text_errors_blocks_r3_rendering_defects(self) -> None:
        bad_samples = [
            "Table 2 % data-lint: allow-next-line reason=table column padding",
            "Rejection: missingrequiredbundlefile",
            "checksummismatch detected",
            "unlistedfile error",
            "markers (diff--git, ---, +++)",
            "raw/prediction.jso\nnl",
            "https://api.crossref.org/works/10.1145/1234",
        ]
        for s in bad_samples:
            errs = pdf_check.text_errors(s)
            self.assertTrue(errs, f"Expected text_errors to reject: {s!r}")

        clean = "Table 2 shows 18 official-valid runs with diff --git and raw/prediction.jsonl cleanly rendered."
        self.assertEqual(pdf_check.text_errors(clean), [])

    def test_scan_rejects_bare_literal_zero_in_generated_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "paper/data").mkdir(parents=True)
            (root / "paper/generated/values").mkdir(parents=True)
            ledger = {
                "schema_version": "1.0",
                "values": {
                    "demo.n": {"value": 10, "display": "10", "allowed_sections": ["any"]},
                },
            }
            (root / "paper/data/publication_values.json").write_text(json.dumps(ledger), encoding="utf-8")
            (root / "paper/main.tex").write_text(
                "\\begin{document}\n\\input{generated/values/table_demo.tex}\n\\end{document}\n",
                encoding="utf-8",
            )
            # Bare literal 0 in a generated table must be flagged
            (root / "paper/generated/values/table_demo.tex").write_text(
                "\\begin{tabularx}{\\linewidth}{@{}Xr@{}}\n"
                "Row & \\DataValue{demo.n} & 0\\\\\n"
                "\\end{tabularx}\n",
                encoding="utf-8",
            )
            res = gen_vals.scan(root=root, entry="paper/main.tex")
            self.assertEqual(res["status"], "FAIL")
            self.assertTrue(any("table_demo.tex:2" in e for e in res["errors"]))

            # Replacing bare 0 with registered DataValue passes
            (root / "paper/generated/values/table_demo.tex").write_text(
                "\\begin{tabularx}{\\linewidth}{@{}Xr@{}}\n"
                "Row & \\DataValue{demo.n} & \\DataValue{demo.n}\\\\\n"
                "\\end{tabularx}\n",
                encoding="utf-8",
            )
            res_ok = gen_vals.scan(root=root, entry="paper/main.tex")
            self.assertEqual(res_ok["status"], "PASS")

    def test_float_too_large_log_gate_enforced(self) -> None:
        src = (IST_ROOT / "scripts/check_publication_pdf.py").read_text(encoding="utf-8")
        self.assertIn(r'r"Float too large"', src)

    def test_figure_reference_parity_gate_blocks_zero_or_dead_figures(self) -> None:
        import zipfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "figures/output").mkdir(parents=True)
            tex = root / "main.tex"
            # 0 figures -> fail
            tex.write_text("\\begin{document}\nHello\n\\end{document}\n", encoding="utf-8")
            errs_zero = pdf_check.verify_figure_reference_parity(tex)
            self.assertTrue(any("zero" in e for e in errs_zero))

            # 1 figure referenced and present on disk
            (root / "figures/output/fig_a.pdf").write_bytes(b"%PDF-1.4\n")
            tex.write_text("\\begin{document}\n\\includegraphics[width=\\linewidth]{figures/output/fig_a.pdf}\n\\end{document}\n", encoding="utf-8")
            self.assertEqual(pdf_check.verify_figure_reference_parity(tex), [])

            # ZIP with dead extra figure -> fail
            bad_zip = root / "bad.zip"
            with zipfile.ZipFile(bad_zip, "w") as zf:
                zf.writestr("figures/output/fig_a.pdf", b"%PDF")
                zf.writestr("figures/output/fig_dead.pdf", b"%PDF")
            errs_dead = pdf_check.verify_figure_reference_parity(tex, latex_zip=bad_zip)
            self.assertTrue(any("figure parity mismatch" in e for e in errs_dead))

            # ZIP with exact 1-to-1 parity -> pass
            ok_zip = root / "ok.zip"
            with zipfile.ZipFile(ok_zip, "w") as zf:
                zf.writestr("figures/output/fig_a.pdf", b"%PDF")
            self.assertEqual(pdf_check.verify_figure_reference_parity(tex, latex_zip=ok_zip), [])


if __name__ == "__main__":
    unittest.main()
