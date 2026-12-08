"""Hard-fail on publication rendering defects using Poppler text/bbox output."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import xml.etree.ElementTree as ET
import zipfile
import zipfile


# Some Poppler versions pass PDF font control codes through to XHTML word text.
XML_CONTROL_BYTES = bytes(code for code in range(32) if code not in (9, 10, 13))


def text_errors(text: str) -> list[str]:
    patterns = [
        r"DataValue",
        r"Q\s*=\s*Q\s*=",
        r"p\s*=\s*p\s*=",
        r"%\s*%",
        r"\bP0-\d",
        r"(?:\?\?)+",
        r"Appendix\s+Appendix",
        r"\b(?:TODO|FIXME|AUTHOR_INPUT_NEEDED)\b",
        r"(?:Contributions|Research standards and scope of inference)\s*\.\.",
        r"diff\s+[\u2013\u2014]git",
        # R3 hard gates: prevent internal lint comments, nolinkurl space-swallowing, and raw Crossref API URLs
        r"data-lint",
        r"allow-next-line",
        r"missingrequired",
        r"checksummismatch",
        r"unlistedfile",
        r"diff--git",
        r"\.jso\s*\n\s*nl\b",
        r"api\.crossref\.org",
    ]
    return ["rendered forbidden token: " + pattern for pattern in patterns if re.search(pattern, text)]


def submission_text_issues(text: str) -> dict[str, list[str]]:
    """Scan extracted final text, allowing pending scientific evidence.

    Candidate builds can contain honest unresolved author/release statements.
    The final submission gate must reject them, including across PDF line wraps.
    """
    text = re.sub(r"(?<=\w)-\s*\n\s*(?=\w)", "", text)
    text = re.sub(r"\s+", " ", text)
    patterns = {
        "author": [
            r"\bmust confirm\b",
            r"\bawaits? (?:author )?confirmation\b",
            r"\b(?:roles? |statements? |declarations? )?await confirmation\b",
            r"\b(?:remains?|remain) required before submission\b",
            r"\bdoes not assert that those author confirmations\b",
        ],
        "release": [
            r"\blocal revision candidate\b",
            r"\b(?:exact (?:version )?DOI|public release verification)\b[^.;]{0,120}\bpending\b",
        ],
        "technical": [
            r"\b(?:TODO|FIXME|AUTHOR_INPUT_NEEDED|DataValue)\b",
            r"\bQ\s*=\s*Q\b",
            r"\bp\s*=\s*p\b",
            r"\bAppendix\s+Appendix\b",
            r"\bP0-",
            r"data-lint",
            r"allow-next-line",
            r"missingrequired",
            r"checksummismatch",
            r"unlistedfile",
            r"diff--git",
            r"api\.crossref\.org",
        ],
    }
    return {
        category: [
            "final submission text: " + pattern
            for pattern in rules
            if re.search(pattern, text, re.I)
        ]
        for category, rules in patterns.items()
    }


def extract_referenced_figures(tex_path: Path) -> list[str]:
    """Return sorted relative figure paths referenced via \\includegraphics in `tex_path`."""
    raw = tex_path.read_text(encoding="utf-8")
    active = "\n".join(line.split("%", 1)[0] for line in raw.splitlines())
    figs = sorted({m.group(1).strip() for m in re.finditer(r"\\includegraphics(?:\[[^\]]*\])?\{([^}]+)\}", active)})
    return figs


def verify_figure_reference_parity(tex_path: Path, latex_zip: Path | None = None) -> list[str]:
    """Enforce non-zero manuscript figures and exact 1-to-1 parity with editable LaTeX ZIP figures."""
    errors: list[str] = []
    if not tex_path.is_file():
        return [f"missing LaTeX source for figure check: {tex_path}"]
    referenced = extract_referenced_figures(tex_path)
    if not referenced:
        errors.append("manuscript embeds zero \\includegraphics figures")
    paper_dir = tex_path.parent
    for rel in referenced:
        if not (paper_dir / rel).is_file():
            errors.append(f"referenced figure missing on disk: {rel}")
    if latex_zip is not None and latex_zip.is_file():
        with zipfile.ZipFile(latex_zip, "r") as zf:
            packaged = sorted(
                info.filename
                for info in zf.infolist()
                if not info.is_dir() and info.filename.startswith("figures/")
            )
        if packaged != referenced:
            errors.append(f"figure parity mismatch between main.tex ({referenced}) and LaTeX ZIP ({packaged})")
    return errors


def check(
    pdf: Path,
    log: Path | None = None,
    *,
    final_submission: bool = False,
    tex_path: Path | None = None,
    latex_zip: Path | None = None,
) -> dict:
    extracted = subprocess.run(
        ["pdftotext", "-layout", str(pdf), "-"], check=True, capture_output=True
    ).stdout.decode("utf-8")
    errors = text_errors(extracted)
    if final_submission:
        errors.extend(issue for issues in submission_text_issues(extracted).values() for issue in issues)
        inferred_tex = tex_path or (pdf.parent.parent / "main.tex" if (pdf.parent.parent / "main.tex").is_file() else None)
        if inferred_tex is not None:
            errors.extend(verify_figure_reference_parity(inferred_tex, latex_zip=latex_zip))
    if log and log.is_file():
        content = log.read_text(encoding="utf-8", errors="replace")
        for marker in [
            r"Overfull \\[hv]box",
            r"Float too large",
            r"Undefined control sequence",
            r"LaTeX Warning:.*undefined",
            r"There were undefined references",
        ]:
            if re.search(marker, content):
                errors.append("LaTeX rendering defect: " + marker)
    bbox = subprocess.run(
        ["pdftotext", "-bbox", str(pdf), "-"], check=True, capture_output=True
    ).stdout
    tree = ET.fromstring(bbox.translate(None, XML_CONTROL_BYTES))
    pages = list(tree.iter("{http://www.w3.org/1999/xhtml}page"))
    if not pages:
        errors.append("Poppler bounding-box output contains no pages")
    for index, page in enumerate(pages, 1):
        width, height = float(page.attrib["width"]), float(page.attrib["height"])
        for word in page.iter("{http://www.w3.org/1999/xhtml}word"):
            if (
                float(word.attrib["xMin"]) < 0
                or float(word.attrib["yMin"]) < 0
                or float(word.attrib["xMax"]) > width + 0.1
                or float(word.attrib["yMax"]) > height + 0.1
            ):
                errors.append(f"text outside page boundary: page {index}")
                break
    if errors:
        raise ValueError("; ".join(errors))
    return {
        "status": "PASS",
        "pages": len(pages),
        "checks": [
            "forbidden tokens",
            "lint/nolinkurl leak guards",
            "unresolved references",
            "overfull boxes",
            "text page bounds",
        ],
        "limitation": "table/figure visual layout additionally requires rendered-page inspection",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pdf", type=Path, default=Path("paper/build/main.pdf"))
    parser.add_argument("--log", type=Path, default=Path("paper/build/main.log"))
    parser.add_argument("--tex", type=Path, default=None, help="Optional main.tex path for figure parity gate")
    parser.add_argument("--latex-zip", type=Path, default=None, help="Optional editable LaTeX ZIP for 1-to-1 figure parity gate")
    parser.add_argument("--final", action="store_true", help="Enable final submission text and figure parity checks")
    args = parser.parse_args()
    result = check(
        args.pdf,
        args.log if args.log.is_file() else None,
        final_submission=args.final,
        tex_path=args.tex,
        latex_zip=args.latex_zip,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
