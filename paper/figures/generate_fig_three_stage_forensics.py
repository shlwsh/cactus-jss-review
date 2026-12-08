"""Generate Figure 1: Three-stage container execution witness & forensic contrast diagram (EMSE v4.1, T17-34).

Reads live public forensic counts from `experiments/derived/emse_v4_five_channel_forensics.json`
and `paper/data/public_ecosystem_capsule/public_five_channel_observations.csv` so zero empirical
numbers are hardcoded.
"""
from __future__ import annotations

import csv
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]

import matplotlib
matplotlib.use("Agg")
from matplotlib import pyplot as plt
from matplotlib.patches import FancyBboxPatch
from plot_style import apply_style, COLORS, PALETTE, TINTS, draw_card, draw_flow_arrow, draw_pill
from scripts.artifact_provenance import write


def generate_figure() -> None:
    apply_style()

    five_path = ROOT / "experiments/derived/emse_v4_five_channel_forensics.json"
    obs_path = ROOT / "paper/data/public_ecosystem_capsule/public_five_channel_observations.csv"
    five = json.loads(five_path.read_text(encoding="utf-8"))

    ls, vs = five["lite_summary"], five["verified_summary"]
    total_s2_reset = ls["stage2_harness_test_reset_total"] + vs["stage2_harness_test_reset_total"]
    total_s2_res = ls["stage2_harness_test_reset_resolved"] + vs["stage2_harness_test_reset_resolved"]
    total_t4 = ls["type_iv_degradation"] + vs["type_iv_degradation"]
    e01 = next(s for s in five["submissions"] if s["code"] == "E01")
    e06 = next(s for s in five["submissions"] if s["code"] == "E06")
    e01_t1 = e01["type_i_silent_patch_swap"]
    e06_s2_res = e06["stage2_harness_test_reset_resolved"]

    pred_b, patch_b = 0, 0
    with obs_path.open("r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["code"] == "E01" and row["task_id"] == "django__django-11099":
                pred_b = int(row["pred_bytes"])
                patch_b = int(row["patch_bytes"])
                break

    # Generous 8.8 x 4.95 in canvas (scales cleanly to 0.98\textwidth = 6.37 in -> ~7.5-8.5 pt rendered text)
    fig, ax = plt.subplots(figsize=(8.8, 4.95))
    ax.set_xlim(0.0, 16.0)
    ax.set_ylim(0.0, 8.95)
    ax.axis("off")

    # --- Top swimlane: Three-stage execution transition ---
    ax.add_patch(FancyBboxPatch(
        (0.12, 5.15), 15.76, 3.65,
        boxstyle="round,pad=0.06,rounding_size=0.20",
        facecolor="#F8FAFC", edgecolor="#CBD5E1", linewidth=1.0, zorder=0,
    ))
    ax.text(
        0.38, 8.48,
        "THREE-STAGE CONTAINER EXECUTION TRANSITION & POSIX WITNESS",
        fontsize=9.2, fontweight="bold", color=PALETTE["neutral_dark"], va="center",
    )

    card_w = 2.92
    card_xs = [0.30, 4.44, 8.58, 12.72]
    cards = [
        (card_xs[0], "Base Tree", "$T_{\\mathrm{base}}$ pinned checkout\n$H_{\\mathrm{posix}}(T_{\\mathrm{base}})$\nmodes + symlinks", COLORS["method"], TINTS["blue"], "S0"),
        (card_xs[1], "Candidate Tree", "$T_{\\mathrm{cand}}$ after patch\n$H_{\\mathrm{posix}}(T_{\\mathrm{cand}})$\nrecords $\\mu$ and $p_{\\mathrm{cand}}$", COLORS["baseline"], TINTS["teal"], "S1"),
        (card_xs[2], "Evaluated Tree", "$T_{\\mathrm{eval}}$ after overlay\n$H_{\\mathrm{posix}}(T_{\\mathrm{eval}})$\nlogs $\\Delta_{\\mathrm{test\\_overlay}}$", COLORS["accent"], TINTS["amber"], "S2"),
        (card_xs[3], "Test Report", "Official report $r$\ndigest $h(r)$ + verdict\n$W_3$ custodian anchor", COLORS["resolved"], TINTS["green"], "S3"),
    ]
    for cx, title, body, acc, tint, badge in cards:
        draw_card(
            ax, cx, 5.42, card_w, 2.58,
            title, body, acc, tint,
            badge=badge, title_size=9.1, body_size=8.4,
        )

    arrow_specs = [
        (card_xs[0] + card_w + 0.08, card_xs[1] - 0.08, "$\\mathrm{apply}(p_{\\mathrm{cand}},\\mu)$", COLORS["method"]),
        (card_xs[1] + card_w + 0.08, card_xs[2] - 0.08, "$\\mathrm{overlay}(p_{\\mathrm{test}})$", COLORS["baseline"]),
        (card_xs[2] + card_w + 0.08, card_xs[3] - 0.08, "$\\mathrm{exec}(E)$", COLORS["accent"]),
    ]
    for x0, x1, lbl, col in arrow_specs:
        draw_flow_arrow(ax, (x0, 6.42), (x1, 6.42), color=col, lw=1.8)
        ax.text(
            (x0 + x1) / 2, 6.72, lbl,
            ha="center", va="bottom", fontsize=7.0, fontweight="bold", color=col,
            bbox={"boxstyle": "round,pad=0.12", "facecolor": "#FFFFFF", "edgecolor": col, "linewidth": 0.65},
            zorder=6,
        )

    # --- Middle row: Two forensic contrast callout cards ---
    # Left card: Type I Silent Patch Swap
    ax.add_patch(FancyBboxPatch(
        (0.12, 1.72), 7.66, 3.12,
        boxstyle="round,pad=0.06,rounding_size=0.18",
        facecolor=TINTS["red"], edgecolor=COLORS["unresolved"], linewidth=1.2, zorder=1,
    ))
    ax.text(
        0.38, 4.50,
        "A. Why Report Checks Miss Type I Silent Swaps",
        fontsize=9.1, fontweight="bold", color=COLORS["unresolved"], va="center",
    )
    ax.text(
        0.38, 3.42,
        f"Public E01 (django-11099): summary & report both say\n"
        f"resolved=True, yet all_preds ({pred_b:,} B) != patch.diff ({patch_b:,} B).\n"
        f"Container git diff matches patch.diff ({e01_t1} swaps in E01).",
        fontsize=8.0, color=COLORS["text"], va="center", linespacing=1.42,
    )
    draw_pill(ax, 2.08, 2.15, f"B3: Blind ADMIT (+{e01_t1})", COLORS["unresolved"], "#FFFFFF", fontsize=8.0)
    draw_pill(ax, 5.72, 2.15, "CACTUS (W1-W3): REJECT", COLORS["method"], "#FFFFFF", fontsize=8.0)

    # Right card: Stage-2 Reset vs Degradation
    ax.add_patch(FancyBboxPatch(
        (8.22, 1.72), 7.66, 3.12,
        boxstyle="round,pad=0.06,rounding_size=0.18",
        facecolor=TINTS["teal"], edgecolor=COLORS["baseline"], linewidth=1.2, zorder=1,
    ))
    ax.text(
        8.48, 4.50,
        "B. Why Stage 2 Separates Resets vs. Degradation",
        fontsize=9.1, fontweight="bold", color=COLORS["baseline"], va="center",
    )
    ax.text(
        8.48, 3.42,
        f"Harness git checkout resets test files before golden p_test:\n"
        f"• Prod edits survive ({total_s2_reset} slots; {total_s2_res} res., {e06_s2_res} E06) -> ADMIT.\n"
        f"• Zero prod edits survive or fuzz5 ({total_t4} Type IV) -> UNKNOWN.",
        fontsize=8.0, color=COLORS["text"], va="center", linespacing=1.42,
    )
    draw_pill(ax, 10.22, 2.15, f"W2-1stage: {total_s2_reset} Wild FR", COLORS["unresolved"], "#FFFFFF", fontsize=8.0)
    draw_pill(ax, 13.86, 2.15, "CACTUS 3-stage: 0 FR", COLORS["resolved"], "#FFFFFF", fontsize=8.0)

    # --- Bottom ribbon: Witness Tier Ladder W0 -> W3 ---
    ax.add_patch(FancyBboxPatch(
        (0.12, 0.14), 15.76, 1.28,
        boxstyle="round,pad=0.05,rounding_size=0.16",
        facecolor="#FFFFFF", edgecolor="#CBD5E1", linewidth=1.0, zorder=1,
    ))
    ax.text(0.38, 1.15, "WITNESS ASSURANCE TIERS", fontsize=8.3, fontweight="bold", color=PALETTE["neutral_mid"], va="center")
    tw = 3.55
    tiers = [
        (0.36, "W0  Unwitnessed", "Report only (UNKNOWN)", PALETTE["neutral_mid"], TINTS["slate"]),
        (4.28, "W1  Patch-digest", "Catches Type I; tree open", COLORS["accent"], TINTS["amber"]),
        (8.20, "W2  3-stage POSIX", "$T_{\\mathrm{base}}\\to T_{\\mathrm{cand}}\\to T_{\\mathrm{eval}}$", COLORS["baseline"], TINTS["teal"]),
        (12.12, "W3  Custodian-anchored", "W2 + external joint digest", COLORS["method"], TINTS["blue"]),
    ]
    for idx, (tx, t_head, t_sub, col, bg) in enumerate(tiers):
        ax.add_patch(FancyBboxPatch(
            (tx, 0.27), tw, 0.68,
            boxstyle="round,pad=0.03,rounding_size=0.12",
            facecolor=bg, edgecolor=col, linewidth=1.0, zorder=2,
        ))
        ax.text(tx + tw / 2, 0.72, t_head, fontsize=8.4, fontweight="bold", color=col, ha="center", va="center", zorder=3)
        ax.text(tx + tw / 2, 0.43, t_sub, fontsize=7.6, color=COLORS["text"], ha="center", va="center", zorder=3)
        if idx < len(tiers) - 1:
            draw_flow_arrow(ax, (tx + tw + 0.05, 0.61), (tiers[idx + 1][0] - 0.05, 0.61), color=PALETTE["neutral_mid"], lw=1.3)

    stem = "fig_three_stage_forensics"
    out = ROOT / "paper/figures/output"
    out.mkdir(parents=True, exist_ok=True)
    fig.tight_layout(pad=0.10)
    sources = [
        ROOT / "paper/data/publication_values.json",
        five_path,
        obs_path,
        Path(__file__).with_name("plot_style.py"),
    ]
    for suffix in ("pdf", "png"):
        path = out / f"{stem}.{suffix}"
        fig.savefig(path, dpi=300, bbox_inches="tight")
        write(
            path,
            sources,
            Path(__file__),
            transform={
                "value_ids": [
                    "v4five.e01_11099_pred_bytes",
                    "v4five.e01_11099_patch_bytes",
                    "v4five.sub.e01.t1",
                    "v4five.total_stage2_reset",
                    "v4five.total_stage2_reset_res",
                    "v4five.sub.e06.s2_reset_res",
                    "v4five.total_type_iv",
                ],
                "numeric_annotations": "live counts from five-channel v4.1 capsule",
            },
            kind="figure",
        )
    plt.close(fig)


if __name__ == "__main__":
    generate_figure()
