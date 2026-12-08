"""Generate Figure 2: Public SWE-bench Supported Score Bounds & 7-Rung Evidence Horizon (EMSE v4.1, T17-34).

Two side-by-side panels reading directly from:
  - `experiments/derived/emse_v4_five_channel_forensics.json`
  - `experiments/derived/emse_v4_horizon_ladder.json`
Preserves strict denominator separation between SWE-bench Lite (n=300) and Verified (n=500).
"""
from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]

import matplotlib
matplotlib.use("Agg")
from matplotlib import pyplot as plt
from matplotlib.lines import Line2D
import numpy as np
from plot_style import apply_style, COLORS, PALETTE
from scripts.artifact_provenance import write


def generate_figure() -> None:
    apply_style()

    five_path = ROOT / "experiments/derived/emse_v4_five_channel_forensics.json"
    lad_path = ROOT / "experiments/derived/emse_v4_horizon_ladder.json"
    five = json.loads(five_path.read_text(encoding="utf-8"))
    lad = json.loads(lad_path.read_text(encoding="utf-8"))

    lite_subs = sorted([s for s in five["submissions"] if s["split"] == "lite"], key=lambda x: (-x["reported_resolved"], x["code"]))
    ver_subs = sorted([s for s in five["submissions"] if s["split"] == "verified"], key=lambda x: (-x["reported_resolved"], x["code"]))

    fig, (ax_a, ax_b) = plt.subplots(
        1, 2, figsize=(6.85, 3.75), gridspec_kw={"width_ratios": [1.38, 1.0], "wspace": 0.42}
    )

    # ================= PANEL (a): Public SWE-bench Score Bounds =================
    rows: list[tuple[float, dict]] = []
    y_cursor = 10.6
    for s in lite_subs:
        rows.append((y_cursor, s))
        y_cursor -= 1.0
    divider_y = y_cursor + 0.12
    y_cursor -= 0.72
    for s in ver_subs:
        rows.append((y_cursor, s))
        y_cursor -= 1.0

    short_lbl = {
        "E04": "E04  SWE-agent 3.7",
        "E01": "E01  OpenHands 2.1",
        "E07": "E07  Agentless-1.5",
        "E06": "E06  Moatless 3.5",
        "E03": "E03  SWE-agent 3.5",
        "V03": "V03  SWE-agent 3.7",
        "V05": "V05  Cortexa",
        "V01": "V01  OpenHands 2.1",
        "V04": "V04  Composio",
        "V02": "V02  Agentless Lite",
    }

    ax_a.axhline(divider_y, color="#94A3B8", linestyle="--", linewidth=0.85, zorder=1)
    ax_a.text(69.5, 11.20, "SWE-bench Lite (n=300)", ha="right", va="bottom", fontsize=7.2, fontweight="bold", color=PALETTE["neutral_dark"])
    ax_a.text(69.5, divider_y - 0.16, "SWE-bench Verified (n=500)", ha="right", va="top", fontsize=7.2, fontweight="bold", color=PALETTE["neutral_dark"])

    for y, s in rows:
        denom = float(s["total_tasks"])
        rep_pct = 100.0 * s["reported_resolved"] / denom
        b3_lo = s["report_level_bounds"]["rate_lower_pct"]
        b3_hi = s["report_level_bounds"]["rate_upper_pct"]
        w1s_lo = s["w2_1stage_bounds"]["rate_lower_pct"]
        c_lo = s["exec_witnessed_bounds"]["rate_lower_pct"]
        c_hi = s["exec_witnessed_bounds"]["rate_upper_pct"]

        ax_a.axhline(y, color="#F1F5F9", linewidth=0.7, zorder=0)

        # B3 report-level interval
        ax_a.plot([b3_lo, b3_hi], [y + 0.16, y + 0.16], color=COLORS["baseline"], linewidth=2.0, solid_capstyle="round", zorder=3)
        ax_a.scatter([b3_lo, b3_hi], [y + 0.16, y + 0.16], s=14, facecolors="#FFFFFF", edgecolors=COLORS["baseline"], linewidths=1.0, zorder=4)

        # CACTUS three-stage interval
        ax_a.plot([c_lo, c_hi], [y - 0.15, y - 0.15], color=COLORS["method"], linewidth=2.6, solid_capstyle="round", zorder=4)
        ax_a.scatter([c_lo, c_hi], [y - 0.15, y - 0.15], s=18, color=COLORS["method"], zorder=5)

        # Official reported resolved diamond
        ax_a.scatter([rep_pct], [y + 0.16], marker="D", s=16, color=PALETTE["neutral_mid"], zorder=5)

        # Highlight W2-1stage false drop where significant (>0.8 pp)
        if c_lo - w1s_lo >= 0.8:
            ax_a.scatter([w1s_lo], [y - 0.15], marker="v", s=24, color=COLORS["unresolved"], zorder=6)
            ax_a.plot([w1s_lo, c_lo], [y - 0.15, y - 0.15], color=COLORS["unresolved"], linewidth=1.0, linestyle=":", zorder=3)

        # Targeted callouts positioned in open whitespace (zero overlap!)
        if s["code"] == "E01":
            ax_a.annotate(
                "", xy=(c_lo + 1.1, y - 0.15), xytext=(b3_lo - 0.8, y + 0.12),
                arrowprops={"arrowstyle": "-|>,head_length=0.35,head_width=0.20", "color": COLORS["unresolved"], "lw": 1.25},
                zorder=6,
            )
            ax_a.text(
                (c_lo + b3_lo) / 2 + 1.5, y - 0.36,
                f"-{s['lower_bound_overestimation_pp']:.0f} pp ({s['type_i_silent_patch_swap']} swaps)",
                ha="center", va="top", fontsize=6.6, fontweight="bold", color=COLORS["unresolved"],
                bbox={"boxstyle": "round,pad=0.10", "facecolor": "#FFF5F6", "edgecolor": "none"},
                zorder=7,
            )
        elif s["code"] == "E06":
            ax_a.text(
                w1s_lo + 0.6, y + 0.14,
                f"W2-1s: {w1s_lo:.1f}%",
                ha="left", va="bottom", fontsize=6.4, fontweight="bold", color=COLORS["unresolved"],
            )
        elif s["code"] == "V01":
            ax_a.text(
                c_lo - 2.2, y - 0.02,
                "4d later: 0 swaps",
                ha="right", va="center", fontsize=6.6, fontweight="bold", color=COLORS["resolved"],
                bbox={"boxstyle": "round,pad=0.10", "facecolor": "#EEFBF4", "edgecolor": "none"},
                zorder=6,
            )

    ax_a.set_yticks([y for y, _ in rows])
    ax_a.set_yticklabels([short_lbl[s["code"]] for _, s in rows], fontsize=7.1)
    ax_a.set_xlim(0, 71)
    ax_a.set_ylim(y_cursor + 0.35, 11.75)
    ax_a.set_xlabel("Resolved rate (% of split denominator)", fontsize=7.6)
    ax_a.set_title("(a) Public score bounds: Lite vs. Verified", fontsize=8.3, fontweight="bold", loc="left", pad=6)
    ax_a.grid(axis="x", color=COLORS["grid"], linewidth=0.6, zorder=0)
    ax_a.set_axisbelow(True)

    handles_a = [
        Line2D([0], [0], marker="D", color="none", markerfacecolor=PALETTE["neutral_mid"], markersize=4.5, label="Reported"),
        Line2D([0], [0], color=COLORS["baseline"], lw=2.0, marker="o", mfc="#FFFFFF", mec=COLORS["baseline"], markersize=4, label="B3"),
        Line2D([0], [0], color=COLORS["method"], lw=2.4, marker="o", mfc=COLORS["method"], markersize=4, label="CACTUS"),
        Line2D([0], [0], marker="v", color="none", markerfacecolor=COLORS["unresolved"], markersize=5, label="W2-1s FR"),
    ]
    ax_a.legend(handles=handles_a, loc="lower left", ncol=2, frameon=True, facecolor="#FFFFFF", edgecolor="#E2E8F0", fontsize=6.4, handlelength=1.4, columnspacing=0.8, borderpad=0.3)

    # ================= PANEL (b): 7-Rung Information-Horizon Ladder =================
    rungs = lad["horizon_ladder"]
    y_pos = np.arange(len(rungs))[::-1]
    labels_b = [r["method_id"] for r in rungs]

    ctrl_bound_pct = [100.0 * (r["faults_117"] + r["boundary_7"]) / 124.0 for r in rungs]
    wild_t1_t4_denom = lad["summary"]["public_type_i_wild_s09"] + lad["summary"]["public_type_iv_degradation"]
    wild_pct = [100.0 * (r["public_type_i_caught"] + r["public_type_iv_caught"]) / wild_t1_t4_denom for r in rungs]

    h = 0.34
    ax_b.barh(y_pos + h / 2, ctrl_bound_pct, height=h, color=COLORS["method"], label="Faults + Boundary (124)", zorder=3)
    ax_b.barh(y_pos - h / 2, wild_pct, height=h, color=COLORS["baseline"], label=f"Wild T-I & T-IV ({wild_t1_t4_denom})", zorder=3)

    for idx, r in enumerate(rungs):
        yp = y_pos[idx]
        max_x = max(ctrl_bound_pct[idx], wild_pct[idx])
        if r["benign_fr_39"] > 0:
            ax_b.text(
                max_x + 2.5, yp,
                f"{r['benign_fr_39']} benign FR",
                va="center", ha="left", fontsize=6.6, fontweight="bold", color=COLORS["unresolved"],
            )
        elif r["wild_stage2_fr"] > 0:
            ax_b.text(
                max_x + 2.5, yp,
                f"{r['wild_stage2_fr']} wild FR",
                va="center", ha="left", fontsize=6.6, fontweight="bold", color=COLORS["unresolved"],
            )
        elif r["method_id"] == "CACTUS":
            ax_b.text(
                max_x + 2.5, yp,
                "100% | 0 FR",
                va="center", ha="left", fontsize=6.8, fontweight="bold", color=COLORS["resolved"],
            )
        elif r["method_id"] == "W1":
            ax_b.text(
                max_x + 2.5, yp,
                "0/7 bnd.",
                va="center", ha="left", fontsize=6.5, color=PALETTE["neutral_dark"],
            )

    ax_b.set_yticks(y_pos)
    ax_b.set_yticklabels(labels_b, fontsize=7.3, fontweight="bold")
    ax_b.set_xlim(0, 146)
    ax_b.set_xticks([0, 25, 50, 75, 100])
    ax_b.set_xlabel("Detection coverage (%)", fontsize=7.6)
    ax_b.set_title("(b) Evidence horizon vs. false rejects", fontsize=8.3, fontweight="bold", loc="left", pad=6)
    ax_b.grid(axis="x", color=COLORS["grid"], linewidth=0.6, zorder=0)
    ax_b.set_axisbelow(True)
    ax_b.legend(loc="upper right", frameon=True, facecolor="#FFFFFF", edgecolor="#E2E8F0", fontsize=6.4, borderpad=0.3)

    stem = "fig_public_bounds_and_ladder"
    out = ROOT / "paper/figures/output"
    out.mkdir(parents=True, exist_ok=True)
    fig.subplots_adjust(left=0.18, right=0.985, top=0.90, bottom=0.13, wspace=0.42)
    sources = [
        ROOT / "paper/data/publication_values.json",
        five_path,
        lad_path,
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
                    "v4five.sub.e01.b3_lo",
                    "v4five.sub.e01.v4_lo",
                    "v4five.sub.e06.v4_lo",
                    "v4five.sub.e06.w2_1s_lo",
                    "v4lad.w2_1stage.wild_stage2_fr",
                    "v4lad.cactus.boundary_7",
                ],
                "numeric_annotations": "derived directly from five-channel v4.1 and 7-rung horizon ladder",
            },
            kind="figure",
        )
    plt.close(fig)


if __name__ == "__main__":
    generate_figure()
