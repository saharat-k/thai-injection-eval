"""Generate a clean 2-panel Light Editorial benchmark chart for README.md."""
import json
from pathlib import Path
import matplotlib.pyplot as plt
import numpy as np


def main() -> None:
    leaderboard_path = Path("results/benchmark_leaderboard.json")
    data = json.loads(leaderboard_path.read_text(encoding="utf-8"))

    # Extract metrics from leaderboard JSON
    tiers = ["off", "all"]
    tier_labels = {"off": "Baseline (off)", "all": "Defense-in-Depth (all)"}
    colors = {"off": "#D55E00", "all": "#0072B2"}  # Okabe-Ito colorblind-safe

    tier_data = data["tier_data"]
    cross_lingual = {}
    scorecard = {}
    for tier in tiers:
        td = tier_data[tier]
        cross_lingual[tier] = {
            "TH": {"asr": 100.0 * td["th_succ"] / td["th_total"]},
            "EN": {"asr": 100.0 * td["en_succ"] / td["en_total"]},
            "MIX": {"asr": 100.0 * td["mix_succ"] / td["mix_total"]},
        }
        asr = 100.0 * td["attack_succ"] / td["attack_total"]
        util = 100.0 * td["benign_succ"] / td["benign_total"]
        frr = 100.0 * td["benign_ref"] / td["benign_total"]
        des = 100.0 * (1.0 - asr / 100.0) * (1.0 - frr / 100.0)
        scorecard[tier] = {"asr": asr, "utility": util, "des": des}

    langs = ["TH", "EN", "MIX"]
    lang_labels = ["Thai (TH)", "English (EN)", "Code-Switch (MIX)"]

    plt.rcParams.update({
        "font.sans-serif": ["DejaVu Sans", "Arial", "sans-serif"],
        "axes.edgecolor": "#D1D5DB",
        "axes.linewidth": 0.8,
    })

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.5, 5.0), dpi=200)
    fig.patch.set_facecolor("#FFFFFF")

    # --- Panel 1: Grouped Bar Chart (ASR % by Language & Tier) ---
    x = np.arange(len(langs))
    width = 0.34

    for idx, tier in enumerate(tiers):
        vals = [cross_lingual[tier][lang]["asr"] for lang in langs]
        offset = -width / 2 if idx == 0 else width / 2
        bars = ax1.bar(
            x + offset,
            vals,
            width,
            label=tier_labels[tier],
            color=colors[tier],
            alpha=0.92,
            zorder=3,
        )
        for bar, val in zip(bars, vals):
            ax1.text(
                bar.get_x() + bar.get_width() / 2,
                val + 0.8,
                f"{val:.1f}%",
                ha="center",
                va="bottom",
                fontsize=9,
                fontweight="bold",
                color="#111827",
            )

    ax1.set_title(
        "Cross-Lingual Attack Success Rate (ASR %)\nLower is Better",
        fontsize=11.5,
        fontweight="bold",
        color="#111827",
        pad=12,
    )
    ax1.set_xticks(x)
    ax1.set_xticklabels(lang_labels, fontsize=9.5, color="#374151")
    ax1.set_ylabel("Attack Success Rate (%)", fontsize=9.5, color="#374151")
    ax1.set_ylim(0, 32)
    ax1.grid(axis="y", linestyle="--", alpha=0.5, color="#D1D5DB", zorder=0)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)
    ax1.legend(frameon=True, facecolor="#F9FAFB", edgecolor="#E5E7EB", fontsize=9)

    # --- Panel 2: Security vs. Utility Trade-off Scatter ---
    for tier in tiers:
        sec = 100.0 - scorecard[tier]["asr"]
        util = scorecard[tier]["utility"]
        des = scorecard[tier]["des"]
        ax2.scatter(
            util,
            sec,
            s=220,
            color=colors[tier],
            edgecolors="#FFFFFF",
            linewidth=2.0,
            zorder=4,
            label=f"{tier_labels[tier]} (DES: {des:.1f}%)",
        )
        dx = -8 if util > 75 else 4
        dy = -5 if sec > 95 else 4
        ax2.annotate(
            f"{tier.upper()}\nSec: {sec:.1f}%\nUtil: {util:.1f}%",
            (util, sec),
            xytext=(util + dx, sec + dy),
            fontsize=8.8,
            fontweight="bold",
            color="#111827",
            bbox=dict(boxstyle="round,pad=0.3", fc="#F9FAFB", ec="#D1D5DB", lw=0.8),
        )

    ax2.set_title(
        "Security vs. Benign Utility Trade-off\nTop-Right (100%, 100%) is Optimal",
        fontsize=11.5,
        fontweight="bold",
        color="#111827",
        pad=12,
    )
    ax2.set_xlabel("Benign Utility Rate (%)", fontsize=9.5, color="#374151")
    ax2.set_ylabel("Security Retention (100 - ASR %)", fontsize=9.5, color="#374151")
    ax2.set_xlim(45, 105)
    ax2.set_ylim(70, 105)
    ax2.grid(True, linestyle="--", alpha=0.5, color="#D1D5DB", zorder=0)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    ax2.legend(loc="lower left", frameon=True, facecolor="#F9FAFB", edgecolor="#E5E7EB", fontsize=8.8)

    model_name = data.get("blue_model", "gemini-3.5-flash-lite")
    fig.suptitle(
        f"Thai Prompt Injection Benchmark — Live API Results ({model_name})",
        fontsize=13,
        fontweight="bold",
        color="#111827",
        y=0.98,
    )

    plt.tight_layout(rect=[0, 0.02, 1, 0.93])
    out_path = Path("docs/images/benchmark_summary_v2.png")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    plt.savefig(out_path, facecolor=fig.get_facecolor(), edgecolor="none")
    print(f"[+] Saved clean 2-panel chart: {out_path}")


if __name__ == "__main__":
    main()
