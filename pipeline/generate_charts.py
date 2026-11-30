#!/usr/bin/env python3
"""
Research Paper Visualization Generator (300 DPI).

Produces publication-ready figures in output/charts/:
  1. traffic_clusters.png       - Packet count vs. session duration by attack class
  2. top_hassh_fingerprints.png - Most common HASSH client signatures
  3. confusion_matrix.png       - Random Forest test-set confusion matrix
  4. feature_importance.png     - Random Forest feature importance rankings
"""

from __future__ import annotations

import argparse
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns


sns.set_theme(style="whitegrid", context="paper", font_scale=1.15)


def plot_traffic_clusters(df: pd.DataFrame, out_path: Path) -> None:
    """Scatter plot of total packet count vs. session duration colored by attack class."""
    plot_df = df.copy()
    plot_df["total_pkts"] = plot_df["orig_pkts"] + plot_df["resp_pkts"]

    fig, ax = plt.subplots(figsize=(8.5, 5.5))
    sns.scatterplot(
        data=plot_df,
        x="duration",
        y="total_pkts",
        hue="label",
        style="label",
        s=90,
        alpha=0.85,
        palette="colorblind",
        ax=ax,
    )
    ax.set_title("Encrypted SSH Flow Clusters: Packet Count vs. Session Duration", pad=12, fontweight="bold")
    ax.set_xlabel("Session Duration (seconds)")
    ax.set_ylabel("Total Packets (orig_pkts + resp_pkts)")
    ax.legend(title="Attack Class", frameon=True)
    fig.tight_layout()
    fig.savefig(out_path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def plot_top_hassh(df: pd.DataFrame, out_path: Path, top_n: int = 10) -> None:
    """Horizontal bar chart of the most common HASSH client signatures."""
    counts = (
        df["hassh"]
        .fillna("unknown")
        .astype(str)
        .value_counts()
        .head(top_n)
        .sort_values(ascending=True)
    )

    fig, ax = plt.subplots(figsize=(9.0, 5.0))
    colors = sns.color_palette("viridis", n_colors=len(counts))
    bars = ax.barh(counts.index, counts.values, color=colors, edgecolor="black", linewidth=0.5)

    for bar in bars:
        width = bar.get_width()
        ax.text(
            width + max(counts.values) * 0.015,
            bar.get_y() + bar.get_height() / 2,
            f"{int(width)}",
            va="center",
            fontsize=9,
        )

    ax.set_title(f"Top {len(counts)} Observed SSH Client HASSH Fingerprints", pad=12, fontweight="bold")
    ax.set_xlabel("Observed Flow Count")
    ax.set_ylabel("HASSH Fingerprint (MD5)")
    ax.set_xlim(0, max(counts.values) * 1.15 if len(counts) > 0 else 1)
    fig.tight_layout()
    fig.savefig(out_path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def plot_confusion_matrix(cm_df: pd.DataFrame, out_path: Path) -> None:
    """Heatmap of the Random Forest confusion matrix."""
    fig, ax = plt.subplots(figsize=(7.0, 5.5))
    sns.heatmap(
        cm_df,
        annot=True,
        fmt="d",
        cmap="Blues",
        cbar_kws={"label": "Flow Count"},
        linewidths=0.5,
        linecolor="gray",
        ax=ax,
    )
    ax.set_title("Random Forest Confusion Matrix (Encrypted Metadata Only)", pad=12, fontweight="bold")
    ax.set_xlabel("Predicted Class")
    ax.set_ylabel("Actual Ground-Truth Class")
    plt.xticks(rotation=20, ha="right")
    plt.yticks(rotation=0)
    fig.tight_layout()
    fig.savefig(out_path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def plot_feature_importance(imp_df: pd.DataFrame, out_path: Path, top_n: int = 15) -> None:
    """Horizontal bar chart of top Random Forest feature importance rankings."""
    top_df = imp_df.head(top_n).sort_values("importance", ascending=True)

    fig, ax = plt.subplots(figsize=(9.0, 5.5))
    colors = sns.color_palette("mako", n_colors=len(top_df))
    ax.barh(top_df["feature"], top_df["importance"], color=colors, edgecolor="black", linewidth=0.5)
    ax.set_title("Random Forest Feature Importance (Encrypted Metadata)", pad=12, fontweight="bold")
    ax.set_xlabel("Mean Decrease in Impurity (Gini Importance)")
    ax.set_ylabel("Feature")
    fig.tight_layout()
    fig.savefig(out_path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def plot_model_comparison(comp_df: pd.DataFrame, out_path: Path) -> None:
    """Bar chart comparing baseline classifiers vs. Random Forest (GroupKFold Macro F1)."""
    fig, ax = plt.subplots(figsize=(7.5, 4.8))
    colors = sns.color_palette("crest", n_colors=len(comp_df))
    ax.bar(
        comp_df["model"],
        comp_df["group_cv_macro_f1_mean"],
        yerr=comp_df["group_cv_macro_f1_std"],
        capsize=5,
        color=colors,
        edgecolor="black",
        linewidth=0.6,
    )
    ax.set_ylim(0, 1.1)
    ax.set_title("Baseline vs. Random Forest (GroupKFold Macro F1)", pad=12, fontweight="bold")
    ax.set_xlabel("Classifier")
    ax.set_ylabel("Macro F1-Score")
    fig.tight_layout()
    fig.savefig(out_path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate 300 DPI research paper charts from pipeline outputs."
    )
    parser.add_argument(
        "--flows",
        type=Path,
        default=Path("output/labeled_flows.csv"),
        help="Path to labeled flows CSV (default: output/labeled_flows.csv).",
    )
    parser.add_argument(
        "--cm",
        type=Path,
        default=Path("output/confusion_matrix.csv"),
        help="Path to confusion matrix CSV (default: output/confusion_matrix.csv).",
    )
    parser.add_argument(
        "--importance",
        type=Path,
        default=Path("output/feature_importance.csv"),
        help="Path to feature importance CSV (default: output/feature_importance.csv).",
    )
    parser.add_argument(
        "--comparison",
        type=Path,
        default=Path("output/model_comparison.csv"),
        help="Path to model comparison CSV (default: output/model_comparison.csv).",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("output/charts"),
        help="Output directory for PNG charts (default: output/charts).",
    )

    args = parser.parse_args()
    for required in (args.flows, args.cm, args.importance):
        if not required.exists():
            raise FileNotFoundError(
                f"Required input not found: {required}. Run correlate_logs.py and train_classifier.py first."
            )

    flows_df = pd.read_csv(args.flows)
    cm_df = pd.read_csv(args.cm, index_col=0)
    imp_df = pd.read_csv(args.importance)

    args.out_dir.mkdir(parents=True, exist_ok=True)

    charts = {
        "traffic_clusters.png": lambda p: plot_traffic_clusters(flows_df, p),
        "top_hassh_fingerprints.png": lambda p: plot_top_hassh(flows_df, p),
        "confusion_matrix.png": lambda p: plot_confusion_matrix(cm_df, p),
        "feature_importance.png": lambda p: plot_feature_importance(imp_df, p),
    }
    if args.comparison.exists():
        comp_df = pd.read_csv(args.comparison)
        charts["model_comparison.png"] = lambda p: plot_model_comparison(comp_df, p)

    for filename, plot_fn in charts.items():
        target = args.out_dir / filename
        plot_fn(target)
        print(f"Generated 300 DPI chart -> {target}")


if __name__ == "__main__":
    main()
