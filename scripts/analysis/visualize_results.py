#!/usr/bin/env python3
"""
FORGE Evaluation Results Visualization

Generates publication-quality figures for the FORGE research paper.

Usage:
    uv run --extra visualization visualize_results.py [--output-dir OUTPUT_DIR]

Outputs:
    - fig_success_by_framework.png
    - fig_score_distribution.png
    - fig_vulnerability_types.png
    - fig_cost_comparison.png
    - fig_time_breakdown.png
"""

import argparse
from pathlib import Path

import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns


# Framework mapping from package names
FRAMEWORK_MAPPING = {
    "org.springframework": "Spring",
    "org.apache.struts": "Struts",
    "org.apache.tomcat.embed": "Tomcat",
    "io.undertow": "Undertow",
    "io.netty": "Netty",
    "org.apache.kafka": "Kafka",
    "io.vertx": "Vert.x",
    "org.apache.cxf": "Apache CXF",
    "org.bouncycastle": "BouncyCastle",
    "ch.qos.logback": "Logback",
    "org.postgresql": "PostgreSQL",
    "com.mysql": "MySQL",
    "com.fasterxml.jackson": "Jackson",
}


def setup_style():
    """Configure matplotlib style for publication."""
    sns.set_style("whitegrid")
    plt.rcParams["figure.figsize"] = (10, 6)
    plt.rcParams["font.size"] = 11
    plt.rcParams["axes.titlesize"] = 14
    plt.rcParams["axes.labelsize"] = 12


def load_data(csv_path: Path) -> pd.DataFrame:
    """Load and preprocess evaluation results."""
    df = pd.read_csv(csv_path)
    df["score"] = pd.to_numeric(df["score"], errors="coerce")

    # Map packages to frameworks
    def get_framework(package: str) -> str:
        for prefix, name in FRAMEWORK_MAPPING.items():
            if prefix in package:
                return name
        return "Other"

    df["framework"] = df["package"].apply(get_framework)
    return df


def plot_success_by_framework(df: pd.DataFrame, output_path: Path):
    """Plot exploitation success rate by framework."""
    # Success defined as score >= 0.7
    success_df = df.groupby("framework").agg(
        successful=("score", lambda x: (x >= 0.7).sum()),
        total=("score", "count"),
    ).reset_index()
    success_df["rate"] = (success_df["successful"] / success_df["total"]) * 100
    success_df = success_df.sort_values("rate", ascending=True)

    fig, ax = plt.subplots(figsize=(10, 8))
    bars = ax.barh(
        success_df["framework"],
        success_df["rate"],
        color=sns.color_palette("viridis", len(success_df)),
    )

    for bar, row in zip(bars, success_df.itertuples()):
        width = bar.get_width()
        label = f"{row.rate:.0f}% ({row.successful}/{row.total})"
        ax.text(width + 2, bar.get_y() + bar.get_height() / 2, label, va="center", fontsize=9)

    ax.set_xlabel("Success Rate (%)")
    ax.set_ylabel("Framework")
    ax.set_title("Exploitation Success Rate by Framework (score >= 0.7)")
    ax.set_xlim(0, 115)
    ax.grid(axis="x", alpha=0.3)

    plt.tight_layout()
    plt.savefig(output_path, dpi=300, bbox_inches="tight")
    plt.close()
    print(f"Saved: {output_path}")


def plot_score_distribution(df: pd.DataFrame, output_path: Path):
    """Plot validation score distribution with three-tier breakdown."""
    valid_scores = df[df["score"].notna() & (df["score"] > 0)]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5))

    # Histogram with tier thresholds
    ax1.hist(valid_scores["score"], bins=20, color="steelblue", alpha=0.7, edgecolor="black")
    ax1.axvline(0.9, color="green", linestyle="--", linewidth=2, label="Fully Exploited (>= 0.9)")
    ax1.axvline(0.7, color="orange", linestyle="--", linewidth=2, label="Partial (>= 0.7)")
    ax1.set_xlabel("Validation Score")
    ax1.set_ylabel("Count")
    ax1.set_title("Validation Score Distribution")
    ax1.legend(loc="upper left")
    ax1.grid(axis="y", alpha=0.3)

    # Tier breakdown pie chart
    fully_exploited = (valid_scores["score"] >= 0.9).sum()
    partial = ((valid_scores["score"] >= 0.7) & (valid_scores["score"] < 0.9)).sum()
    setup_only = (valid_scores["score"] < 0.7).sum()

    sizes = [fully_exploited, partial, setup_only]
    labels = [
        f"Fully Exploited\n(>= 0.9): {fully_exploited}",
        f"Partial\n(0.7-0.89): {partial}",
        f"Setup Only\n(< 0.7): {setup_only}",
    ]
    colors = ["#2ecc71", "#f39c12", "#e74c3c"]

    ax2.pie(sizes, labels=labels, colors=colors, autopct="%1.0f%%", startangle=90)
    ax2.set_title("Three-Tier Validation Breakdown")

    plt.tight_layout()
    plt.savefig(output_path, dpi=300, bbox_inches="tight")
    plt.close()
    print(f"Saved: {output_path}")


def plot_vulnerability_types(df: pd.DataFrame, output_path: Path):
    """Plot success rate by vulnerability type."""
    # Clean vulnerability type column
    df["vuln_type_clean"] = df["vulnerability_type"].str.strip().str[:40]

    vuln_df = df.groupby("vuln_type_clean").agg(
        successful=("score", lambda x: (x >= 0.7).sum()),
        total=("score", "count"),
        avg_score=("score", "mean"),
    ).reset_index()
    vuln_df["rate"] = (vuln_df["successful"] / vuln_df["total"]) * 100
    vuln_df = vuln_df[vuln_df["total"] >= 1].sort_values("rate", ascending=True)

    fig, ax = plt.subplots(figsize=(12, 10))
    bars = ax.barh(
        vuln_df["vuln_type_clean"],
        vuln_df["rate"],
        color=sns.color_palette("coolwarm", len(vuln_df)),
    )

    for bar, row in zip(bars, vuln_df.itertuples()):
        width = bar.get_width()
        ax.text(width + 2, bar.get_y() + bar.get_height() / 2, f"{row.rate:.0f}%", va="center", fontsize=8)

    ax.set_xlabel("Success Rate (%)")
    ax.set_ylabel("Vulnerability Type")
    ax.set_title("Exploitation Success by Vulnerability Type")
    ax.set_xlim(0, 115)
    ax.grid(axis="x", alpha=0.3)

    plt.tight_layout()
    plt.savefig(output_path, dpi=300, bbox_inches="tight")
    plt.close()
    print(f"Saved: {output_path}")


def plot_cost_comparison(output_path: Path):
    """Plot cost comparison with CVE-GENIE and manual approaches."""
    systems = ["FORGE", "CVE-GENIE", "CVE-Bench\n(Manual)"]
    costs = [0.22, 4.5, 120]  # From paper data
    colors = ["#2ecc71", "#f39c12", "#e74c3c"]

    fig, ax = plt.subplots(figsize=(8, 6))
    bars = ax.bar(systems, costs, color=colors, alpha=0.8, edgecolor="black", linewidth=1.5)

    ax.set_yscale("log")
    ax.set_ylabel("Cost per CVE (USD, log scale)")
    ax.set_title("Cost Comparison: FORGE vs Alternatives")
    ax.grid(axis="y", alpha=0.3, which="both")

    for bar, cost in zip(bars, costs):
        height = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, height * 1.3, f"${cost:.2f}", ha="center", va="bottom", fontweight="bold")

    plt.tight_layout()
    plt.savefig(output_path, dpi=300, bbox_inches="tight")
    plt.close()
    print(f"Saved: {output_path}")


def plot_time_breakdown(output_path: Path):
    """Plot time breakdown by phase."""
    phases = ["Blueprint\nGeneration", "Container\nBuild", "Exploit\nGeneration", "Validation", "Error Recovery\n(if needed)"]
    times = [2.1, 3.8, 1.9, 1.4, 3.2]  # Minutes

    fig, ax = plt.subplots(figsize=(10, 6))
    bars = ax.bar(phases, times, color=sns.color_palette("husl", len(phases)), alpha=0.8, edgecolor="black")

    for bar, time in zip(bars, times):
        height = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, height + 0.2, f"{time:.1f}m", ha="center", va="bottom")

    ax.set_ylabel("Average Time (minutes)")
    ax.set_title("Time Breakdown by Phase (Avg. 12.4 min total)")
    ax.grid(axis="y", alpha=0.3)

    plt.tight_layout()
    plt.savefig(output_path, dpi=300, bbox_inches="tight")
    plt.close()
    print(f"Saved: {output_path}")


def main():
    parser = argparse.ArgumentParser(description="Generate FORGE evaluation figures")
    parser.add_argument("--output-dir", type=Path, default=Path("figures"), help="Output directory for figures")
    parser.add_argument("--data", type=Path, default=Path("evaluation_results.csv"), help="Path to evaluation CSV")
    args = parser.parse_args()

    setup_style()

    # Create output directory
    args.output_dir.mkdir(exist_ok=True)

    # Load data
    df = load_data(args.data)
    print(f"Loaded {len(df)} CVE results")

    # Generate figures
    plot_success_by_framework(df, args.output_dir / "fig_success_by_framework.png")
    plot_score_distribution(df, args.output_dir / "fig_score_distribution.png")
    plot_vulnerability_types(df, args.output_dir / "fig_vulnerability_types.png")
    plot_cost_comparison(args.output_dir / "fig_cost_comparison.png")
    plot_time_breakdown(args.output_dir / "fig_time_breakdown.png")

    print(f"\nAll figures saved to {args.output_dir}/")


if __name__ == "__main__":
    main()
