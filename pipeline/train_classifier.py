#!/usr/bin/env python3
"""
Encrypted Traffic Classifier for NDR & Encrypted Botnet Fingerprinting.

Trains a RandomForestClassifier strictly on encrypted network metadata features
(flow timing, packet/byte volumes, ratios, and HASSH handshake fingerprints),
explicitly excluding any decrypted payloads, credentials, or raw IP addresses.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder


NUMERIC_FEATURES = [
    "duration",
    "orig_bytes",
    "resp_bytes",
    "orig_pkts",
    "resp_pkts",
    "bytes_per_packet",
    "pkt_ratio",
]
CATEGORICAL_FEATURES = ["hassh"]
ALLOWED_FEATURES = NUMERIC_FEATURES + CATEGORICAL_FEATURES


def train_and_evaluate(
    df: pd.DataFrame,
    test_size: float = 0.3,
    random_state: int = 42,
) -> dict[str, object]:
    """Train RandomForestClassifier on encrypted metadata only and return metrics."""
    if df.empty:
        raise ValueError("Input dataset is empty. Cannot train classifier.")

    missing_cols = [c for c in [*ALLOWED_FEATURES, "label"] if c not in df.columns]
    if missing_cols:
        raise ValueError(f"Missing required columns in dataset: {missing_cols}")

    # Strictly select encrypted metadata features only (no payloads, credentials, or raw IPs)
    X = df[ALLOWED_FEATURES].copy()
    for col in NUMERIC_FEATURES:
        X[col] = pd.to_numeric(X[col], errors="coerce").fillna(0.0)
    X["hassh"] = X["hassh"].fillna("unknown").astype(str)

    y = df["label"].astype(str)
    classes = sorted(y.unique().tolist())
    if len(classes) < 2:
        raise ValueError(f"Need at least 2 classes to train classifier, found: {classes}")

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=test_size,
        stratify=y,
        random_state=random_state,
    )

    preprocessor = ColumnTransformer(
        transformers=[
            ("num", "passthrough", NUMERIC_FEATURES),
            (
                "cat",
                OneHotEncoder(handle_unknown="ignore", sparse_output=False),
                CATEGORICAL_FEATURES,
            ),
        ]
    )

    pipeline = Pipeline(
        steps=[
            ("preprocessor", preprocessor),
            (
                "classifier",
                RandomForestClassifier(
                    n_estimators=200,
                    random_state=random_state,
                    class_weight="balanced",
                ),
            ),
        ]
    )

    pipeline.fit(X_train, y_train)
    y_pred = pipeline.predict(X_test)

    report_text = classification_report(y_test, y_pred, labels=classes, zero_division=0)
    cm = confusion_matrix(y_test, y_pred, labels=classes)
    cm_df = pd.DataFrame(cm, index=classes, columns=classes)

    fitted_pre = pipeline.named_steps["preprocessor"]
    fitted_rf = pipeline.named_steps["classifier"]
    feature_names = fitted_pre.get_feature_names_out().tolist()
    importances = fitted_rf.feature_importances_

    # Clean up ColumnTransformer prefixes for readability
    clean_names = [
        name.replace("num__", "").replace("cat__", "") for name in feature_names
    ]
    importance_df = (
        pd.DataFrame({"feature": clean_names, "importance": importances})
        .sort_values("importance", ascending=False)
        .reset_index(drop=True)
    )

    return {
        "total_samples": len(df),
        "train_samples": len(X_train),
        "test_samples": len(X_test),
        "class_distribution": y.value_counts().to_dict(),
        "classes": classes,
        "report_text": report_text,
        "confusion_matrix_df": cm_df,
        "importance_df": importance_df,
    }


def format_metrics_report(results: dict[str, object]) -> str:
    """Format evaluation metrics into a structured text report."""
    lines = [
        "=" * 72,
        "NDR ENCRYPTED TRAFFIC CLASSIFIER - MODEL EVALUATION REPORT",
        "=" * 72,
        f"Total Labeled Flows : {results['total_samples']}",
        f"Training Split (70%): {results['train_samples']}",
        f"Testing Split  (30%): {results['test_samples']}",
        "",
        "Features Used (Encrypted Metadata Only; Payloads/Credentials/Raw IPs Excluded):",
        f"  Numeric     : {', '.join(NUMERIC_FEATURES)}",
        f"  Categorical : {', '.join(CATEGORICAL_FEATURES)} (One-Hot Encoded)",
        "",
        "Dataset Class Distribution:",
    ]
    for cls, cnt in results["class_distribution"].items():
        lines.append(f"  - {cls}: {cnt}")

    lines.extend(
        [
            "",
            "-" * 72,
            "CLASSIFICATION REPORT (Stratified Test Set)",
            "-" * 72,
            str(results["report_text"]).rstrip(),
            "",
            "-" * 72,
            "CONFUSION MATRIX (Rows=Actual, Cols=Predicted)",
            "-" * 72,
            results["confusion_matrix_df"].to_string(),
            "",
            "-" * 72,
            "FEATURE IMPORTANCE RANKINGS",
            "-" * 72,
        ]
    )

    importance_df: pd.DataFrame = results["importance_df"]  # type: ignore[assignment]
    for idx, row in importance_df.iterrows():
        lines.append(f"  {idx + 1:2d}. {row['feature']:<45s} {row['importance']:.6f}")

    lines.append("=" * 72)
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Train Random Forest classifier on encrypted flow metadata."
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=Path("output/labeled_flows.csv"),
        help="Path to labeled flows CSV (default: output/labeled_flows.csv).",
    )
    parser.add_argument(
        "--metrics",
        type=Path,
        default=Path("output/model_metrics.txt"),
        help="Path to save metrics report (default: output/model_metrics.txt).",
    )
    parser.add_argument(
        "--test-size",
        type=float,
        default=0.3,
        help="Fraction of dataset reserved for testing (default: 0.3).",
    )

    args = parser.parse_args()
    if not args.input.exists():
        raise FileNotFoundError(f"Labeled flows CSV not found: {args.input}")

    df = pd.read_csv(args.input)
    results = train_and_evaluate(df, test_size=args.test_size)
    report = format_metrics_report(results)

    args.metrics.parent.mkdir(parents=True, exist_ok=True)
    args.metrics.write_text(report, encoding="utf-8")

    # Save structured artifacts for downstream visualization
    results["confusion_matrix_df"].to_csv(args.metrics.parent / "confusion_matrix.csv")
    results["importance_df"].to_csv(
        args.metrics.parent / "feature_importance.csv", index=False
    )

    print(report)
    print(f"Saved metrics report -> {args.metrics}")


if __name__ == "__main__":
    main()
