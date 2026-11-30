#!/usr/bin/env python3
"""
Encrypted Traffic Classifier for NDR & Encrypted Botnet Fingerprinting.

Trains and compares classifiers strictly on encrypted network metadata features
(flow timing, packet/byte volumes, ratios, conn_state, and HASSH handshake
fingerprints), explicitly excluding decrypted payloads, credentials, or raw IPs.

Supports:
  - 5-fold GroupKFold cross-validation grouped by src_ip_hash (prevents IP leakage)
  - Optional temporal train/test split (--split-date YYYY-MM-DD)
  - Baseline comparison (LogisticRegression, DecisionTree, RandomForest)
"""

from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import GroupKFold, cross_val_score, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.tree import DecisionTreeClassifier


CORE_NUMERIC_FEATURES = [
    "duration",
    "orig_bytes",
    "resp_bytes",
    "orig_pkts",
    "resp_pkts",
    "bytes_per_packet",
    "pkt_ratio",
]
OPTIONAL_NUMERIC_FEATURES = ["orig_pkt_rate", "byte_asymmetry"]
NUMERIC_FEATURES = CORE_NUMERIC_FEATURES + OPTIONAL_NUMERIC_FEATURES
CATEGORICAL_FEATURES = ["conn_state", "hassh"]
ALLOWED_FEATURES = CORE_NUMERIC_FEATURES + ["hassh"]


def _build_preprocessor(
    num_cols: list[str], cat_cols: list[str], scale_numeric: bool = False
) -> ColumnTransformer:
    num_step = StandardScaler() if scale_numeric else "passthrough"
    return ColumnTransformer(
        transformers=[
            ("num", num_step, num_cols),
            ("cat", OneHotEncoder(handle_unknown="ignore", sparse_output=False), cat_cols),
        ]
    )


def train_and_evaluate(
    df: pd.DataFrame,
    test_size: float = 0.3,
    random_state: int = 42,
    split_date: str | None = None,
) -> dict[str, object]:
    """Train RandomForestClassifier + baselines on encrypted metadata only."""
    if df.empty:
        raise ValueError("Input dataset is empty. Cannot train classifier.")

    missing_cols = [c for c in [*ALLOWED_FEATURES, "label"] if c not in df.columns]
    if missing_cols:
        raise ValueError(f"Missing required columns in dataset: {missing_cols}")

    active_num = [c for c in NUMERIC_FEATURES if c in df.columns]
    active_cat = [c for c in CATEGORICAL_FEATURES if c in df.columns]
    active_features = active_num + active_cat

    X = df[active_features].copy()
    for col in active_num:
        X[col] = pd.to_numeric(X[col], errors="coerce").fillna(0.0)
    for col in active_cat:
        X[col] = X[col].fillna("unknown").astype(str)

    y = df["label"].astype(str)
    classes = sorted(y.unique().tolist())
    if len(classes) < 2:
        raise ValueError(f"Need at least 2 classes to train classifier, found: {classes}")

    split_mode = f"Stratified {int((1 - test_size) * 100)}/{int(test_size * 100)} Holdout"
    if split_date and "timestamp" in df.columns:
        ts = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
        cutoff = pd.Timestamp(split_date, tz="UTC")
        train_mask = ts < cutoff
        test_mask = ts >= cutoff
        if train_mask.any() and test_mask.any():
            X_train, X_test = X[train_mask], X[test_mask]
            y_train, y_test = y[train_mask], y[test_mask]
            split_mode = f"Temporal Split (train < {split_date}, test >= {split_date})"
        else:
            X_train, X_test, y_train, y_test = train_test_split(
                X, y, test_size=test_size, stratify=y, random_state=random_state
            )
    else:
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, stratify=y, random_state=random_state
        )

    models = {
        "LogisticRegression": Pipeline(
            [
                ("preprocessor", _build_preprocessor(active_num, active_cat, scale_numeric=True)),
                ("classifier", LogisticRegression(max_iter=1000, class_weight="balanced", random_state=random_state)),
            ]
        ),
        "DecisionTree": Pipeline(
            [
                ("preprocessor", _build_preprocessor(active_num, active_cat, scale_numeric=False)),
                ("classifier", DecisionTreeClassifier(max_depth=8, class_weight="balanced", random_state=random_state)),
            ]
        ),
        "RandomForest": Pipeline(
            [
                ("preprocessor", _build_preprocessor(active_num, active_cat, scale_numeric=False)),
                ("classifier", RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=random_state)),
            ]
        ),
    }

    groups = df["src_ip_hash"].fillna("unknown").astype(str) if "src_ip_hash" in df.columns else None
    n_splits = min(5, groups.nunique()) if groups is not None else 0
    gkf = GroupKFold(n_splits=n_splits) if n_splits >= 2 else None

    comparison_rows = []
    for name, pipe in models.items():
        pipe.fit(X_train, y_train)
        preds = pipe.predict(X_test)
        holdout_f1 = f1_score(y_test, preds, average="macro", zero_division=0)

        if gkf is not None and groups is not None:
            cv_scores = cross_val_score(pipe, X, y, cv=gkf, groups=groups, scoring="f1_macro")
            cv_mean, cv_std = float(np.mean(cv_scores)), float(np.std(cv_scores))
        else:
            cv_mean, cv_std = float(holdout_f1), 0.0

        comparison_rows.append(
            {
                "model": name,
                "holdout_macro_f1": round(float(holdout_f1), 4),
                "group_cv_macro_f1_mean": round(cv_mean, 4),
                "group_cv_macro_f1_std": round(cv_std, 4),
            }
        )

    comparison_df = pd.DataFrame(comparison_rows).sort_values("group_cv_macro_f1_mean", ascending=False).reset_index(drop=True)

    rf_pipe = models["RandomForest"]
    y_pred = rf_pipe.predict(X_test)

    report_text = classification_report(y_test, y_pred, labels=classes, zero_division=0)
    cm = confusion_matrix(y_test, y_pred, labels=classes)
    cm_df = pd.DataFrame(cm, index=classes, columns=classes)

    fitted_pre = rf_pipe.named_steps["preprocessor"]
    fitted_rf = rf_pipe.named_steps["classifier"]
    feature_names = fitted_pre.get_feature_names_out().tolist()
    importances = fitted_rf.feature_importances_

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
        "split_mode": split_mode,
        "cv_folds": n_splits,
        "active_num": active_num,
        "active_cat": active_cat,
        "class_distribution": y.value_counts().to_dict(),
        "classes": classes,
        "report_text": report_text,
        "confusion_matrix_df": cm_df,
        "importance_df": importance_df,
        "comparison_df": comparison_df,
    }


def format_metrics_report(results: dict[str, object]) -> str:
    """Format evaluation metrics into a structured text report."""
    lines = [
        "=" * 72,
        "NDR ENCRYPTED TRAFFIC CLASSIFIER - MODEL EVALUATION REPORT",
        "=" * 72,
        f"Total Labeled Flows : {results['total_samples']}",
        f"Training Samples    : {results['train_samples']}",
        f"Testing Samples     : {results['test_samples']}",
        f"Split Strategy      : {results['split_mode']}",
        f"GroupKFold CV       : {results['cv_folds']}-fold grouped by src_ip_hash",
        "",
        "Features Used (Encrypted Metadata Only; Payloads/Credentials/Raw IPs Excluded):",
        f"  Numeric     : {', '.join(results['active_num'])}",  # type: ignore[arg-type]
        f"  Categorical : {', '.join(results['active_cat'])} (One-Hot Encoded)",  # type: ignore[arg-type]
        "",
        "Dataset Class Distribution:",
    ]
    for cls, cnt in results["class_distribution"].items():  # type: ignore[union-attr]
        lines.append(f"  - {cls}: {cnt}")

    lines.extend(
        [
            "",
            "-" * 72,
            "BASELINE VS. RANDOM FOREST COMPARISON (Macro F1)",
            "-" * 72,
            results["comparison_df"].to_string(index=False),  # type: ignore[union-attr]
            "",
            "-" * 72,
            "RANDOM FOREST CLASSIFICATION REPORT",
            "-" * 72,
            str(results["report_text"]).rstrip(),
            "",
            "-" * 72,
            "CONFUSION MATRIX (Rows=Actual, Cols=Predicted)",
            "-" * 72,
            results["confusion_matrix_df"].to_string(),  # type: ignore[union-attr]
            "",
            "-" * 72,
            "FEATURE IMPORTANCE RANKINGS (RandomForest)",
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
        description="Train and compare classifiers on encrypted flow metadata."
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
    parser.add_argument(
        "--split-date",
        default=None,
        help="Optional ISO date (YYYY-MM-DD) for temporal train/test split (e.g., 2027-01-01).",
    )

    args = parser.parse_args()
    if not args.input.exists():
        raise FileNotFoundError(f"Labeled flows CSV not found: {args.input}")

    df = pd.read_csv(args.input)
    results = train_and_evaluate(df, test_size=args.test_size, split_date=args.split_date)
    report = format_metrics_report(results)

    args.metrics.parent.mkdir(parents=True, exist_ok=True)
    args.metrics.write_text(report, encoding="utf-8")

    results["confusion_matrix_df"].to_csv(args.metrics.parent / "confusion_matrix.csv")  # type: ignore[union-attr]
    results["importance_df"].to_csv(args.metrics.parent / "feature_importance.csv", index=False)  # type: ignore[union-attr]
    results["comparison_df"].to_csv(args.metrics.parent / "model_comparison.csv", index=False)  # type: ignore[union-attr]

    print(report)
    print(f"Saved metrics report -> {args.metrics}")


if __name__ == "__main__":
    main()
