# Capstone Engineering Note — Pipeline Upgrades for 2-Month Live Collection (Dec 1 – Feb 1)

**Repository:** `austinhttps/ndrcapstone`  
**Project:** Hybrid Network Detection and Response (NDR) & Encrypted Botnet Fingerprinting  
**Date:** 2026-11-29  

## Context
With the AWS EC2 Cowrie + Zeek sensor running live for a 2-month collection window (Dec 1 – Feb 1), the analysis pipeline was upgraded beyond basic single-split evaluation to support academic-grade generalization testing and baseline benchmarking. *(Directory/`.gz` log ingestion and cached GeoIP enrichment were already in place from commits `08f5540` and `8f0cc2c`.)*

## Changes Made

1. **Expanded Encrypted-Only Flow Features (`pipeline/correlate_logs.py`)**
   - Added `orig_pkt_rate` (`orig_pkts / max(duration, 0.001)`), `byte_asymmetry` (`orig_bytes / (resp_bytes + 1.0)`), and `conn_state` (Zeek TCP connection state such as `SF`, `S0`, `REJ`) to `OUTPUT_COLUMNS`.
   - **Why:** These header-level features help separate short-lived scanners from sustained brute-force and interactive sessions without inspecting any decrypted payloads or credentials.

2. **Leakage-Resistant Evaluation & Baseline Comparison (`pipeline/train_classifier.py`)**
   - **5-Fold `GroupKFold` Cross-Validation (grouped by `src_ip_hash`):** Ensures no attacker IP appears in both training and validation folds, preventing IP-memorization data leakage across 2 months of repeated botnet campaigns.
   - **Optional Temporal Train/Test Split (`--split-date YYYY-MM-DD`):** Enables chronological evaluation (e.g., train on December, test on January) to measure generalization to future botnets.
   - **Baseline Model Benchmarking:** Evaluates `LogisticRegression` and `DecisionTreeClassifier` alongside `RandomForestClassifier`, reporting holdout Macro F1 and GroupKFold Macro F1 (mean ± std) in `output/model_metrics.txt` and `output/model_comparison.csv`.

3. **Model Comparison Chart (`pipeline/generate_charts.py`)**
   - Added `model_comparison.png` (300 DPI) plotting GroupKFold Macro F1 mean ± standard deviation across all three classifiers for direct inclusion in the capstone paper.

4. **Verification**
   - All 9 unit tests in `tests/test_pipeline.py` passed (`Ran 9 tests in 1.529s — OK`), and the full pipeline (`correlate_logs.py` → `train_classifier.py` → `generate_charts.py`) ran cleanly on `sample_data/`.
