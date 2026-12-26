import json
from pathlib import Path

import numpy as np
import pandas as pd

TRAIN_PATH = Path("data/raw/unsw/UNSW_NB15_testing-set.csv")
TEST_PATH = Path("data/raw/unsw/UNSW_NB15_training-set.csv")
REPORT_PATH = Path("mlops/drift_report.json")

DRIFT_FEATURES = ["dur", "sbytes", "dbytes", "spkts", "dpkts", "rate", "sload", "dload"]


def calculate_psi(baseline: np.ndarray, current: np.ndarray, bins: int = 10) -> float:
    quantiles = np.linspace(0, 100, bins + 1)
    edges = np.unique(np.percentile(baseline, quantiles))
    if len(edges) < 2:
        return 0.0
    base_counts, _ = np.histogram(baseline, bins=edges)
    curr_counts, _ = np.histogram(current, bins=edges)
    base_pct = np.clip(base_counts / max(base_counts.sum(), 1), 1e-6, 1.0)
    curr_pct = np.clip(curr_counts / max(curr_counts.sum(), 1), 1e-6, 1.0)
    return float(np.sum((curr_pct - base_pct) * np.log(curr_pct / base_pct)))


def status_for(psi: float) -> str:
    if psi >= 0.25:
        return "DRIFT - Retrain"
    if psi >= 0.10:
        return "Moderate - Monitor"
    return "Stable"


def run_drift_check() -> None:
    base_df = pd.read_csv(TRAIN_PATH, usecols=DRIFT_FEATURES).fillna(0)
    curr_df = pd.read_csv(TEST_PATH, usecols=DRIFT_FEATURES).fillna(0)

    print("Data Drift Report (PSI: Train vs Unseen Test Split)\n")
    results = {}
    drifted = []
    for col in DRIFT_FEATURES:
        psi = round(calculate_psi(base_df[col].to_numpy(dtype=float), curr_df[col].to_numpy(dtype=float)), 4)
        status = status_for(psi)
        results[col] = {"psi": psi, "status": status}
        if psi >= 0.25:
            drifted.append(col)
        print(f"  {col:<10} | PSI={psi:<7.4f} | {status}")

    report = {
        "features_checked": len(DRIFT_FEATURES),
        "drifted_features": drifted,
        "retrain_recommended": len(drifted) > 0,
        "details": results,
    }
    REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nSaved drift report -> {REPORT_PATH}")
    if drifted:
        print(f"Action: Significant drift detected in {drifted} — schedule model retraining!")
    else:
        print("Action: All features stable — no retraining needed.")


if __name__ == "__main__":
    run_drift_check()