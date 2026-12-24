import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

# Note: Kaggle's mrwellsdavid copy swaps the two filenames by size
TRAIN_PATH = Path("data/raw/unsw/UNSW_NB15_testing-set.csv")   # 175,341 rows
TEST_PATH = Path("data/raw/unsw/UNSW_NB15_training-set.csv")   #  82,332 rows
MODEL_PATH = Path("models/random_forest_unsw.joblib")
METRICS_PATH = Path("models/rf_metrics.json")

DROP_COLS = ["id", "label", "attack_cat"]
CAT_COLS = ["proto", "service", "state"]


def load_split(path: Path) -> tuple[pd.DataFrame, pd.Series, pd.Series]:
    df = pd.read_csv(path)
    y_cat = df["attack_cat"].fillna("Normal").astype(str).str.strip()
    y_bin = df["label"].astype(int)
    X = df.drop(columns=DROP_COLS)
    num_cols = [c for c in X.columns if c not in CAT_COLS]
    X[num_cols] = X[num_cols].replace([np.inf, -np.inf], np.nan).fillna(0)
    X[CAT_COLS] = X[CAT_COLS].fillna("unknown").astype(str)
    return X, y_cat, y_bin


def train_and_evaluate() -> None:
    print("Loading UNSW-NB15 splits...")
    X_train, y_train_cat, _ = load_split(TRAIN_PATH)
    X_test, y_test_cat, y_test_bin = load_split(TEST_PATH)
    print(f"  Train rows: {len(X_train):,} | Test rows: {len(X_test):,}")

    num_cols = [c for c in X_train.columns if c not in CAT_COLS]
    preprocessor = ColumnTransformer(
        transformers=[
            ("cat", OneHotEncoder(handle_unknown="ignore", sparse_output=True), CAT_COLS),
            ("num", "passthrough", num_cols),
        ]
    )

    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=18,
        min_samples_leaf=2,
        class_weight="balanced_subsample",
        n_jobs=-1,
        random_state=42,
    )

    pipeline = Pipeline([
        ("preprocess", preprocessor),
        ("clf", model),
    ])

    print("Training Random Forest (takes ~15-30s)...")
    pipeline.fit(X_train, y_train_cat)

    print("Evaluating on unseen test set...")
    y_pred_cat = pipeline.predict(X_test)
    probs = pipeline.predict_proba(X_test)
    normal_idx = list(pipeline.classes_).index("Normal")
    attack_prob = 1.0 - probs[:, normal_idx]
    y_pred_bin = (y_pred_cat != "Normal").astype(int)

    metrics = {
        "model": "RandomForestClassifier",
        "dataset": "UNSW-NB15",
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "binary_accuracy": round(float(accuracy_score(y_test_bin, y_pred_bin)), 4),
        "binary_precision": round(float(precision_score(y_test_bin, y_pred_bin)), 4),
        "binary_recall": round(float(recall_score(y_test_bin, y_pred_bin)), 4),
        "binary_f1": round(float(f1_score(y_test_bin, y_pred_bin)), 4),
        "binary_roc_auc": round(float(roc_auc_score(y_test_bin, attack_prob)), 4),
        "multiclass_weighted_f1": round(float(f1_score(y_test_cat, y_pred_cat, average="weighted")), 4),
    }

    print("\n--- Binary Detection Metrics (Normal vs Attack) ---")
    for k in ("binary_accuracy", "binary_precision", "binary_recall", "binary_f1", "binary_roc_auc"):
        print(f"  {k:<18}: {metrics[k]:.4f}")

    print("\n--- Multi-Class Attack Report ---")
    print(classification_report(y_test_cat, y_pred_cat, zero_division=0))

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, MODEL_PATH, compress=3)
    METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(f"Saved model   -> {MODEL_PATH} ({MODEL_PATH.stat().st_size / (1024*1024):.1f} MB)")
    print(f"Saved metrics -> {METRICS_PATH}")


if __name__ == "__main__":
    train_and_evaluate()