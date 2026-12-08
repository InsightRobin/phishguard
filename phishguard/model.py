"""Training, evaluation and prediction."""

from __future__ import annotations

import json
import time
from functools import lru_cache
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from . import dataset, rules
from .features import FEATURE_NAMES, to_vector

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MODEL_PATH = ROOT / "models" / "phishguard.joblib"
DEFAULT_DATA_PATH = ROOT / "data" / "sample_urls.csv"

# Probability bands used for the verdict shown to users.
THRESHOLDS = {"phishing": 0.70, "suspicious": 0.40}


def build_matrix(urls: list[str]) -> np.ndarray:
    return np.array([to_vector(u) for u in urls], dtype=float)


def train(
    data_path: str | Path | None = None,
    model_path: str | Path = DEFAULT_MODEL_PATH,
    url_col: str = "url",
    label_col: str = "label",
    test_size: float = 0.2,
    seed: int = 42,
) -> dict:
    """Train a Random Forest, save it and return evaluation metrics."""
    data_path = Path(data_path) if data_path else DEFAULT_DATA_PATH
    if not data_path.exists():
        dataset.save_csv(dataset.generate(), data_path)

    urls, labels = dataset.load_csv(data_path, url_col, label_col)
    if len(set(labels)) < 2:
        raise ValueError("Dataset needs both phishing (1) and legitimate (0) examples.")

    start = time.perf_counter()
    X = build_matrix(urls)
    y = np.array(labels)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=seed, stratify=y
    )

    clf = RandomForestClassifier(
        n_estimators=300,
        max_depth=None,
        min_samples_leaf=2,
        class_weight="balanced",
        n_jobs=-1,
        random_state=seed,
    )
    clf.fit(X_train, y_train)

    proba = clf.predict_proba(X_test)[:, 1]
    pred = (proba >= 0.5).astype(int)
    importances = sorted(
        zip(FEATURE_NAMES, clf.feature_importances_, strict=True), key=lambda x: x[1], reverse=True
    )

    metrics = {
        "dataset": str(data_path.name),
        "samples": int(len(y)),
        "train_size": int(len(y_train)),
        "test_size": int(len(y_test)),
        "accuracy": round(float(accuracy_score(y_test, pred)), 4),
        "precision": round(float(precision_score(y_test, pred)), 4),
        "recall": round(float(recall_score(y_test, pred)), 4),
        "f1": round(float(f1_score(y_test, pred)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, proba)), 4),
        "confusion_matrix": confusion_matrix(y_test, pred).tolist(),
        "top_features": [{"feature": f, "importance": round(float(i), 4)} for f, i in importances[:10]],
        "training_seconds": round(time.perf_counter() - start, 2),
        "report": classification_report(y_test, pred, target_names=["legitimate", "phishing"]),
    }

    model_path = Path(model_path)
    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": clf, "features": FEATURE_NAMES, "metrics": metrics}, model_path)
    metrics_path = model_path.with_suffix(".metrics.json")
    metrics_path.write_text(json.dumps({k: v for k, v in metrics.items() if k != "report"}, indent=2))
    load_model.cache_clear()
    return metrics


@lru_cache(maxsize=4)
def load_model(model_path: str | Path = DEFAULT_MODEL_PATH) -> dict:
    """Load a saved model, training one on the demo data if none exists."""
    model_path = Path(model_path)
    if not model_path.exists():
        train(model_path=model_path)
    bundle = joblib.load(model_path)
    if bundle.get("features") != FEATURE_NAMES:
        raise RuntimeError(
            "Saved model was trained with a different feature set. "
            "Retrain it with: python -m phishguard train"
        )
    return bundle


def verdict(probability: float) -> str:
    if probability >= THRESHOLDS["phishing"]:
        return "phishing"
    if probability >= THRESHOLDS["suspicious"]:
        return "suspicious"
    return "safe"


def predict(url: str, model_path: str | Path = DEFAULT_MODEL_PATH) -> dict:
    """Score a single URL and explain the result."""
    if not url or not url.strip():
        raise ValueError("URL must not be empty.")
    if len(url) > 2048:
        raise ValueError("URL is too long (max 2048 characters).")

    bundle = load_model(str(model_path))
    proba = float(bundle["model"].predict_proba([to_vector(url)])[0][1])
    return {
        "url": url.strip(),
        "probability": round(proba, 4),
        "risk_score": int(round(proba * 100)),
        "verdict": verdict(proba),
        "reasons": rules.explain(url),
        "details": rules.summary(url),
    }


def predict_many(urls: list[str], model_path: str | Path = DEFAULT_MODEL_PATH) -> list[dict]:
    return [predict(u, model_path) for u in urls if u.strip()]
