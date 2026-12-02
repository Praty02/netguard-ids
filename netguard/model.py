"""Model training, persistence and inference."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score
from sklearn.model_selection import train_test_split

from .features import BENIGN, FEATURES, severity_for

DEFAULT_MODEL_PATH = Path("models/netguard_model.joblib")


@dataclass
class Prediction:
    label: str
    confidence: float
    is_attack: bool
    severity: str
    probabilities: dict[str, float] = field(default_factory=dict)


def build_estimator(kind: str = "random_forest", seed: int = 42):
    if kind == "random_forest":
        return RandomForestClassifier(
            n_estimators=200,
            max_depth=None,
            min_samples_leaf=1,
            class_weight="balanced_subsample",
            n_jobs=-1,
            random_state=seed,
        )
    if kind == "gradient_boosting":
        return HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1, random_state=seed)
    raise ValueError(f"unknown model kind: {kind}")


def train(df: pd.DataFrame, kind: str = "random_forest", test_size: float = 0.2, seed: int = 42) -> tuple[Any, dict]:
    """Train a classifier and return ``(estimator, metrics)``."""
    X = df[FEATURES].to_numpy(dtype=np.float64)
    y = df["label"].astype(str).to_numpy()
    stratify = y if pd.Series(y).value_counts().min() >= 2 else None
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=seed, stratify=stratify
    )
    est = build_estimator(kind, seed)
    est.fit(X_train, y_train)
    y_pred = est.predict(X_test)

    labels = sorted(set(y))
    metrics = {
        "model": kind,
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "f1_macro": round(float(f1_score(y_test, y_pred, average="macro")), 4),
        "detection_rate": _detection_rate(y_test, y_pred),
        "false_positive_rate": _false_positive_rate(y_test, y_pred),
        "labels": labels,
        "confusion_matrix": confusion_matrix(y_test, y_pred, labels=labels).tolist(),
        "report": classification_report(y_test, y_pred, output_dict=True, zero_division=0),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
    }
    if hasattr(est, "feature_importances_"):
        metrics["feature_importance"] = dict(
            sorted(
                ((f, round(float(i), 4)) for f, i in zip(FEATURES, est.feature_importances_)),
                key=lambda kv: kv[1],
                reverse=True,
            )
        )
    return est, metrics


def _detection_rate(y_true, y_pred) -> float:
    attacks = np.asarray(y_true) != BENIGN
    if not attacks.any():
        return 0.0
    return round(float((np.asarray(y_pred)[attacks] != BENIGN).mean()), 4)


def _false_positive_rate(y_true, y_pred) -> float:
    benign = np.asarray(y_true) == BENIGN
    if not benign.any():
        return 0.0
    return round(float((np.asarray(y_pred)[benign] != BENIGN).mean()), 4)


def save(est, metrics: dict, path: Path = DEFAULT_MODEL_PATH, source: str = "unknown") -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    bundle = {
        "estimator": est,
        "features": FEATURES,
        "classes": [str(c) for c in est.classes_],
        "metrics": metrics,
        "source": source,
        "trained_at": datetime.now(UTC).isoformat(),
    }
    joblib.dump(bundle, path)
    summary = {k: v for k, v in bundle.items() if k != "estimator"}
    path.with_suffix(".metrics.json").write_text(json.dumps(summary, indent=2))
    return path


class Detector:
    """Loads a saved model bundle and scores flows."""

    def __init__(self, path: Path = DEFAULT_MODEL_PATH):
        bundle = joblib.load(path)
        self.estimator = bundle["estimator"]
        self.features: list[str] = bundle["features"]
        self.classes: list[str] = bundle["classes"]
        self.metrics: dict = bundle.get("metrics", {})
        self.source: str = bundle.get("source", "unknown")
        self.trained_at: str = bundle.get("trained_at", "")

    def predict_many(self, flows: list[dict[str, float]]) -> list[Prediction]:
        if not flows:
            return []
        X = np.array([[float(f.get(name, 0.0) or 0.0) for name in self.features] for f in flows])
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
        proba = self.estimator.predict_proba(X)
        out = []
        for row in proba:
            idx = int(np.argmax(row))
            label = self.classes[idx]
            out.append(
                Prediction(
                    label=label,
                    confidence=round(float(row[idx]), 4),
                    is_attack=label != BENIGN,
                    severity=severity_for(label),
                    probabilities={c: round(float(p), 4) for c, p in zip(self.classes, row) if p > 0.001},
                )
            )
        return out

    def predict(self, flow: dict[str, float]) -> Prediction:
        return self.predict_many([flow])[0]
