import pandas as pd
import pytest

from netguard.data import SYNTHETIC_CLASSES, clean, synthetic_flows
from netguard.features import FEATURES, normalize_label, severity_for
from netguard.model import Detector, save, train


def test_synthetic_dataset_shape():
    df = synthetic_flows(500, seed=1)
    assert list(df.columns) == FEATURES + ["label"]
    assert set(df["label"]) <= set(SYNTHETIC_CLASSES)
    assert (df[FEATURES] >= 0).all().all()


def test_clean_handles_inf_and_nan():
    df = synthetic_flows(10, seed=2)
    df.loc[0, "flow_bytes_per_s"] = float("inf")
    df.loc[1, "flow_iat_mean"] = float("nan")
    df.loc[2, "flow_duration"] = -5
    out = clean(df)
    assert out[FEATURES].notna().all().all()
    assert (out[FEATURES] >= 0).all().all()


@pytest.mark.parametrize("raw,expected", [
    ("BENIGN", "BENIGN"), ("DDoS", "DDOS"), ("DoS Hulk", "DOS"), ("PortScan", "PORTSCAN"),
    ("SSH-Patator", "BRUTE_FORCE"), ("Web Attack – XSS", "WEB_ATTACK"), ("weird", "OTHER"),
])
def test_label_normalisation(raw, expected):
    assert normalize_label(raw) == expected


def test_severity():
    assert severity_for("DDOS") == "critical"
    assert severity_for("BENIGN") == "none"


def test_training_reaches_high_accuracy_and_roundtrips(tmp_path):
    df = synthetic_flows(4000, seed=3)
    est, metrics = train(df)
    assert metrics["accuracy"] > 0.95
    assert metrics["detection_rate"] > 0.95
    assert metrics["false_positive_rate"] < 0.05

    path = save(est, metrics, tmp_path / "m.joblib", source="test")
    assert path.with_suffix(".metrics.json").exists()

    det = Detector(path)
    sample = synthetic_flows(200, seed=99, overlap=0)
    preds = det.predict_many(sample[FEATURES].to_dict("records"))
    acc = (pd.Series([p.label for p in preds]) == sample["label"].values).mean()
    assert acc > 0.9
    assert all(0 <= p.confidence <= 1 for p in preds)
    assert det.predict_many([]) == []
