import pytest
from fastapi.testclient import TestClient

from netguard.api import create_app
from netguard.data import synthetic_flows
from netguard.features import FEATURES
from netguard.model import save, train


@pytest.fixture(scope="module")
def model_path(tmp_path_factory):
    est, metrics = train(synthetic_flows(3000, seed=7))
    return save(est, metrics, tmp_path_factory.mktemp("m") / "model.joblib", source="test")


@pytest.fixture()
def client(model_path, tmp_path):
    app = create_app(model_path, str(tmp_path / "t.db"), api_key="")
    return TestClient(app)


def flow(label: str, seed: int = 0) -> dict:
    df = synthetic_flows(400, seed=seed, overlap=0)
    return df[df.label == label].iloc[0][FEATURES].to_dict()


def test_health_and_model(client):
    assert client.get("/health").json()["status"] == "ok"
    info = client.get("/model").json()
    assert "BENIGN" in info["classes"] and info["metrics"]["accuracy"] > 0.9


def test_predict_attack_creates_alert(client):
    body = flow("DDOS") | {"src_ip": "203.0.113.7", "dst_ip": "10.0.0.1"}
    r = client.post("/predict", json=body)
    assert r.status_code == 200
    p = r.json()
    assert p["label"] == "DDOS" and p["is_attack"] and p["severity"] == "critical"
    alerts = client.get("/alerts").json()
    assert alerts[0]["src_ip"] == "203.0.113.7"
    stats = client.get("/stats").json()
    assert stats["attack_flows"] == 1 and stats["top_sources"][0]["src_ip"] == "203.0.113.7"


def test_batch_and_benign(client):
    r = client.post("/predict/batch", json={"flows": [flow("BENIGN"), flow("PORTSCAN")]})
    assert r.status_code == 200
    labels = [p["label"] for p in r.json()["predictions"]]
    assert labels == ["BENIGN", "PORTSCAN"]
    assert r.json()["attacks"] == 1


def test_validation_rejects_bad_input(client):
    bad = flow("BENIGN") | {"dst_port": 70000}
    assert client.post("/predict", json=bad).status_code == 422
    assert client.post("/predict/batch", json={"flows": []}).status_code == 422


def test_api_key_enforced(model_path, tmp_path):
    c = TestClient(create_app(model_path, str(tmp_path / "k.db"), api_key="secret"))
    assert c.post("/predict", json=flow("BENIGN")).status_code == 401
    assert c.post("/predict", json=flow("BENIGN"), headers={"X-API-Key": "secret"}).status_code == 200


def test_missing_model_gives_clear_error(tmp_path):
    with pytest.raises(RuntimeError, match="Train one first"):
        create_app(tmp_path / "nope.joblib", str(tmp_path / "x.db"))
