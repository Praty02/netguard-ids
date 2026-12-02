"""FastAPI service that scores network flows and keeps an alert log.

Run::

    uvicorn netguard.api:create_app --factory --reload
"""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .features import FEATURES
from .model import DEFAULT_MODEL_PATH, Detector
from .store import AlertStore


class FlowIn(BaseModel):
    """Flow features (see ``netguard.features.FEATURES``) plus optional metadata."""

    dst_port: float = Field(ge=0, le=65535)
    flow_duration: float = Field(ge=0)
    fwd_packets: float = Field(ge=0)
    bwd_packets: float = Field(ge=0)
    fwd_bytes: float = Field(ge=0)
    bwd_bytes: float = Field(ge=0)
    fwd_pkt_len_max: float = Field(0, ge=0)
    fwd_pkt_len_mean: float = Field(0, ge=0)
    bwd_pkt_len_max: float = Field(0, ge=0)
    bwd_pkt_len_mean: float = Field(0, ge=0)
    flow_bytes_per_s: float = Field(0, ge=0)
    flow_packets_per_s: float = Field(0, ge=0)
    flow_iat_mean: float = Field(0, ge=0)
    flow_iat_max: float = Field(0, ge=0)
    fin_flag_count: float = Field(0, ge=0)
    syn_flag_count: float = Field(0, ge=0)
    rst_flag_count: float = Field(0, ge=0)
    psh_flag_count: float = Field(0, ge=0)
    ack_flag_count: float = Field(0, ge=0)
    avg_packet_size: float = Field(0, ge=0)
    init_win_bytes_fwd: float = Field(0, ge=0)

    src_ip: str | None = None
    dst_ip: str | None = None

    def feature_dict(self) -> dict[str, float]:
        return {name: getattr(self, name) for name in FEATURES}


class PredictionOut(BaseModel):
    label: str
    confidence: float
    is_attack: bool
    severity: str
    probabilities: dict[str, float]


class BatchIn(BaseModel):
    flows: list[FlowIn] = Field(min_length=1, max_length=5000)


class BatchOut(BaseModel):
    predictions: list[PredictionOut]
    attacks: int


def create_app(model_path: Path | str | None = None, db_path: str | None = None,
               api_key: str | None = None) -> FastAPI:
    model_path = Path(model_path or os.getenv("NETGUARD_MODEL", DEFAULT_MODEL_PATH))
    db_path = db_path or os.getenv("NETGUARD_DB", "data/netguard.db")
    api_key = api_key if api_key is not None else os.getenv("NETGUARD_API_KEY")

    app = FastAPI(
        title="NetGuard IDS",
        version="1.0.0",
        description="Machine-learning network intrusion detection API",
    )
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

    if not model_path.exists():
        raise RuntimeError(
            f"Model not found at {model_path}. Train one first: python -m netguard.train --synthetic 20000"
        )
    detector = Detector(model_path)
    store = AlertStore(db_path)
    app.state.detector = detector
    app.state.store = store

    def require_key(x_api_key: str | None = Header(default=None)) -> None:
        if api_key and x_api_key != api_key:
            raise HTTPException(status_code=401, detail="invalid or missing X-API-Key")

    def score(flows: list[FlowIn]) -> list[PredictionOut]:
        preds = detector.predict_many([f.feature_dict() for f in flows])
        for flow, p in zip(flows, preds):
            store.record(p.label, p.severity, p.confidence, p.is_attack,
                         flow.src_ip, flow.dst_ip, int(flow.dst_port))
        return [PredictionOut(**p.__dict__) for p in preds]

    @app.get("/health")
    def health():
        return {"status": "ok", "model_loaded": True}

    @app.get("/model")
    def model_info():
        m = detector.metrics
        return {
            "classes": detector.classes,
            "features": detector.features,
            "source": detector.source,
            "trained_at": detector.trained_at,
            "metrics": {k: m.get(k) for k in ("model", "accuracy", "f1_macro", "detection_rate",
                                              "false_positive_rate", "train_rows", "test_rows")},
            "feature_importance": m.get("feature_importance", {}),
        }

    @app.post("/predict", response_model=PredictionOut, dependencies=[Depends(require_key)])
    def predict(flow: FlowIn):
        return score([flow])[0]

    @app.post("/predict/batch", response_model=BatchOut, dependencies=[Depends(require_key)])
    def predict_batch(batch: BatchIn):
        preds = score(batch.flows)
        return BatchOut(predictions=preds, attacks=sum(p.is_attack for p in preds))

    @app.get("/alerts")
    def alerts(limit: int = Query(50, ge=1, le=1000), severity: str | None = None):
        return store.alerts(limit, severity)

    @app.get("/stats")
    def stats():
        return store.stats()

    @app.delete("/alerts", dependencies=[Depends(require_key)])
    def reset():
        store.reset()
        return {"status": "cleared"}

    return app
