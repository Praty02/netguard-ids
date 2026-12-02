"""Dataset loading: real CIC-IDS2017 CSVs or a synthetic generator for demos/tests."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

from .features import BENIGN, CICIDS_COLUMN_MAP, FEATURES, normalize_label

SYNTHETIC_CLASSES = [BENIGN, "DDOS", "DOS", "PORTSCAN", "BRUTE_FORCE"]


def load_cicids(paths: list[Path], sample_per_file: int | None = None, seed: int = 42) -> pd.DataFrame:
    """Load one or more CIC-IDS2017 ``MachineLearningCVE`` CSV files.

    Returns a DataFrame with the NetGuard ``FEATURES`` columns plus ``label``.
    """
    frames = []
    reverse = {v: k for k, v in CICIDS_COLUMN_MAP.items()}
    for path in paths:
        df = pd.read_csv(path, low_memory=False, encoding="latin-1")
        df.columns = [c.strip() for c in df.columns]
        missing = [c for c in CICIDS_COLUMN_MAP.values() if c not in df.columns]
        if missing or "Label" not in df.columns:
            raise ValueError(f"{path} is not a CIC-IDS2017 CSV (missing {missing or ['Label']})")
        df = df[list(CICIDS_COLUMN_MAP.values()) + ["Label"]].rename(columns=reverse)
        df["label"] = df.pop("Label").map(normalize_label)
        if sample_per_file and len(df) > sample_per_file:
            df = df.sample(sample_per_file, random_state=seed)
        frames.append(df)
    data = pd.concat(frames, ignore_index=True)
    return clean(data)


def clean(df: pd.DataFrame) -> pd.DataFrame:
    """Replace inf/NaN, clip negatives (dataset quirks) and enforce numeric dtypes."""
    df = df.copy()
    df[FEATURES] = df[FEATURES].apply(pd.to_numeric, errors="coerce")
    df[FEATURES] = df[FEATURES].replace([np.inf, -np.inf], np.nan).fillna(0)
    df[FEATURES] = df[FEATURES].clip(lower=0)
    return df


def _flow(rng: np.random.Generator, label: str) -> dict[str, float]:
    """Generate one synthetic flow whose statistics resemble the given traffic class."""
    if label == BENIGN:
        dport = rng.choice([80, 443, 443, 443, 53, 22, 8080, 3306])
        fwd = int(rng.integers(2, 40))
        bwd = int(rng.integers(1, 60))
        fwd_mean = rng.uniform(40, 600)
        bwd_mean = rng.uniform(60, 1400)
        duration = rng.uniform(5e3, 3e7)
        flags = dict(fin=rng.integers(0, 3), syn=rng.integers(1, 3), rst=rng.integers(0, 2),
                     psh=rng.integers(1, fwd + 1), ack=fwd + bwd - 1)
        win = rng.choice([29200, 64240, 65535, 8192])
    elif label == "DDOS":
        dport = 80
        fwd = int(rng.integers(3, 12))
        bwd = int(rng.integers(0, 4))
        fwd_mean = rng.uniform(0, 30)
        bwd_mean = rng.uniform(0, 20)
        duration = rng.uniform(1e2, 2e6)
        flags = dict(fin=0, syn=rng.integers(1, fwd + 1), rst=rng.integers(0, 2), psh=0, ack=rng.integers(0, 3))
        win = rng.choice([256, 512, 1024, 8192])
    elif label == "DOS":  # slow / application-layer DoS (slowloris, slowhttptest)
        dport = 80
        fwd = int(rng.integers(5, 25))
        bwd = int(rng.integers(0, 5))
        fwd_mean = rng.uniform(5, 60)
        bwd_mean = rng.uniform(0, 100)
        duration = rng.uniform(6e7, 1.2e8)
        flags = dict(fin=0, syn=1, rst=0, psh=rng.integers(1, fwd + 1), ack=fwd + bwd - 1)
        win = rng.choice([29200, 229])
    elif label == "PORTSCAN":
        dport = int(rng.integers(1, 65535))
        fwd = 1
        bwd = int(rng.integers(0, 2))
        fwd_mean = 0.0
        bwd_mean = 0.0
        duration = rng.uniform(1, 200)
        flags = dict(fin=0, syn=1, rst=bwd, psh=0, ack=0)
        win = rng.choice([1024, 2048, 4096])
    elif label == "BRUTE_FORCE":
        dport = rng.choice([22, 21])
        fwd = int(rng.integers(8, 30))
        bwd = int(rng.integers(8, 30))
        fwd_mean = rng.uniform(20, 90)
        bwd_mean = rng.uniform(30, 120)
        duration = rng.uniform(2e6, 1.2e7)
        flags = dict(fin=1, syn=1, rst=0, psh=rng.integers(4, fwd + 1), ack=fwd + bwd - 1)
        win = rng.choice([29200, 26883])
    else:
        raise ValueError(f"unknown synthetic class {label}")

    fwd_bytes = fwd * fwd_mean
    bwd_bytes = bwd * bwd_mean
    total_pkts = fwd + bwd
    seconds = max(duration / 1e6, 1e-6)
    iat_mean = duration / max(total_pkts - 1, 1)
    return {
        "dst_port": float(dport),
        "flow_duration": float(duration),
        "fwd_packets": float(fwd),
        "bwd_packets": float(bwd),
        "fwd_bytes": float(fwd_bytes),
        "bwd_bytes": float(bwd_bytes),
        "fwd_pkt_len_max": float(fwd_mean * rng.uniform(1.0, 2.0)),
        "fwd_pkt_len_mean": float(fwd_mean),
        "bwd_pkt_len_max": float(bwd_mean * rng.uniform(1.0, 2.0)),
        "bwd_pkt_len_mean": float(bwd_mean),
        "flow_bytes_per_s": float((fwd_bytes + bwd_bytes) / seconds),
        "flow_packets_per_s": float(total_pkts / seconds),
        "flow_iat_mean": float(iat_mean),
        "flow_iat_max": float(iat_mean * rng.uniform(1.0, 4.0)),
        "fin_flag_count": float(flags["fin"]),
        "syn_flag_count": float(flags["syn"]),
        "rst_flag_count": float(flags["rst"]),
        "psh_flag_count": float(flags["psh"]),
        "ack_flag_count": float(max(flags["ack"], 0)),
        "avg_packet_size": float((fwd_bytes + bwd_bytes) / max(total_pkts, 1)),
        "init_win_bytes_fwd": float(win),
    }


def synthetic_flows(n: int = 10_000, seed: int = 42, attack_ratio: float = 0.4,
                    overlap: float = 0.02) -> pd.DataFrame:
    """Generate a labelled synthetic dataset (benign-heavy, like real traffic).

    ``overlap`` is the fraction of flows whose statistics are drawn from a
    different class than their label (e.g. a failed benign connection that
    looks like a port scan). It keeps the task from being trivially separable,
    so metrics look like real-world results instead of a perfect 100%.
    """
    rng = np.random.default_rng(seed)
    attacks = SYNTHETIC_CLASSES[1:]
    labels = np.where(
        rng.random(n) < attack_ratio,
        rng.choice(attacks, size=n),
        BENIGN,
    )
    rows = []
    for lbl in labels:
        profile = str(rng.choice(SYNTHETIC_CLASSES)) if rng.random() < overlap else str(lbl)
        rows.append(_flow(rng, profile) | {"label": str(lbl)})
    return pd.DataFrame(rows, columns=FEATURES + ["label"])
