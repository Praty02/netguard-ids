"""Send a stream of synthetic flows (benign + attacks) to the NetGuard API.

Useful for demos and the viva: start the API and dashboard, then run::

    python scripts/simulate_traffic.py --rate 20 --duration 60
"""

from __future__ import annotations

import argparse
import random
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from netguard.data import synthetic_flows  # noqa: E402

ATTACKERS = ["203.0.113.7", "198.51.100.23", "192.0.2.45", "45.33.32.156"]


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--api", default="http://localhost:8000")
    p.add_argument("--api-key", default=None)
    p.add_argument("--rate", type=int, default=20, help="flows per second")
    p.add_argument("--duration", type=int, default=30, help="seconds to run")
    p.add_argument("--attack-ratio", type=float, default=0.3)
    args = p.parse_args()

    headers = {"X-API-Key": args.api_key} if args.api_key else {}
    total = args.rate * args.duration
    df = synthetic_flows(total, seed=random.randint(0, 10_000), attack_ratio=args.attack_ratio)
    rows = df.drop(columns="label").to_dict("records")
    truth = df["label"].tolist()
    for row, label in zip(rows, truth):
        row["src_ip"] = random.choice(ATTACKERS) if label != "BENIGN" else f"10.0.0.{random.randint(2, 254)}"
        row["dst_ip"] = "10.0.0.1"

    sent = correct = 0
    with httpx.Client(base_url=args.api.rstrip("/"), headers=headers, timeout=30) as client:
        for i in range(0, total, args.rate):
            chunk, labels = rows[i:i + args.rate], truth[i:i + args.rate]
            r = client.post("/predict/batch", json={"flows": chunk})
            r.raise_for_status()
            preds = r.json()["predictions"]
            sent += len(chunk)
            correct += sum(p["label"] == t for p, t in zip(preds, labels))
            print(f"\rsent {sent}/{total}  accuracy so far {correct / sent:.1%}", end="", flush=True)
            time.sleep(1)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
