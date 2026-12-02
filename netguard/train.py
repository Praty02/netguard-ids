"""Train a NetGuard model.

Examples
--------
Synthetic data (works offline, good for demos)::

    python -m netguard.train --synthetic 20000

Real CIC-IDS2017 data (download the MachineLearningCVE CSVs first)::

    python -m netguard.train --cicids data/MachineLearningCVE/*.csv --sample 50000
"""

from __future__ import annotations

import argparse
import glob
from pathlib import Path

from .data import load_cicids, synthetic_flows
from .model import DEFAULT_MODEL_PATH, save, train


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Train the NetGuard intrusion detection model")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--synthetic", type=int, metavar="N", help="generate N synthetic flows")
    src.add_argument("--cicids", nargs="+", metavar="CSV", help="CIC-IDS2017 CSV files (globs allowed)")
    p.add_argument("--sample", type=int, default=None, help="max rows sampled per CSV file")
    p.add_argument("--model", choices=["random_forest", "gradient_boosting"], default="random_forest")
    p.add_argument("--out", type=Path, default=DEFAULT_MODEL_PATH)
    p.add_argument("--seed", type=int, default=42)
    args = p.parse_args(argv)

    if args.synthetic:
        df = synthetic_flows(args.synthetic, seed=args.seed)
        source = f"synthetic:{args.synthetic}"
    else:
        files = sorted({Path(f) for pattern in args.cicids for f in glob.glob(pattern)})
        if not files:
            p.error("no CSV files matched")
        df = load_cicids(files, sample_per_file=args.sample, seed=args.seed)
        source = f"cicids2017:{len(files)} files"

    print(f"Loaded {len(df):,} flows from {source}")
    print(df["label"].value_counts().to_string(), "\n")

    est, metrics = train(df, kind=args.model, seed=args.seed)
    path = save(est, metrics, args.out, source=source)

    print(f"Accuracy          : {metrics['accuracy']:.4f}")
    print(f"Macro F1          : {metrics['f1_macro']:.4f}")
    print(f"Detection rate    : {metrics['detection_rate']:.4f}")
    print(f"False positive rate: {metrics['false_positive_rate']:.4f}")
    if "feature_importance" in metrics:
        top = list(metrics["feature_importance"].items())[:5]
        print("Top features      :", ", ".join(f"{k} ({v})" for k, v in top))
    print(f"\nSaved model -> {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
