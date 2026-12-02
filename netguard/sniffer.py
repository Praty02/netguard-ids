"""Capture live traffic (or read a .pcap), build flows and send them for scoring.

Examples::

    # live capture (needs root / CAP_NET_RAW)
    sudo python -m netguard.sniffer --iface eth0 --api http://localhost:8000

    # offline analysis of a capture file, scored locally without the API
    python -m netguard.sniffer --pcap capture.pcap --local
"""

from __future__ import annotations

import argparse
import time

import httpx

from .flow import Flow, FlowTracker, PacketInfo
from .model import DEFAULT_MODEL_PATH, Detector

COLORS = {"none": "\033[32m", "low": "\033[36m", "medium": "\033[33m", "high": "\033[31m", "critical": "\033[1;31m"}
RESET = "\033[0m"


class FlowSink:
    """Sends finished flows to the API (batched) or scores them locally."""

    def __init__(self, api: str | None, api_key: str | None, local_model: str | None, batch_size: int = 50):
        self.api = api.rstrip("/") if api else None
        self.headers = {"X-API-Key": api_key} if api_key else {}
        self.detector = Detector(local_model) if local_model else None
        self.batch: list[Flow] = []
        self.batch_size = batch_size
        self.seen = 0
        self.attacks = 0

    def push(self, flows: list[Flow]) -> None:
        self.batch.extend(flows)
        if len(self.batch) >= self.batch_size:
            self.flush()

    def flush(self) -> None:
        if not self.batch:
            return
        flows, self.batch = self.batch, []
        payload = [f.features() | {"src_ip": f.src, "dst_ip": f.dst} for f in flows]
        if self.detector:
            preds = [p.__dict__ for p in self.detector.predict_many(payload)]
        else:
            r = httpx.post(f"{self.api}/predict/batch", json={"flows": payload}, headers=self.headers, timeout=30)
            r.raise_for_status()
            preds = r.json()["predictions"]
        for flow, p in zip(flows, preds):
            self.seen += 1
            if p["is_attack"]:
                self.attacks += 1
                c = COLORS.get(p["severity"], "")
                print(f"{c}[{p['severity'].upper():8}] {p['label']:12} {flow.src}:{flow.sport} -> "
                      f"{flow.dst}:{flow.dport} ({p['confidence']:.0%}){RESET}")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="NetGuard packet sniffer")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--iface", help="network interface for live capture")
    src.add_argument("--pcap", help="read packets from a pcap file")
    p.add_argument("--api", default="http://localhost:8000", help="NetGuard API base URL")
    p.add_argument("--api-key", default=None)
    p.add_argument("--local", action="store_true", help="score locally instead of calling the API")
    p.add_argument("--model", default=str(DEFAULT_MODEL_PATH))
    p.add_argument("--bpf", default="ip and (tcp or udp)", help="BPF capture filter")
    args = p.parse_args(argv)

    from scapy.all import rdpcap, sniff  # lazy import, scapy is slow to load

    tracker = FlowTracker()
    sink = FlowSink(None if args.local else args.api, args.api_key, args.model if args.local else None)

    def handle(pkt) -> None:
        info = PacketInfo.from_scapy(pkt)
        if info:
            sink.push(tracker.add(info))

    start = time.time()
    try:
        if args.pcap:
            for pkt in rdpcap(args.pcap):
                handle(pkt)
        else:
            print(f"Capturing on {args.iface} (Ctrl+C to stop)...")
            sniff(iface=args.iface, filter=args.bpf, prn=handle, store=False)
    except KeyboardInterrupt:
        pass
    finally:
        sink.push(tracker.flush())
        sink.flush()
        print(f"\nScored {sink.seen} flows, {sink.attacks} attacks, in {time.time() - start:.1f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
