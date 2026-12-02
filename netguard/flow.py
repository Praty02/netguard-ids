"""Aggregate raw packets into bidirectional flows and compute model features.

Works with Scapy packets (``PacketInfo.from_scapy``) or plain ``PacketInfo``
objects, which keeps the core logic testable without root privileges.
"""

from __future__ import annotations

from dataclasses import dataclass, field

FlowKey = tuple[str, str, int, int, int]


@dataclass(frozen=True)
class PacketInfo:
    ts: float              # seconds (epoch)
    src: str
    dst: str
    sport: int
    dport: int
    proto: int             # 6 = TCP, 17 = UDP
    length: int            # payload-inclusive IP length
    flags: str = ""        # TCP flags, e.g. "S", "SA", "PA", "FA", "R"
    window: int = 0

    @classmethod
    def from_scapy(cls, pkt) -> PacketInfo | None:
        from scapy.layers.inet import IP, TCP, UDP  # imported lazily

        if IP not in pkt:
            return None
        ip = pkt[IP]
        if TCP in pkt:
            l4 = pkt[TCP]
            return cls(float(pkt.time), ip.src, ip.dst, int(l4.sport), int(l4.dport), 6,
                       int(ip.len), str(l4.flags), int(l4.window))
        if UDP in pkt:
            l4 = pkt[UDP]
            return cls(float(pkt.time), ip.src, ip.dst, int(l4.sport), int(l4.dport), 17, int(ip.len))
        return None


@dataclass
class Flow:
    src: str
    dst: str
    sport: int
    dport: int
    proto: int
    start: float
    last: float
    init_win_fwd: int = 0
    fwd_lens: list[int] = field(default_factory=list)
    bwd_lens: list[int] = field(default_factory=list)
    times: list[float] = field(default_factory=list)
    flags: dict[str, int] = field(default_factory=lambda: {"F": 0, "S": 0, "R": 0, "P": 0, "A": 0})
    closed: bool = False

    def add(self, pkt: PacketInfo, forward: bool) -> None:
        (self.fwd_lens if forward else self.bwd_lens).append(pkt.length)
        self.times.append(pkt.ts)
        self.last = pkt.ts
        for f in self.flags:
            if f in pkt.flags:
                self.flags[f] += 1
        if "F" in pkt.flags or "R" in pkt.flags:
            self.closed = True

    def features(self) -> dict[str, float]:
        duration_us = max((self.last - self.start) * 1e6, 0.0)
        fwd_bytes, bwd_bytes = sum(self.fwd_lens), sum(self.bwd_lens)
        n = len(self.fwd_lens) + len(self.bwd_lens)
        seconds = duration_us / 1e6
        iats = [(b - a) * 1e6 for a, b in zip(self.times, self.times[1:])]
        return {
            "dst_port": float(self.dport),
            "flow_duration": duration_us,
            "fwd_packets": float(len(self.fwd_lens)),
            "bwd_packets": float(len(self.bwd_lens)),
            "fwd_bytes": float(fwd_bytes),
            "bwd_bytes": float(bwd_bytes),
            "fwd_pkt_len_max": float(max(self.fwd_lens, default=0)),
            "fwd_pkt_len_mean": fwd_bytes / len(self.fwd_lens) if self.fwd_lens else 0.0,
            "bwd_pkt_len_max": float(max(self.bwd_lens, default=0)),
            "bwd_pkt_len_mean": bwd_bytes / len(self.bwd_lens) if self.bwd_lens else 0.0,
            "flow_bytes_per_s": (fwd_bytes + bwd_bytes) / seconds if seconds > 0 else 0.0,
            "flow_packets_per_s": n / seconds if seconds > 0 else 0.0,
            "flow_iat_mean": sum(iats) / len(iats) if iats else 0.0,
            "flow_iat_max": max(iats, default=0.0),
            "fin_flag_count": float(self.flags["F"]),
            "syn_flag_count": float(self.flags["S"]),
            "rst_flag_count": float(self.flags["R"]),
            "psh_flag_count": float(self.flags["P"]),
            "ack_flag_count": float(self.flags["A"]),
            "avg_packet_size": (fwd_bytes + bwd_bytes) / n if n else 0.0,
            "init_win_bytes_fwd": float(self.init_win_fwd),
        }

    def meta(self) -> dict:
        return {"src_ip": self.src, "dst_ip": self.dst, "src_port": self.sport,
                "dst_port": self.dport, "protocol": self.proto}


class FlowTracker:
    """Tracks active flows and emits finished ones.

    A flow finishes when it sees FIN/RST, is idle for ``idle_timeout`` seconds,
    or has been active longer than ``active_timeout`` seconds.
    """

    def __init__(self, idle_timeout: float = 15.0, active_timeout: float = 120.0):
        self.idle_timeout = idle_timeout
        self.active_timeout = active_timeout
        self.active: dict[FlowKey, Flow] = {}

    def add(self, pkt: PacketInfo) -> list[Flow]:
        """Add a packet; return any flows that finished as a result."""
        done = self.expire(pkt.ts)
        fwd_key: FlowKey = (pkt.src, pkt.dst, pkt.sport, pkt.dport, pkt.proto)
        bwd_key: FlowKey = (pkt.dst, pkt.src, pkt.dport, pkt.sport, pkt.proto)
        if fwd_key in self.active:
            flow, forward = self.active[fwd_key], True
            key = fwd_key
        elif bwd_key in self.active:
            flow, forward = self.active[bwd_key], False
            key = bwd_key
        else:
            flow = Flow(pkt.src, pkt.dst, pkt.sport, pkt.dport, pkt.proto, pkt.ts, pkt.ts,
                        init_win_fwd=pkt.window)
            self.active[fwd_key] = flow
            forward, key = True, fwd_key
        flow.add(pkt, forward)
        if flow.closed:
            done.append(self.active.pop(key))
        return done

    def expire(self, now: float) -> list[Flow]:
        done = []
        for key, flow in list(self.active.items()):
            if now - flow.last > self.idle_timeout or now - flow.start > self.active_timeout:
                done.append(self.active.pop(key))
        return done

    def flush(self) -> list[Flow]:
        done = list(self.active.values())
        self.active.clear()
        return done
