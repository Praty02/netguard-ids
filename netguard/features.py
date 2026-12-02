"""Feature schema shared by training, live capture and the API.

Feature names are snake_case internally. ``CICIDS_COLUMN_MAP`` maps them to the
column names used in the CIC-IDS2017 dataset so the same model can be trained
on the real dataset or on the built-in synthetic generator.
"""

from __future__ import annotations

FEATURES: list[str] = [
    "dst_port",
    "flow_duration",          # microseconds
    "fwd_packets",
    "bwd_packets",
    "fwd_bytes",
    "bwd_bytes",
    "fwd_pkt_len_max",
    "fwd_pkt_len_mean",
    "bwd_pkt_len_max",
    "bwd_pkt_len_mean",
    "flow_bytes_per_s",
    "flow_packets_per_s",
    "flow_iat_mean",          # microseconds
    "flow_iat_max",           # microseconds
    "fin_flag_count",
    "syn_flag_count",
    "rst_flag_count",
    "psh_flag_count",
    "ack_flag_count",
    "avg_packet_size",
    "init_win_bytes_fwd",
]

CICIDS_COLUMN_MAP: dict[str, str] = {
    "dst_port": "Destination Port",
    "flow_duration": "Flow Duration",
    "fwd_packets": "Total Fwd Packets",
    "bwd_packets": "Total Backward Packets",
    "fwd_bytes": "Total Length of Fwd Packets",
    "bwd_bytes": "Total Length of Bwd Packets",
    "fwd_pkt_len_max": "Fwd Packet Length Max",
    "fwd_pkt_len_mean": "Fwd Packet Length Mean",
    "bwd_pkt_len_max": "Bwd Packet Length Max",
    "bwd_pkt_len_mean": "Bwd Packet Length Mean",
    "flow_bytes_per_s": "Flow Bytes/s",
    "flow_packets_per_s": "Flow Packets/s",
    "flow_iat_mean": "Flow IAT Mean",
    "flow_iat_max": "Flow IAT Max",
    "fin_flag_count": "FIN Flag Count",
    "syn_flag_count": "SYN Flag Count",
    "rst_flag_count": "RST Flag Count",
    "psh_flag_count": "PSH Flag Count",
    "ack_flag_count": "ACK Flag Count",
    "avg_packet_size": "Average Packet Size",
    "init_win_bytes_fwd": "Init_Win_bytes_forward",
}

BENIGN = "BENIGN"

# CIC-IDS2017 raw labels -> attack categories used by NetGuard.
LABEL_MAP: dict[str, str] = {
    "BENIGN": BENIGN,
    "DDoS": "DDOS",
    "DoS Hulk": "DOS",
    "DoS GoldenEye": "DOS",
    "DoS slowloris": "DOS",
    "DoS Slowhttptest": "DOS",
    "PortScan": "PORTSCAN",
    "FTP-Patator": "BRUTE_FORCE",
    "SSH-Patator": "BRUTE_FORCE",
    "Bot": "BOT",
    "Web Attack – Brute Force": "WEB_ATTACK",
    "Web Attack – XSS": "WEB_ATTACK",
    "Web Attack – Sql Injection": "WEB_ATTACK",
    "Web Attack � Brute Force": "WEB_ATTACK",
    "Web Attack � XSS": "WEB_ATTACK",
    "Web Attack � Sql Injection": "WEB_ATTACK",
    "Infiltration": "OTHER",
    "Heartbleed": "OTHER",
}

SEVERITY: dict[str, str] = {
    BENIGN: "none",
    "PORTSCAN": "low",
    "BOT": "medium",
    "BRUTE_FORCE": "high",
    "WEB_ATTACK": "high",
    "DOS": "high",
    "DDOS": "critical",
    "OTHER": "medium",
}


def normalize_label(raw: str) -> str:
    """Map a raw dataset label to a NetGuard category."""
    raw = str(raw).strip()
    if raw in LABEL_MAP:
        return LABEL_MAP[raw]
    if raw.upper() in SEVERITY:
        return raw.upper()
    if raw.lower().startswith("web attack"):
        return "WEB_ATTACK"
    if raw.lower().startswith("dos"):
        return "DOS"
    return "OTHER"


def severity_for(label: str) -> str:
    return SEVERITY.get(label, "medium")
