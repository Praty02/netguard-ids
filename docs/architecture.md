# NetGuard Architecture

## Data flow

```mermaid
sequenceDiagram
    participant N as Network
    participant S as Sniffer (Scapy)
    participant F as FlowTracker
    participant A as FastAPI
    participant M as ML Model
    participant DB as SQLite
    participant UI as Dashboard

    N->>S: packets
    S->>F: PacketInfo
    F-->>F: aggregate by 5-tuple (src, dst, sport, dport, proto)
    F->>S: finished flow (FIN/RST, idle 15s, active 120s)
    S->>A: POST /predict/batch (features)
    A->>M: predict_proba
    M-->>A: label + confidence
    A->>DB: update counts, insert alert if attack
    UI->>A: GET /stats, /alerts (every few seconds)
```

## Flow features (21)

| Group | Features |
|---|---|
| Identity | `dst_port` |
| Volume | `fwd_packets`, `bwd_packets`, `fwd_bytes`, `bwd_bytes` |
| Packet size | `fwd_pkt_len_max/mean`, `bwd_pkt_len_max/mean`, `avg_packet_size` |
| Timing | `flow_duration`, `flow_iat_mean`, `flow_iat_max` |
| Rate | `flow_bytes_per_s`, `flow_packets_per_s` |
| TCP flags | `fin/syn/rst/psh/ack_flag_count` |
| TCP options | `init_win_bytes_fwd` |

These match columns in CIC-IDS2017 (see `CICIDS_COLUMN_MAP`), so live flows and the training data
share one feature space.

## Why these attacks are separable

| Attack | Signature in the features |
|---|---|
| Port scan | 1 forward packet, SYN only, zero payload, microsecond duration, random ports |
| DDoS (SYN flood) | many SYNs, little or no reply, tiny packets, small TCP window |
| Slow DoS (slowloris) | very long duration, low byte rate, many small PSH packets |
| Brute force | ports 21/22, balanced small packets both ways, repeated short sessions |

## Design decisions

- **Random Forest** as the default: robust to unscaled features, fast inference, gives feature
  importances for explainability, and a well-known strong baseline on CIC-IDS2017.
- **`class_weight="balanced_subsample"`** because attack classes are rare in real traffic.
- **Metrics beyond accuracy**: the detection rate (recall on attacks) and the false-positive rate
  matter most for an IDS; analysts get alert fatigue from false positives.
- **App factory** (`create_app`) so tests can inject a temporary model and database.
- **SQLite** keeps the project zero-config; the `AlertStore` interface can be swapped for PostgreSQL.
