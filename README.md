# 🛡️ NetGuard: ML-Based Network Intrusion Detection System

![CI](https://github.com/Praty02/netguard-ids/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

NetGuard captures network traffic, groups packets into **bidirectional flows**, extracts **21 statistical
features** and uses a **machine-learning classifier** to detect attacks in real time: **DDoS, DoS, port scans,
brute force** (and web attacks/bots when trained on CIC-IDS2017). Alerts are stored in SQLite, exposed via a
**REST API** and shown on a live **SOC-style dashboard**.

## Features

- **Flow engine**: turns raw packets (live interface or `.pcap`) into CIC-IDS2017-style flow features
- **ML detection**: Random Forest / Gradient Boosting, trained on the real **CIC-IDS2017** dataset or the
  built-in synthetic traffic generator (works offline)
- **REST API** (FastAPI): single and batch scoring, alert log, statistics, optional API-key auth, OpenAPI docs
- **Dashboard** (Streamlit + Plotly): live metrics, traffic by class, top attackers, severity-coloured
  alerts, CSV upload for batch scoring, model explainability (feature importance)
- **Severity levels**: `low` (scan) → `critical` (DDoS)
- **DevOps**: Docker, Docker Compose, GitHub Actions CI (lint, tests, training, image build)
- **20 automated tests** covering the flow engine, model and API

## Architecture

```mermaid
flowchart LR
    NIC[Network interface / .pcap] -->|Scapy| FT[Flow Tracker<br/>5-tuple aggregation]
    FT -->|21 flow features| API
    SIM[Traffic simulator] --> API
    subgraph API[FastAPI service]
        V[Pydantic validation] --> M[ML model<br/>Random Forest]
        M --> S[(SQLite<br/>alerts + stats)]
    end
    API -->|REST /stats /alerts| D[Streamlit dashboard]
    DS[(CIC-IDS2017 / synthetic data)] --> T[Training pipeline] -->|joblib| M
```

More detail in [docs/architecture.md](docs/architecture.md).

## Results

| Dataset | Model | Accuracy | Macro F1 | Detection rate | False positive rate |
|---|---|---|---|---|---|
| Synthetic (20k flows, 2% overlap) | Random Forest | 98.2% | 97.6% | 99.6% | 2.0% |
| CIC-IDS2017 | Random Forest | *run `train` on the dataset to fill this in* | | | |

The training command prints these metrics and saves them to `models/netguard_model.metrics.json`
(including the confusion matrix and per-class report).

## Quick start

### Option A: Docker (easiest)

```bash
docker compose up --build
```

- API docs: http://localhost:8000/docs
- Dashboard: http://localhost:8501

Generate demo traffic in another terminal:

```bash
pip install httpx pandas numpy
python scripts/simulate_traffic.py --rate 20 --duration 60
```

### Option B: Local Python

```bash
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt

python -m netguard.train --synthetic 20000            # 1. train a model
uvicorn netguard.api:create_app --factory --reload    # 2. start the API
streamlit run dashboard/app.py                        # 3. start the dashboard (new terminal)
python scripts/simulate_traffic.py                    # 4. send traffic (new terminal)
```

## Training on the real CIC-IDS2017 dataset

1. Download `MachineLearningCSV.zip` from the
   [Canadian Institute for Cybersecurity](https://www.unb.ca/cic/datasets/ids-2017.html).
2. Extract the CSVs into `data/MachineLearningCVE/`.
3. Train:

```bash
python -m netguard.train --cicids "data/MachineLearningCVE/*.csv" --sample 60000
python -m netguard.train --cicids "data/MachineLearningCVE/*.csv" --model gradient_boosting
```

Raw labels are mapped to categories (`DoS Hulk` → `DOS`, `SSH-Patator` → `BRUTE_FORCE`, etc.) in
`netguard/features.py`.

## Live capture

```bash
sudo python -m netguard.sniffer --iface eth0                    # send flows to the API
python -m netguard.sniffer --pcap capture.pcap --local           # score a pcap offline
```

To test detection safely in **your own lab** (never scan networks you don't own), you can run
`nmap -sS <your-vm-ip>` from another VM and watch the `PORTSCAN` alerts appear.

## API

| Method | Endpoint | Description |
|---|---|---|
| GET | `/health` | Liveness check |
| GET | `/model` | Classes, training source, metrics, feature importance |
| POST | `/predict` | Score one flow |
| POST | `/predict/batch` | Score up to 5000 flows |
| GET | `/alerts?limit=&severity=` | Recent alerts |
| GET | `/stats` | Totals, attack ratio, counts per class, top attacking IPs |
| DELETE | `/alerts` | Clear alerts and stats |

Set `NETGUARD_API_KEY` to require an `X-API-Key` header on write endpoints.

Example:

```bash
curl -X POST localhost:8000/predict -H "Content-Type: application/json" -d '{
  "dst_port": 80, "flow_duration": 50000, "fwd_packets": 6, "bwd_packets": 0,
  "fwd_bytes": 72, "bwd_bytes": 0, "fwd_pkt_len_max": 18, "fwd_pkt_len_mean": 12,
  "flow_bytes_per_s": 1440, "flow_packets_per_s": 120, "flow_iat_mean": 10000, "flow_iat_max": 25000,
  "syn_flag_count": 6, "ack_flag_count": 1, "avg_packet_size": 12, "init_win_bytes_fwd": 512,
  "src_ip": "203.0.113.7"
}'
# {"label":"DDOS","confidence":0.72,"is_attack":true,"severity":"critical",...}
```

## Project structure

```
netguard-ids/
├── netguard/
│   ├── features.py     # feature schema, CIC-IDS2017 mapping, labels, severity
│   ├── data.py         # dataset loading/cleaning + synthetic traffic generator
│   ├── model.py        # training, evaluation, persistence, Detector
│   ├── train.py        # training CLI
│   ├── flow.py         # packet → flow aggregation and feature extraction
│   ├── sniffer.py      # live / pcap capture CLI
│   ├── store.py        # SQLite alert store
│   └── api.py          # FastAPI app
├── dashboard/app.py    # Streamlit dashboard
├── scripts/simulate_traffic.py
├── tests/              # pytest suite
├── docs/architecture.md
├── Dockerfile, docker-compose.yml
└── .github/workflows/ci.yml
```

## Tech stack

Python · scikit-learn · pandas · NumPy · Scapy · FastAPI · Pydantic · SQLite · Streamlit · Plotly ·
Docker · GitHub Actions · pytest · Ruff

## Future work

- Deep-learning model (LSTM/1D-CNN) on packet sequences
- Kafka for high-throughput flow streaming
- SIEM integration (Elastic / Wazuh) and email/Slack alerting
- Online learning and concept-drift detection

## License

MIT
