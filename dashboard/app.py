"""NetGuard SOC dashboard (Streamlit).

Run::

    streamlit run dashboard/app.py
"""

from __future__ import annotations

import os
import time

import httpx
import pandas as pd
import plotly.express as px
import streamlit as st

API = os.getenv("NETGUARD_API", "http://localhost:8000").rstrip("/")
API_KEY = os.getenv("NETGUARD_API_KEY")
HEADERS = {"X-API-Key": API_KEY} if API_KEY else {}
SEVERITY_COLORS = {"low": "#38bdf8", "medium": "#facc15", "high": "#f97316", "critical": "#ef4444"}

st.set_page_config(page_title="NetGuard IDS", page_icon="🛡️", layout="wide")


def get(path: str, **params):
    r = httpx.get(f"{API}{path}", params=params, headers=HEADERS, timeout=10)
    r.raise_for_status()
    return r.json()


st.title("🛡️ NetGuard — Network Intrusion Detection")

with st.sidebar:
    st.header("Settings")
    st.caption(f"API: `{API}`")
    refresh = st.slider("Auto-refresh (seconds, 0 = off)", 0, 30, 5)
    limit = st.slider("Alerts to show", 10, 500, 100)
    severity = st.selectbox("Severity filter", ["all", "critical", "high", "medium", "low"])

try:
    health = get("/health")
    model = get("/model")
    stats = get("/stats")
    alerts = get("/alerts", limit=limit, **({} if severity == "all" else {"severity": severity}))
except httpx.HTTPError as exc:
    st.error(f"Cannot reach the NetGuard API at {API}: {exc}")
    st.info("Start it with: `uvicorn netguard.api:create_app --factory`")
    st.stop()

c1, c2, c3, c4 = st.columns(4)
c1.metric("Flows analysed", f"{stats['total_flows']:,}")
c2.metric("Attacks detected", f"{stats['attack_flows']:,}")
c3.metric("Attack ratio", f"{stats['attack_ratio']:.1%}")
c4.metric("Model accuracy", f"{(model['metrics'].get('accuracy') or 0):.2%}")

left, right = st.columns([3, 2])
with left:
    st.subheader("Traffic by class")
    if stats["by_label"]:
        df = pd.DataFrame(sorted(stats["by_label"].items(), key=lambda kv: -kv[1]), columns=["label", "flows"])
        fig = px.bar(df, x="label", y="flows", color="label", template="plotly_dark")
        fig.update_layout(showlegend=False, height=320, margin=dict(t=10, b=10))
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No traffic scored yet. Run `python scripts/simulate_traffic.py` to generate some.")
with right:
    st.subheader("Top attacking sources")
    if stats["top_sources"]:
        st.dataframe(pd.DataFrame(stats["top_sources"]), use_container_width=True, hide_index=True)
    else:
        st.caption("No alerts yet.")

st.subheader("Recent alerts")
if alerts:
    adf = pd.DataFrame(alerts)[["ts", "severity", "label", "src_ip", "dst_ip", "dst_port", "confidence"]]

    def color(sev: str) -> str:
        return f"color: {SEVERITY_COLORS.get(sev, 'white')}; font-weight: 600"

    st.dataframe(adf.style.map(color, subset=["severity"]).format({"confidence": "{:.0%}"}),
                 use_container_width=True, hide_index=True, height=360)
else:
    st.caption("No alerts match the filter.")

with st.expander("Score a CSV of flows"):
    st.caption("Upload a CSV with the NetGuard feature columns (see README).")
    up = st.file_uploader("Flows CSV", type="csv")
    if up is not None:
        flows = pd.read_csv(up).fillna(0)
        r = httpx.post(f"{API}/predict/batch", json={"flows": flows.to_dict("records")}, headers=HEADERS, timeout=60)
        if r.is_success:
            res = pd.DataFrame(r.json()["predictions"]).drop(columns="probabilities")
            st.success(f"{r.json()['attacks']} attacks found in {len(res)} flows")
            st.dataframe(pd.concat([flows, res], axis=1), use_container_width=True)
        else:
            st.error(r.text)

with st.expander("Model details"):
    st.json({k: model[k] for k in ("source", "trained_at", "classes", "metrics")})
    if model["feature_importance"]:
        fi = pd.DataFrame(list(model["feature_importance"].items())[:10], columns=["feature", "importance"])
        st.plotly_chart(px.bar(fi, x="importance", y="feature", orientation="h", template="plotly_dark"),
                        use_container_width=True)

if refresh:
    time.sleep(refresh)
    st.rerun()
