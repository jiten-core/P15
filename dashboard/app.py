from pathlib import Path
import json
import streamlit as st

st.set_page_config(page_title="DiodeGuard | Passive Threat Monitor", layout="wide")
st.title("◉ DiodeGuard")
st.caption("Passive one-way telemetry · metadata-only analysis · replay mode")
path = st.sidebar.text_input("Alert JSONL path", "alerts.jsonl")
alerts = []
if Path(path).exists():
    for line in Path(path).read_text().splitlines():
        try: alerts.append(json.loads(line))
        except json.JSONDecodeError: pass
c1,c2,c3 = st.columns(3)
c1.metric("Alerts", len(alerts)); c2.metric("High severity", sum(a.get("severity")=="high" for a in alerts)); c3.metric("Threat classes", len({a.get("threat_class") for a in alerts}))
st.subheader("Detection stream")
if alerts:
    st.dataframe(alerts, use_container_width=True)
    st.bar_chart({k:sum(a.get("threat_class")==k for a in alerts) for k in sorted({a.get("threat_class") for a in alerts})})
    selected = st.selectbox("Inspect evidence", range(len(alerts)), format_func=lambda i:f"{alerts[i].get('threat_class')} · {alerts[i].get('flow_id')}")
    st.json(alerts[selected])
else: st.info("No alerts loaded. Run the JSONL replay command first.")
st.warning("Replay dashboard only. It does not connect to production networks or issue mitigation commands.")
