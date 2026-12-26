import os
import pandas as pd
import requests
import streamlit as st

API_BASE = os.getenv("API_BASE", "http://127.0.0.1:8000")

st.set_page_config(page_title="SentinelX SOC Platform", page_icon="🛡️", layout="wide")


def api_get(path: str, params: dict | None = None):
    resp = requests.get(f"{API_BASE}{path}", params=params, timeout=15)
    resp.raise_for_status()
    return resp.json()


def api_post(path: str, payload: dict):
    resp = requests.post(f"{API_BASE}{path}", json=payload, timeout=60)
    resp.raise_for_status()
    return resp.json()


def api_patch(path: str, payload: dict):
    resp = requests.patch(f"{API_BASE}{path}", json=payload, timeout=15)
    resp.raise_for_status()
    return resp.json()


st.title("🛡️ SentinelX — Security Operations Platform")
st.caption("SIEM • ML Anomaly Detection • Threat Intelligence • Incident Management • GenAI RAG Assistant")

try:
    summary = api_get("/summary")
except Exception as exc:
    st.error(f"Cannot reach SentinelX FastAPI backend at `{API_BASE}`. Make sure `uvicorn` is running.\n\n{exc}")
    st.stop()

tab_overview, tab_alerts, tab_incidents, tab_ai = st.tabs([
    "Overview",
    "Alerts & Threat Intel",
    "Incidents & Timeline",
    "AI SOC Assistant",
])

with tab_overview:
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Security Events", summary["total_events"])
    c2.metric("SIEM Alerts", summary["total_alerts"])
    c3.metric("ML Anomalies", summary["ml_anomalies"])
    c4.metric("Malicious IOC Hits", summary["malicious_ioc_matches"])
    c5.metric("Open Incidents", summary["open_incidents"])

    st.divider()
    col_left, col_right = st.columns([1, 1.5])
    with col_left:
        st.subheader("Alerts by Severity")
        sev_data = summary.get("alerts_by_severity", {})
        if sev_data:
            total = max(sum(sev_data.values()), 1)
            colors = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢"}
            for s in ["Critical", "High", "Medium", "Low"]:
                cnt = sev_data.get(s, 0)
                if cnt > 0:
                    st.write(f"{colors[s]} **{s}** — {cnt} alert(s)")
                    st.progress(cnt / total)
        else:
            st.info("No alerts yet.")

    with col_right:
        st.subheader("Active Incident Tickets")
        inc_list = api_get("/incidents")
        if inc_list:
            st.dataframe(
                pd.DataFrame(inc_list)[["severity", "status", "alert_count", "primary_indicator", "title"]],
                use_container_width=True,
                hide_index=True,
            )

with tab_alerts:
    st.subheader("Prioritized Alerts (Enriched with Threat Intel & ML Risk Score)")
    sev_filter = st.selectbox("Filter by Severity", ["All", "Critical", "High", "Medium", "Low"])
    params = None if sev_filter == "All" else {"severity": sev_filter}
    alerts = api_get("/alerts", params=params)
    if alerts:
        df_alerts = pd.DataFrame(alerts)[[
            "severity", "rule_name", "host", "username", "src_ip",
            "max_ml_risk", "ti_severity", "ti_confidence", "ti_category", "event_count", "description"
        ]]
        st.dataframe(df_alerts, use_container_width=True, hide_index=True)
    else:
        st.info("No matching alerts.")

with tab_incidents:
    st.subheader("Incident Investigation & Timelines")
    incidents = api_get("/incidents")
    if not incidents:
        st.info("No incidents found.")
    else:
        labels = {
            f"[{i['severity']}] ({i['status']}) {i['title']}": i["incident_id"]
            for i in incidents
        }
        selected_label = st.selectbox("Select Incident Ticket", list(labels.keys()))
        inc_id = labels[selected_label]
        detail = api_get(f"/incidents/{inc_id}")

        col_a, col_b, col_c = st.columns([1, 1, 2])
        col_a.metric("Severity", detail["severity"])
        col_b.metric("Linked Alerts", detail["alert_count"])

        statuses = ["Open", "Investigating", "Resolved", "False Positive"]
        with col_c:
            new_status = st.selectbox(
                "Investigation Status",
                statuses,
                index=statuses.index(detail["status"]),
                key=f"status_{inc_id}",
            )
            if st.button("Update Status", key=f"btn_status_{inc_id}"):
                api_patch(f"/incidents/{inc_id}/status", {"status": new_status})
                st.success(f"Status updated to **{new_status}**.")
                st.rerun()

        st.markdown("#### Linked Alerts")
        st.dataframe(
            pd.DataFrame(detail["alerts"])[["severity", "rule_name", "host", "username", "src_ip", "event_count", "description"]],
            use_container_width=True,
            hide_index=True,
        )

        st.markdown("#### Chronological Event Timeline")
        if detail["timeline"]:
            st.dataframe(
                pd.DataFrame(detail["timeline"])[["timestamp", "source_type", "event_type", "host", "username", "src_ip", "status", "risk_score", "message"]],
                use_container_width=True,
                hide_index=True,
            )

        st.markdown("#### Analyst Notes")
        with st.form(key=f"note_form_{inc_id}", clear_on_submit=True):
            author = st.text_input("Analyst Name", value="SOC Analyst")
            note_text = st.text_area("Add investigation note or evidence")
            submitted = st.form_submit_button("Save Note")
            if submitted and note_text.strip():
                api_post(f"/incidents/{inc_id}/notes", {"author": author.strip() or "SOC Analyst", "note": note_text.strip()})
                st.success("Note saved!")
                st.rerun()

        for n in detail["notes"]:
            st.markdown(f"**{n['author']}** · `{n['created_at']}`  \n{n['note']}")
            st.divider()

with tab_ai:
    st.subheader("Generative AI SOC Assistant (FAISS RAG + Gemini)")
    all_alerts = api_get("/alerts")
    if not all_alerts:
        st.info("No alerts available to investigate.")
    else:
        alert_map = {
            f"[{a['severity']}] {a['rule_name']} | {a['host']} | {a['src_ip']} (ML={a['max_ml_risk']})": a["alert_id"]
            for a in all_alerts
        }
        chosen_alert = st.selectbox("Select Alert to Investigate", list(alert_map.keys()))
        question = st.text_input(
            "Ask the SOC Assistant (optional)",
            value="Summarize this incident, explain why it is suspicious, and recommend next steps.",
        )
        if st.button("Investigate with AI", type="primary"):
            with st.spinner("Retrieving MITRE playbooks via FAISS and consulting Gemini..."):
                result = api_post(
                    "/assistant/investigate",
                    {"alert_id": alert_map[chosen_alert], "question": question},
                )
            st.caption(f"Mode: `{result['mode']}`")
            st.markdown(result["analysis"])

            with st.expander("Retrieved RAG Playbooks (FAISS Sources)"):
                for pb in result["playbooks"]:
                    st.markdown(f"**{pb['source']}** — similarity `{pb['score']}`")
                    st.code(pb["content"], language="markdown")