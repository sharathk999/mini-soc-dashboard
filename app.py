"""Streamlit dashboard for Mini SOC Dashboard."""

import plotly.express as px
import streamlit as st

from database import INCIDENT_STATUSES, get_incidents, save_incidents, update_incident
from detector import detect_incidents
from parser import load_logs


SEVERITY_COLORS = {
    "LOW": "#2ca02c",
    "MEDIUM": "#f0ad4e",
    "HIGH": "#ff7f0e",
    "CRITICAL": "#d62728",
}


@st.cache_data
def get_dashboard_data():
    """Load logs and create the current set of detected incidents."""
    logs = load_logs()
    incidents = detect_incidents(logs)
    return logs, incidents


def filter_incidents(incidents, selected_severities, selected_users):
    """Return incidents matching the dashboard sidebar filters."""
    return incidents[
        incidents["severity"].isin(selected_severities)
        & incidents["username"].isin(selected_users)
    ].copy()


def main():
    st.set_page_config(page_title="Mini SOC Dashboard", page_icon="🛡️", layout="wide")
    st.title("🛡️ Mini SOC Dashboard")
    st.caption("Authentication monitoring, detection, and explainable risk scoring")

    try:
        logs, incidents = get_dashboard_data()
    except (FileNotFoundError, ValueError) as error:
        st.error(f"Unable to load security logs: {error}")
        st.stop()

    st.sidebar.header("Incident filters")
    severity_options = sorted(incidents["severity"].unique())
    user_options = sorted(incidents["username"].unique())
    selected_severities = st.sidebar.multiselect(
        "Severity", severity_options, default=severity_options
    )
    selected_users = st.sidebar.multiselect("Username", user_options, default=user_options)
    filtered_incidents = filter_incidents(incidents, selected_severities, selected_users)

    total_alerts = len(filtered_incidents)
    critical_alerts = (filtered_incidents["severity"] == "CRITICAL").sum()
    unique_source_ips = logs["source_ip"].nunique()

    metric_one, metric_two, metric_three, metric_four = st.columns(4)
    metric_one.metric("Log entries", len(logs))
    metric_two.metric("Detected incidents", total_alerts)
    metric_three.metric("Critical incidents", critical_alerts)
    metric_four.metric("Unique source IPs", unique_source_ips)

    st.subheader("Incident overview")
    chart_one, chart_two = st.columns(2)

    with chart_one:
        severity_counts = (
            filtered_incidents["severity"].value_counts().rename_axis("severity").reset_index(name="count")
        )
        severity_chart = px.bar(
            severity_counts,
            x="severity",
            y="count",
            color="severity",
            color_discrete_map=SEVERITY_COLORS,
            title="Incidents by severity",
        )
        severity_chart.update_layout(showlegend=False, xaxis_title="Severity", yaxis_title="Incidents")
        st.plotly_chart(severity_chart, width="stretch")

    with chart_two:
        alert_counts = (
            filtered_incidents["alert_type"]
            .value_counts()
            .rename_axis("alert_type")
            .reset_index(name="count")
        )
        alert_chart = px.bar(
            alert_counts,
            x="alert_type",
            y="count",
            color="alert_type",
            title="Incidents by detection rule",
        )
        alert_chart.update_layout(showlegend=False, xaxis_title="Detection rule", yaxis_title="Incidents")
        st.plotly_chart(alert_chart, width="stretch")

    st.subheader("Detected incidents")
    display_columns = [
        "timestamp",
        "username",
        "source_ip",
        "alert_type",
        "failed_attempts",
        "risk_score",
        "severity",
        "risk_reasons",
    ]
    st.dataframe(filtered_incidents[display_columns], width="stretch", hide_index=True)
    st.download_button(
        "Download displayed incidents as CSV",
        data=filtered_incidents[display_columns].to_csv(index=False),
        file_name="mini_soc_incidents.csv",
        mime="text/csv",
    )

    st.subheader("Incident storage")
    stored_incidents = get_incidents()
    st.caption(f"Incidents currently stored in SQLite: {len(stored_incidents)}")
    if st.button("Save displayed incidents to SQLite"):
        saved_count = save_incidents(filtered_incidents)
        st.success(f"Saved {saved_count} incident(s) to data/soc_incidents.db.")

    if not stored_incidents.empty:
        st.subheader("Incident management")
        st.dataframe(
            stored_incidents[["id", "username", "alert_type", "severity", "status", "analyst_notes"]],
            width="stretch",
            hide_index=True,
        )

        incident_id = st.selectbox("Select an incident ID", stored_incidents["id"])
        selected_incident = stored_incidents[stored_incidents["id"] == incident_id].iloc[0]
        current_status_index = INCIDENT_STATUSES.index(selected_incident["status"])

        with st.form("incident_management_form"):
            status = st.selectbox("Incident status", INCIDENT_STATUSES, index=current_status_index)
            analyst_notes = st.text_area(
                "Analyst notes", value=selected_incident["analyst_notes"]
            )
            submitted = st.form_submit_button("Save incident update")

        if submitted:
            update_incident(incident_id, status, analyst_notes)
            st.success(f"Incident #{incident_id} updated.")
            st.rerun()

    with st.expander("How this dashboard works"):
        st.write(
            "The dashboard loads authentication logs, detects suspicious patterns, "
            "assigns explainable risk scores, and displays the resulting incidents."
        )


if __name__ == "__main__":
    main()
