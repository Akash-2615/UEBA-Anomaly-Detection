import csv
import datetime
import os
import pickle
import random
import signal
import subprocess
import sys

import altair as alt
import pandas as pd
import streamlit as st

from log_generator import (
    HEADERS,
    OUTPUT_FILE_LIVE,
    USERS,
    generate_anomaly_event,
)
from train_baseline import HISTORICAL_DATA, MODEL_FILE, train_model

STREAM_PID_FILE = ".log_stream.pid"

st.set_page_config(
    page_title="UEBA Security Operations Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

CUSTOM_CSS = """
<style>
    .block-container {
        padding-top: 1.5rem;
        padding-bottom: 2rem;
    }
    .soc-header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding: 1rem 1.25rem;
        background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
        border: 1px solid #334155;
        border-radius: 12px;
        margin-bottom: 1.25rem;
    }
    .soc-title {
        font-size: 1.5rem;
        font-weight: 700;
        color: #f8fafc;
        margin: 0;
    }
    .soc-subtitle {
        font-size: 0.9rem;
        color: #94a3b8;
        margin: 0.2rem 0 0 0;
    }
    .status-pill {
        display: inline-flex;
        align-items: center;
        gap: 0.45rem;
        padding: 0.35rem 0.75rem;
        border-radius: 9999px;
        font-size: 0.8rem;
        font-weight: 600;
    }
    .status-live {
        background-color: rgba(16, 185, 129, 0.15);
        color: #34d399;
        border: 1px solid rgba(16, 185, 129, 0.35);
    }
    .status-idle {
        background-color: rgba(148, 163, 184, 0.15);
        color: #cbd5e1;
        border: 1px solid rgba(148, 163, 184, 0.3);
    }
    div[data-testid="stMetric"] {
        background-color: #111827;
        border: 1px solid #1f2937;
        border-radius: 10px;
        padding: 0.9rem 1rem;
    }
    div[data-testid="stMetricLabel"] {
        color: #94a3b8;
        font-size: 0.85rem;
    }
    div[data-testid="stMetricValue"] {
        color: #f8fafc;
        font-weight: 700;
    }
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)


@st.cache_resource
def load_model():
    if os.path.exists(MODEL_FILE):
        with open(MODEL_FILE, "rb") as f:
            return pickle.load(f)
    return None


def _is_pid_running(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def get_stream_pid() -> int | None:
    if os.path.exists(STREAM_PID_FILE):
        try:
            with open(STREAM_PID_FILE, "r") as f:
                pid = int(f.read().strip())
            if _is_pid_running(pid):
                return pid
            os.remove(STREAM_PID_FILE)
        except (ValueError, OSError):
            pass
    return None


def start_log_stream() -> int | None:
    existing = get_stream_pid()
    if existing:
        return existing
    proc = subprocess.Popen(
        [sys.executable, "log_generator.py", "stream"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    with open(STREAM_PID_FILE, "w") as f:
        f.write(str(proc.pid))
    return proc.pid


def stop_log_stream() -> bool:
    pid = get_stream_pid()
    if not pid:
        return False
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        pass
    if os.path.exists(STREAM_PID_FILE):
        os.remove(STREAM_PID_FILE)
    return True


def inject_anomaly(anomaly_type: str) -> int:
    """Append simulated anomaly events to live_logs.csv for testing."""
    file_exists = os.path.exists(OUTPUT_FILE_LIVE) and os.path.getsize(OUTPUT_FILE_LIVE) > 0
    rows = []
    if anomaly_type == "brute_force":
        user = random.choice(USERS)
        for _ in range(8):
            ts = datetime.datetime.now()
            rows.append([ts.isoformat(), user, "failed", 0, 12.5, 110, True])
    else:
        rows.append(generate_anomaly_event(anomaly_type=anomaly_type))

    with open(OUTPUT_FILE_LIVE, "a", newline="") as f:
        writer = csv.writer(f)
        if not file_exists:
            writer.writerow(HEADERS)
        writer.writerows(rows)
    return len(rows)


def classify_threat(row) -> str:
    if not row["is_anomaly_detected"]:
        return "Normal"
    if row["cpu_usage"] >= 80:
        return "Resource Hijacking"
    if row["files_accessed"] >= 200 or row["network_tx_bytes"] >= 50000:
        return "Data Exfiltration"
    if row["login_status"] == "failed":
        return "Brute Force / Auth"
    return "Behavioral Outlier"


def process_logs(df: pd.DataFrame, model) -> pd.DataFrame:
    if df.empty or model is None:
        return df

    df = df.copy()
    features = ["files_accessed", "cpu_usage", "network_tx_bytes"]
    df["login_status_num"] = (df["login_status"] == "success").astype(int)
    X = df[features + ["login_status_num"]]

    preds = model.predict(X)
    scores = model.decision_function(X)

    df["is_anomaly_detected"] = preds == -1
    df["anomaly_score"] = scores.round(4)
    df["threat_type"] = df.apply(classify_threat, axis=1)
    return df


def load_live_data(window_size: int) -> pd.DataFrame:
    if not os.path.exists(OUTPUT_FILE_LIVE):
        return pd.DataFrame()
    try:
        df = pd.read_csv(OUTPUT_FILE_LIVE).tail(window_size)
        if df.empty:
            return df
        df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
        df = df.dropna(subset=["timestamp"])
        return df
    except Exception:
        return pd.DataFrame()


def build_time_chart(df: pd.DataFrame, y_col: str, title: str, y_title: str) -> alt.Chart:
    color_scale = alt.Scale(domain=[False, True], range=["#38bdf8", "#f43f5e"])
    base = alt.Chart(df).encode(
        x=alt.X("timestamp:T", title="Time"),
        y=alt.Y(f"{y_col}:Q", title=y_title),
        tooltip=[
            alt.Tooltip("timestamp:T", title="Timestamp", format="%Y-%m-%d %H:%M:%S"),
            alt.Tooltip("user_id:N", title="User"),
            alt.Tooltip("login_status:N", title="Login"),
            alt.Tooltip("cpu_usage:Q", title="CPU %", format=".1f"),
            alt.Tooltip("network_tx_bytes:Q", title="Network (B)", format=","),
            alt.Tooltip("files_accessed:Q", title="Files"),
            alt.Tooltip("threat_type:N", title="Classification"),
        ],
    )
    line = base.mark_line(color="#475569", strokeWidth=1.5, opacity=0.7)
    points = base.mark_circle(size=55).encode(
        color=alt.Color(
            "is_anomaly_detected:N",
            scale=color_scale,
            legend=alt.Legend(title="Anomaly"),
        )
    )
    return (line + points).properties(title=title, height=270).interactive()


def compute_user_risk_profiles(df: pd.DataFrame) -> pd.DataFrame:
    grouped = (
        df.groupby("user_id")
        .agg(
            total_events=("user_id", "count"),
            anomalies=("is_anomaly_detected", "sum"),
            failed_logins=("login_status", lambda s: (s == "failed").sum()),
            max_cpu=("cpu_usage", "max"),
            max_network_tx=("network_tx_bytes", "max"),
            max_files=("files_accessed", "max"),
        )
        .reset_index()
    )
    grouped["anomaly_rate_pct"] = (grouped["anomalies"] / grouped["total_events"] * 100).round(2)
    grouped["risk_score"] = (
        grouped["anomalies"] * 25
        + grouped["failed_logins"] * 5
        + (grouped["max_cpu"] > 80).astype(int) * 20
        + (grouped["max_network_tx"] > 50000).astype(int) * 25
    ).clip(upper=100)

    def risk_tier(score: float) -> str:
        if score >= 75:
            return "Critical"
        if score >= 45:
            return "High"
        if score >= 20:
            return "Medium"
        return "Low"

    grouped["risk_level"] = grouped["risk_score"].apply(risk_tier)
    return grouped.sort_values(by=["risk_score", "anomalies"], ascending=False)


def render_sidebar(model):
    with st.sidebar:
        st.header("⚙️ SOC Controls")

        # 1. Live Stream Controls
        st.subheader("Live Log Stream")
        stream_pid = get_stream_pid()
        c1, c2 = st.columns(2)
        with c1:
            if st.button("▶ Start Stream", use_container_width=True, disabled=stream_pid is not None):
                start_log_stream()
                st.rerun()
        with c2:
            if st.button("⏹ Stop Stream", use_container_width=True, disabled=stream_pid is None):
                stop_log_stream()
                st.rerun()

        if stream_pid:
            st.caption(f"🟢 Stream running (PID `{stream_pid}`)")
        else:
            st.caption("⚪ Stream stopped")

        auto_refresh = st.toggle("Auto-refresh dashboard", value=True)
        refresh_seconds = st.slider("Refresh interval (sec)", min_value=1, max_value=10, value=2)
        window_size = st.selectbox("Event window size", options=[100, 200, 500, 1000], index=1)

        st.divider()

        # 2. Threat Simulation
        st.subheader("🧪 Inject Test Anomaly")
        sim_type = st.selectbox(
            "Attack scenario",
            options=["data_exfiltration", "resource_hijacking", "brute_force"],
            format_func=lambda x: x.replace("_", " ").title(),
        )
        if st.button("Inject Anomaly Event", use_container_width=True):
            count = inject_anomaly(sim_type)
            st.toast(f"Injected {count} {sim_type.replace('_', ' ')} event(s) into {OUTPUT_FILE_LIVE}", icon="🚨")

        st.divider()

        # 3. Filters
        st.subheader("🔍 Event Filters")
        selected_users = st.multiselect("Filter by User ID", options=USERS, default=[])
        login_filter = st.selectbox("Login Status", options=["All", "success", "failed"])
        anomalies_only = st.checkbox("Show anomalies only", value=False)

        st.divider()

        # 4. Model Status & Retraining
        st.subheader("🤖 Baseline Model")
        if model is not None:
            mtime = datetime.datetime.fromtimestamp(os.path.getmtime(MODEL_FILE)).strftime("%Y-%m-%d %H:%M")
            st.success(f"Loaded `{MODEL_FILE}`")
            st.caption(
                f"Estimators: `{model.n_estimators}` | Contamination: `{model.contamination}`\n\n"
                f"Updated: `{mtime}`"
            )
        else:
            st.error(f"`{MODEL_FILE}` not found")

        if os.path.exists(HISTORICAL_DATA):
            with open(HISTORICAL_DATA, "r") as f:
                hist_rows = sum(1 for _ in f) - 1
            st.caption(f"Historical baseline: `{hist_rows:,}` records")
            if st.button("🔄 Retrain Model", use_container_width=True):
                with st.spinner("Training Isolation Forest on historical logs..."):
                    train_model()
                    load_model.clear()
                st.toast("Baseline model retrained and reloaded!", icon="✅")
                st.rerun()
        else:
            st.warning(f"Missing `{HISTORICAL_DATA}` for retraining.")

    return {
        "auto_refresh": auto_refresh,
        "refresh_seconds": refresh_seconds,
        "window_size": window_size,
        "selected_users": selected_users,
        "login_filter": login_filter,
        "anomalies_only": anomalies_only,
    }


def main():
    model = load_model()
    cfg = render_sidebar(model)

    stream_active = get_stream_pid() is not None
    pill_class = "status-live" if stream_active else "status-idle"
    pill_text = "● LIVE STREAMING" if stream_active else "○ STREAM IDLE"

    st.markdown(
        f"""
        <div class="soc-header">
            <div>
                <div class="soc-title">🛡️ Real-Time UEBA &amp; Anomaly Detection</div>
                <div class="soc-subtitle">User &amp; Entity Behavior Analytics powered by Isolation Forest</div>
            </div>
            <div class="status-pill {pill_class}">{pill_text}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if model is None:
        st.error(f"Baseline model `{MODEL_FILE}` not found. Use **Retrain Model** in the sidebar or run `python train_baseline.py`.")
        st.stop()

    run_every = cfg["refresh_seconds"] if cfg["auto_refresh"] else None

    @st.fragment(run_every=run_every)
    def live_dashboard_fragment():
        raw_df = load_live_data(cfg["window_size"])
        if raw_df.empty:
            st.info(f"Waiting for events in `{OUTPUT_FILE_LIVE}`. Click **Start Stream** or **Inject Anomaly Event** in the sidebar.")
            return

        df = process_logs(raw_df, model)

        # Apply sidebar filters
        filtered = df
        if cfg["selected_users"]:
            filtered = filtered[filtered["user_id"].isin(cfg["selected_users"])]
        if cfg["login_filter"] != "All":
            filtered = filtered[filtered["login_status"] == cfg["login_filter"]]
        if cfg["anomalies_only"]:
            filtered = filtered[filtered["is_anomaly_detected"]]

        # KPI Cards
        total_events = len(filtered)
        anomalies_count = int(filtered["is_anomaly_detected"].sum()) if total_events > 0 else 0
        anomaly_rate = (anomalies_count / total_events * 100) if total_events > 0 else 0.0
        affected_users = filtered.loc[filtered["is_anomaly_detected"], "user_id"].nunique() if total_events > 0 else 0

        k1, k2, k3, k4 = st.columns(4)
        k1.metric("Events in Window", f"{total_events:,}")
        k2.metric(
            "Anomalies Detected",
            f"{anomalies_count:,}",
            delta="Threat Alert" if anomalies_count > 0 else "All Clear",
            delta_color="inverse",
        )
        k3.metric("Anomaly Rate", f"{anomaly_rate:.2f}%")
        k4.metric("Impacted Users", f"{affected_users}")

        tab_overview, tab_users, tab_logs = st.tabs(
            ["🚨 Threat Feed & Telemetry", "👤 User Risk Profiles", "📄 Raw Log Explorer"]
        )

        with tab_overview:
            st.subheader("Live Threat Feed")
            anomalies_df = filtered[filtered["is_anomaly_detected"]].sort_values(by="timestamp", ascending=False)
            if not anomalies_df.empty:
                st.dataframe(
                    anomalies_df[
                        [
                            "timestamp",
                            "user_id",
                            "threat_type",
                            "anomaly_score",
                            "login_status",
                            "files_accessed",
                            "cpu_usage",
                            "network_tx_bytes",
                        ]
                    ],
                    use_container_width=True,
                    hide_index=True,
                    column_config={
                        "timestamp": st.column_config.DatetimeColumn("Timestamp", format="YYYY-MM-DD HH:mm:ss"),
                        "user_id": "User ID",
                        "threat_type": "Detected Pattern",
                        "anomaly_score": st.column_config.NumberColumn("Score", format="%.3f"),
                        "login_status": "Login",
                        "files_accessed": st.column_config.NumberColumn("Files", format="%d"),
                        "cpu_usage": st.column_config.NumberColumn("CPU %", format="%.1f%%"),
                        "network_tx_bytes": st.column_config.NumberColumn("Network TX (B)", format="%d"),
                    },
                )
            else:
                st.success("No anomalies detected in the current filtered window.")

            st.subheader("System & Behavioral Telemetry")
            if not filtered.empty:
                c1, c2 = st.columns(2)
                with c1:
                    st.altair_chart(
                        build_time_chart(filtered, "cpu_usage", "CPU Usage Over Time", "CPU Usage (%)"),
                        use_container_width=True,
                    )
                with c2:
                    st.altair_chart(
                        build_time_chart(filtered, "network_tx_bytes", "Network Transfer Over Time", "Bytes Sent"),
                        use_container_width=True,
                    )
                st.altair_chart(
                    build_time_chart(filtered, "files_accessed", "Files Accessed Over Time", "Files Accessed"),
                    use_container_width=True,
                )

        with tab_users:
            st.subheader("User Risk Leaderboard")
            if not df.empty:
                risk_df = compute_user_risk_profiles(df)
                st.dataframe(
                    risk_df,
                    use_container_width=True,
                    hide_index=True,
                    column_config={
                        "user_id": "User ID",
                        "total_events": "Events",
                        "anomalies": "Anomalies",
                        "failed_logins": "Failed Logins",
                        "max_cpu": st.column_config.NumberColumn("Peak CPU %", format="%.1f%%"),
                        "max_network_tx": st.column_config.NumberColumn("Peak Net TX (B)", format="%d"),
                        "max_files": st.column_config.NumberColumn("Peak Files", format="%d"),
                        "anomaly_rate_pct": st.column_config.NumberColumn("Anomaly Rate", format="%.2f%%"),
                        "risk_score": st.column_config.ProgressColumn("Risk Score", min_value=0, max_value=100, format="%d"),
                        "risk_level": "Risk Tier",
                    },
                )

                inspect_user = st.selectbox("Inspect User Activity", options=risk_df["user_id"].tolist())
                user_events = df[df["user_id"] == inspect_user].sort_values(by="timestamp", ascending=False)
                st.caption(f"Recent events for `{inspect_user}` ({len(user_events)} in window)")
                st.dataframe(user_events.head(50), use_container_width=True, hide_index=True)

        with tab_logs:
            st.subheader("Raw Log Explorer")
            display_df = filtered.sort_values(by="timestamp", ascending=False)
            csv_bytes = display_df.to_csv(index=False).encode("utf-8")
            st.download_button(
                label="⬇ Export Filtered Logs (CSV)",
                data=csv_bytes,
                file_name="ueba_filtered_logs.csv",
                mime="text/csv",
            )
            st.dataframe(display_df, use_container_width=True, hide_index=True)

    live_dashboard_fragment()


if __name__ == "__main__":
    main()
