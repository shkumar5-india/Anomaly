import streamlit as st
import pandas as pd
import numpy as np
import os
import smtplib
import plotly.express as px
import plotly.graph_objects as go
import joblib
from email.mime.text import MIMEText
from pymongo import MongoClient
from datetime import datetime
from dotenv import load_dotenv
from streamlit_autorefresh import st_autorefresh

# ==============================
# CONFIG
# ==============================
load_dotenv()

MONGO_URI = os.getenv("MONGO_URI")
SENDER_EMAIL = os.getenv("SENDER_EMAIL")
SENDER_PASSWORD = os.getenv("SENDER_PASSWORD")
ADMIN_USER = os.getenv("ADMIN_USER")
ADMIN_PASS = os.getenv("ADMIN_PASS")

st.set_page_config(page_title="Sentinel SOC", layout="wide")
st_autorefresh(interval=15000, key="refresh")

# ==============================
# LOAD MODELS
# ==============================
@st.cache_resource
def load_models():
    return {
        "security_model": joblib.load("security_model.pkl"),
        "performance_model": joblib.load("performance_model.pkl"),
        "full_model": joblib.load("isolation_forest_model.pkl"),
        "scaler_sec": joblib.load("scaler_sec.pkl"),
        "scaler_perf": joblib.load("scaler_perf.pkl"),
    }

# ==============================
# DATABASE
# ==============================
@st.cache_resource
def get_db():
    client = MongoClient(MONGO_URI)
    return client["anomalyDB"]

def fetch_data():
    db = get_db()
    cursor = db["testCollection"].find().sort("timestamp", -1)
    return pd.DataFrame(list(cursor))

# ==============================
# EMAIL ALERT SYSTEM
# ==============================
def send_alert_email(receiver, sec_count, perf_count, critical_count):
    try:
        subject = f"SENTINEL CRITICAL ALERT: {critical_count} Events Detected"
        body = f"""
SENTINEL ENTERPRISE SOC - SECURITY INTELLIGENCE REPORT
------------------------------------------------------
Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

Summary of Findings:
- Security Anomalies: {sec_count}
- Performance Anomalies: {perf_count}
- Critical Risk Events: {critical_count}

This is an automated alert based on AI Isolation Forest scoring.
Action Required: Review Forensic Logs in the Sentinel Dashboard.
"""
        msg = MIMEText(body)
        msg["Subject"] = subject
        msg["From"] = SENDER_EMAIL
        msg["To"] = receiver

        with smtplib.SMTP("smtp.gmail.com", 587) as server:
            server.starttls()
            server.login(SENDER_EMAIL, SENDER_PASSWORD)
            server.sendmail(SENDER_EMAIL, receiver, msg.as_string())
        return True
    except Exception as e:
        st.error(f"Alert Dispatch Failed: {e}")
        return False

# ==============================
# AI ENGINE
# ==============================
def run_ai(df, models):
    if df.empty: return df

    df = df.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df["hour"] = df["timestamp"].dt.hour.fillna(0)

    needed = ["duration_ms","value","is_sql_injection","is_failed_login","is_slow_query","ip_score"]
    for col in needed:
        if col not in df.columns: df[col] = 0
        df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0)

    # Predictions
    sec_f = ["hour","is_sql_injection","is_failed_login","ip_score"]
    sec_scaled = models["scaler_sec"].transform(df[sec_f])
    df["Security_Anomaly"] = models["security_model"].predict(sec_scaled)
    df["Security_Score"] = models["security_model"].decision_function(sec_scaled)

    perf_f = ["hour","duration_ms","value","is_slow_query"]
    perf_scaled = models["scaler_perf"].transform(df[perf_f])
    df["Performance_Anomaly"] = models["performance_model"].predict(perf_scaled)
    df["Performance_Score"] = models["performance_model"].decision_function(perf_scaled)

    # Risk Scoring
    df["Security_Risk"] = (-df["Security_Score"] * 100).clip(0,100)
    df["Performance_Risk"] = (-df["Performance_Score"] * 100).clip(0,100)
    df["Unified_Risk"] = (0.6 * df["Security_Risk"] + 0.3 * df["Performance_Risk"] + 0.1 * df["ip_score"]).clip(0,100)

    df["Risk_Level"] = pd.cut(df["Unified_Risk"], bins=[-1,30,60,85,100], labels=["LOW","MEDIUM","HIGH","CRITICAL"])
    return df

# ==============================
# AUTHENTICATION
# ==============================
if "logged_in" not in st.session_state: st.session_state.logged_in = False

if not st.session_state.logged_in:
    _, col, _ = st.columns([1, 1, 1])
    with col:
        st.markdown("<h1 style='text-align:center;'>🛡️ SENTINEL LOGIN</h1>", unsafe_allow_html=True)
        with st.form("login"):
            u = st.text_input("Username")
            p = st.text_input("Password", type="password")
            if st.form_submit_button("Authenticate"):
                if u == ADMIN_USER and p == ADMIN_PASS:
                    st.session_state.logged_in = True; st.rerun()
                else: st.error("Access Denied")
    st.stop()

# ==============================
# DASHBOARD LOGIC
# ==============================
models = load_models()
df = run_ai(fetch_data(), models)

st.title("🚀 Sentinel Enterprise SOC")

sec_count = len(df[df["Security_Anomaly"] == -1])
perf_count = len(df[df["Performance_Anomaly"] == -1])
critical_count = len(df[df["Risk_Level"] == "CRITICAL"])

m1, m2, m3, m4 = st.columns(4)
m1.metric("Cloud Logs", len(df))
m2.metric("Security Threats", sec_count, delta="Critical", delta_color="inverse")
m3.metric("Performance Issues", perf_count)
m4.metric("Risk Level", "HIGH" if critical_count > 0 else "STABLE")

st.divider()

tab1, tab2, tab3, tab4 = st.tabs(["📊 Risk Dashboard", "📈 Analytics", "🚨 Alerts", "📋 Logs"])

with tab1:
    col_a, col_b = st.columns(2)
    with col_a:
        risk_counts = df["Risk_Level"].value_counts().reindex(["LOW","MEDIUM","HIGH","CRITICAL"]).reset_index()
        risk_counts.columns = ["Risk_Level","Count"]
        st.plotly_chart(px.bar(risk_counts, x="Risk_Level", y="Count", color="Risk_Level", 
                               color_discrete_map={"LOW":"green","MEDIUM":"yellow","HIGH":"orange","CRITICAL":"red"},
                               template="plotly_white", title="Current Risk Distribution"), use_container_width=True)
    with col_b:
        st.plotly_chart(px.histogram(df, x="Unified_Risk", nbins=20, title="Risk Score Frequency", 
                                     color_discrete_sequence=["#2563EB"], template="plotly_white"), use_container_width=True)

with tab2:
    # Security vs Performance Multi-Bar Graph
    comp = pd.DataFrame({"Engine": ["Security", "Performance"], "Detections": [sec_count, perf_count]})
    st.plotly_chart(px.bar(comp, x="Engine", y="Detections", color="Engine", 
                           title="Detections by AI Engine", template="plotly_white"), use_container_width=True)
    
    if "ip_address" in df.columns:
        top_ips = df.groupby("ip_address")["Unified_Risk"].mean().sort_values(ascending=False).head(5).reset_index()
        st.plotly_chart(px.bar(top_ips, x="ip_address", y="Unified_Risk", title="Top 5 High-Risk Vectors (IP)"), use_container_width=True)

with tab3:
    st.subheader("📬 Automated Intelligence Dispatch")
    st.markdown("""
    <style>
    .alert-box { background-color: white; border: 1px solid #E5E7EB; padding: 20px; border-radius: 10px; }
    </style>
    """, unsafe_allow_html=True)
    
    with st.container():
        st.markdown("<div class='alert-box'>", unsafe_allow_html=True)
        col_l, col_r = st.columns(2)
        with col_l:
            threshold = st.number_input("Anomaly Count Threshold for Alerting", min_value=1, value=5)
            alert_target = st.text_input("Dispatch Target Email", placeholder="security-ops@enterprise.com")
        
        with col_r:
            st.info(f"**Current Status:** {sec_count + perf_count} total anomalies detected.")
            if (sec_count + perf_count) >= threshold:
                st.error("⚠️ THRESHOLD EXCEEDED: System is ready for alert dispatch.")
            else:
                st.success("✅ System stable: Below alert threshold.")

        if st.button("🚀 EXECUTE MANUAL ALERT DISPATCH"):
            if alert_target:
                with st.spinner("Dispatching Intelligence..."):
                    if send_alert_email(alert_target, sec_count, perf_count, critical_count):
                        st.success(f"Intelligence successfully routed to {alert_target}")
                    else: st.error("Dispatch Failed. Check SMTP credentials.")
            else: st.warning("Please provide a recipient email address.")
        st.markdown("</div>", unsafe_allow_html=True)

with tab4:
    st.dataframe(df.drop(columns=["_id"], errors="ignore"), use_container_width=True)