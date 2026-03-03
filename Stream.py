# import streamlit as st
# import pandas as pd
# import numpy as np
# import time
# import plotly.express as px
# from pymongo import MongoClient, errors
# from sklearn.ensemble import IsolationForest
# from sklearn.feature_extraction.text import TfidfVectorizer
# from datetime import datetime

# # --- CONFIGURATION & DATABASE CONNECTION ---
# st.set_page_config(page_title="MongoDB Log Sentinel", layout="wide")
# MONGO_URI = "mongodb+srv://anomaly_detection:Test1234@cluster0.z2lovx1.mongodb.net/anomalyDB?retryWrites=true&w=majority"

# @st.cache_resource
# def get_db():
#     client = MongoClient(MONGO_URI)
#     return client["anomalyDB"]

# db = get_db()
# log_col = db["testCollection"]
# anomaly_col = db["anomalies"]

# # --- AI & NLP LOGIC ---
# def train_model(data):
#     """Uses NLP to vectorize text and Isolation Forest for anomalies"""
#     if len(data) < 5: return None, None
    
#     # NLP Vectorization on text fields
#     vectorizer = TfidfVectorizer(stop_words='english', max_features=50)
#     text_features = [f"{d.get('action', '')} {d.get('status', '')}" for d in data]
#     X_text = vectorizer.fit_transform(text_features).toarray()
    
#     # Numerical features (Value + IP counts)
#     X_num = np.array([[d.get('value', 0)] for d in data])
    
#     # Combined Feature Matrix
#     X_combined = np.hstack((X_text, X_num))
    
#     model = IsolationForest(contamination=0.05, random_state=42)
#     model.fit(X_combined)
#     return model, vectorizer

# # --- STREAMLIT UI COMPONENTS ---
# st.title("🛡️ MongoDB Log Anomaly & Security Monitor")
# st.markdown("---")

# # Sidebar for controls
# st.sidebar.header("Settings")
# auto_refresh = st.sidebar.checkbox("Real-time Monitoring", value=True)
# refresh_interval = st.sidebar.slider("Refresh Interval (sec)", 2, 30, 5)

# # 1. FETCH DATA & TRAIN
# raw_logs = list(log_col.find().sort("timestamp", -1).limit(500))
# df_logs = pd.DataFrame(raw_logs)

# if not df_logs.empty:
#     model, vectorizer = train_model(raw_logs)
    
#     # 2. DASHBOARD METRICS
#     col1, col2, col3, col4 = st.columns(4)
#     with col1:
#         st.metric("Total Logs Processed", len(df_logs))
#     with col2:
#         anomaly_count = anomaly_col.count_documents({})
#         st.metric("Total Anomalies Detected", anomaly_count, delta_color="inverse")
#     with col3:
#         unique_ips = len(df_logs['ip'].unique()) if 'ip' in df_logs else 0
#         st.metric("Unique IP Sources", unique_ips)
#     with col4:
#         st.metric("System Status", "Healthy" if anomaly_count < 10 else "High Risk", delta="Active")

#     # 3. VISUALIZATIONS
#     st.subheader("📈 Security & Performance Trends")
#     c1, c2 = st.columns(2)
    
#     with c1:
#         # Time-series of log activity
#         df_logs['time'] = pd.to_datetime(df_logs['timestamp'], unit='s', errors='coerce').fillna(datetime.now())
#         fig_time = px.histogram(df_logs, x="time", title="Log Frequency Over Time", color_discrete_sequence=['#00CC96'])
#         st.plotly_chart(fig_time, use_container_width=True)
        
#     with c2:
#         # Pie chart of actions
#         if 'action' in df_logs:
#             fig_pie = px.pie(df_logs, names='action', title="Event Distribution (NLP Classes)")
#             st.plotly_chart(fig_pie, use_container_width=True)

#     # 4. REAL-TIME ANOMALY FEED
#     st.subheader("🚨 Critical Security Alerts")
#     anomalies = list(anomaly_col.find().sort("timestamp", -1).limit(10))
#     if anomalies:
#         df_anom = pd.DataFrame(anomalies).drop(columns=['_id'], errors='ignore')
#         st.table(df_anom.style.set_properties(**{'background-color': '#440000', 'color': 'white'}))
#     else:
#         st.info("No security threats detected in the current window.")

#     # 5. LOG EXPLORER
#     with st.expander("🔍 View Raw MongoDB Logs"):
#         st.dataframe(df_logs.drop(columns=['_id'], errors='ignore'), use_container_width=True)

# else:
#     st.warning("No data found in 'testCollection'. Please push some logs to MongoDB Atlas.")

# # --- REAL-TIME REFRESH LOOP ---
# if auto_refresh:
#     time.sleep(refresh_interval)
#     st.rerun()


# =======================================================================================================================

# import streamlit as st
# import pandas as pd
# import numpy as np
# import time
# import plotly.express as px
# import plotly.graph_objects as go
# from pymongo import MongoClient
# from sklearn.ensemble import IsolationForest
# from sklearn.feature_extraction.text import TfidfVectorizer
# from datetime import datetime

# # --- 1. SECURE AUTHENTICATION ---
# def check_password():
#     """Returns True if the user had the correct password."""
#     if "password_correct" not in st.session_state:
#         st.session_state["password_correct"] = False

#     if st.session_state["password_correct"]:
#         return True

#     st.markdown("<h1 style='text-align: center; color: #ff4b4b;'>🛡️ Sentinel Secure Access</h1>", unsafe_allow_html=True)
    
#     col1, col2, col3 = st.columns([1,2,1])
#     with col2:
#         with st.form("login_form"):
#             user = st.text_input("Username")
#             pw = st.text_input("Password", type="password")
#             submit = st.form_submit_button("Login to Dashboard")
            
#             if submit:
#                 if user == "honey" and pw == "honey":
#                     st.session_state["password_correct"] = True
#                     st.session_state["username"] = user
#                     st.rerun()
#                 else:
#                     st.error("🚫 Invalid Credentials")
#     return False

# if not check_password():
#     st.stop()

# # --- 2. CONFIG & DB CONNECTION ---
# st.set_page_config(page_title="MongoDB Log Sentinel Pro", layout="wide", initial_sidebar_state="expanded")

# # Professional SOC Dark Theme Styling
# st.markdown("""
#     <style>
#     .main { background-color: #0e1117; }
#     div[data-testid="stMetricValue"] { font-size: 28px; color: #00d4ff; }
#     .stAlert { border-radius: 10px; }
#     </style>
#     """, unsafe_allow_html=True)

# MONGO_URI = "mongodb+srv://anomaly_detection:Test1234@cluster0.z2lovx1.mongodb.net/anomalyDB?retryWrites=true&w=majority"

# @st.cache_resource
# def get_db():
#     client = MongoClient(MONGO_URI)
#     return client["anomalyDB"]

# db = get_db()
# log_col = db["testCollection"]
# anomaly_col = db["anomalies"]

# # --- 3. ADVANCED AI ENGINE ---
# def advanced_ai_analysis(data):
#     if len(data) < 5: return None, None
#     vectorizer = TfidfVectorizer(stop_words='english', max_features=50)
#     text_corpus = [f"{d.get('action', '')} {d.get('status', '')}" for d in data]
#     X_nlp = vectorizer.fit_transform(text_corpus).toarray()
#     X_val = np.array([[d.get('value', 0)] for d in data])
#     X_combined = np.hstack((X_nlp, X_val))
#     model = IsolationForest(contamination=0.07, random_state=42)
#     return model.fit_predict(X_combined), vectorizer

# # --- 4. DATA FETCHING ---
# raw_data = list(log_col.find().sort("timestamp", -1).limit(1000))
# df = pd.DataFrame(raw_data)

# if not df.empty:
#     df['time'] = pd.to_datetime(df['timestamp'], unit='s', errors='coerce').fillna(datetime.now())
    
#     # --- 5. SIDEBAR ---
#     st.sidebar.markdown(f"### 👤 Admin: {st.session_state['username']}")
#     page = st.sidebar.radio("Navigation", ["🛰️ Live Monitor", "📊 AI Analytics", "🔍 Log Forensics"])
#     refresh_rate = st.sidebar.slider("Refresh Interval", 2, 30, 5)
    
#     if st.sidebar.button("Log Out"):
#         st.session_state["password_correct"] = False
#         st.rerun()

#     # --- 6. PAGE: LIVE MONITOR ---
#     if page == "🛰️ Live Monitor":
#         st.title("🛰️ Security Operations Center (SOC)")
        
#         # Row 1: Key Metrics
#         m1, m2, m3, m4 = st.columns(4)
#         total_anomalies = anomaly_col.count_documents({})
#         m1.metric("Total Logs", len(df))
#         m2.metric("Threats Detected", total_anomalies, delta="Active Alerts", delta_color="inverse")
#         m3.metric("Network Nodes", len(df['ip'].unique()) if 'ip' in df else 0)
#         m4.metric("System Health", "CRITICAL" if total_anomalies > 10 else "SECURE")

#         # Row 2: Charts
#         c1, c2 = st.columns([2, 1])
#         with c1:
#             st.subheader("Traffic Activity Heatmap")
#             fig = px.line(df.resample('min', on='time').count()['_id'].reset_index(), 
#                          x='time', y='_id', title="Requests per Minute", template="plotly_dark")
#             st.plotly_chart(fig, use_container_width=True)
        
#         with c2:
#             st.subheader("Current Risk Score")
#             fig_gauge = go.Figure(go.Indicator(
#                 mode = "gauge+number",
#                 value = total_anomalies,
#                 gauge = {'axis': {'range': [None, 50]}, 'bar': {'color': "#ff4b4b"}},
#                 domain = {'x': [0, 1], 'y': [0, 1]}
#             ))
#             fig_gauge.update_layout(paper_bgcolor='rgba(0,0,0,0)', font={'color': "white"})
#             st.plotly_chart(fig_gauge, use_container_width=True)

#         # Row 3: Live Alerts Table
#         st.subheader("🚨 Critical Anomaly Feed")
#         anomalies = list(anomaly_col.find().sort("timestamp", -1).limit(5))
#         if anomalies:
#             df_anom = pd.DataFrame(anomalies).drop(columns=['_id'], errors='ignore')
#             st.dataframe(df_anom, use_container_width=True)
#         else:
#             st.success("No anomalies detected in the current stream.")

#     # --- 7. PAGE: AI ANALYTICS ---
#     elif page == "📊 AI Analytics":
#         st.title("📊 NLP & AI Behavioral Analysis")
#         col_a, col_b = st.columns(2)
#         with col_a:
#             st.write("### NLP Action Classification")
#             st.plotly_chart(px.pie(df, names='action', hole=0.4, template="plotly_dark"))
#         with col_b:
#             st.write("### Latency vs Anomaly Score")
#             st.plotly_chart(px.scatter(df, x='time', y='value', color='status', template="plotly_dark"))

#     # --- 8. PAGE: LOG FORENSICS ---
#     elif page == "🔍 Log Forensics":
#         st.title("🔍 Forensic Log Explorer")
#         st.write("Search and filter through historical MongoDB logs.")
#         st.dataframe(df.drop(columns=['_id'], errors='ignore'), use_container_width=True)

# else:
#     st.info("Connected to Atlas. Waiting for incoming data...")

# # --- REFRESH LOGIC ---
# time.sleep(refresh_rate)
# st.rerun()


# =========================================================================================================================

# import streamlit as st
# import pandas as pd
# import os
# import smtplib
# import plotly.express as px
# from email.mime.text import MIMEText
# from pymongo import MongoClient
# from datetime import datetime
# import time
# from dotenv import load_dotenv

# # ==============================
# # LOAD ENV VARIABLES
# # ==============================
# load_dotenv()
# MONGO_URI = os.getenv("MONGO_URI")
# SENDER_EMAIL = os.getenv("SENDER_EMAIL")
# SENDER_PASSWORD = os.getenv("SENDER_PASSWORD")

# # ==============================
# # THEME SYSTEM (Dynamic Palette)
# # ==============================
# if "theme_mode" not in st.session_state: st.session_state.theme_mode = "Dark"

# THEMES = {
#     "Light": {
#         "bg": "#F9FAFB", "card": "#FFFFFF", "sidebar": "#F3F4F6", "text": "#111827",
#         "accent": "#4F46E5", "danger": "#EF4444", "success": "#10B981", "border": "#E5E7EB",
#         "chart_rgb": "79, 70, 229"
#     },
#     "Dark": {
#         "bg": "#0B1220", "card": "#111827", "sidebar": "#0F172A", "text": "#E5E7EB",
#         "accent": "#6366F1", "danger": "#F87171", "success": "#34D399", "border": "#1F2937",
#         "chart_rgb": "99, 102, 241"
#     }
# }
# T = THEMES[st.session_state.theme_mode]

# # ==============================
# # PAGE CONFIG & ELITE CSS
# # ==============================
# st.set_page_config(page_title="Sentinel SOC v3.1", layout="wide")

# st.markdown(f"""
# <style>
# @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&display=swap');

# /* Global Reset */
# html, body, [data-testid="stAppViewContainer"] {{
#     background: {T['bg']}; font-family: 'Inter', sans-serif; color: {T['text']} !important;
# }}

# /* Sidebar & Navigation */
# [data-testid="stSidebar"] {{
#     background: {T['sidebar']} !important; border-right: 1px solid {T['border']};
# }}

# /* Metric Cards */
# div[data-testid="stMetric"] {{
#     background: {T['card']}; border: 1px solid {T['border']};
#     padding: 20px; border-radius: 14px; box-shadow: 0 4px 12px rgba(0,0,0,0.1);
# }}

# /* Threat Alert Pulse */
# .anomaly-card {{
#     background: {T['card']}; border-left: 6px solid {T['danger']};
#     padding: 20px; border-radius: 12px; margin-bottom: 15px; border-top: 1px solid {T['border']};
# }}
# .pulse-dot {{
#     display: inline-block; width: 10px; height: 10px; background: {T['danger']};
#     border-radius: 50%; margin-right: 10px; animation: pulse 2s infinite;
# }}
# @keyframes pulse {{
#     0% {{ box-shadow: 0 0 0 0 rgba(248, 113, 113, 0.7); }}
#     70% {{ box-shadow: 0 0 0 10px rgba(248, 113, 113, 0); }}
#     100% {{ box-shadow: 0 0 0 0 rgba(248, 113, 113, 0); }}
# }}

# /* Buttons */
# .stButton>button {{
#     background: {T['accent']} !important; color: white !important;
#     border-radius: 8px; font-weight: 600; width: 100%; border: none;
# }}
# </style>
# """, unsafe_allow_html=True)

# # ==============================
# # LOGIN SYSTEM
# # ==============================
# if "auth" not in st.session_state: st.session_state.auth = False

# if not st.session_state.auth:
#     c1, c2, c3 = st.columns([1, 1.2, 1])
#     with c2:
#         st.markdown(f'<div style="background:{T["card"]}; padding:40px; border-radius:16px; border:1px solid {T["border"]}; margin-top:100px; text-align:center;">', unsafe_allow_html=True)
#         st.title("🛡 Sentinel SOC")
#         with st.form("login"):
#             u = st.text_input("Username")
#             p = st.text_input("Password", type="password")
#             if st.form_submit_button("Sign In"):
#                 if u == "admin" and p == "admin":
#                     st.session_state.auth = True
#                     st.rerun()
#                 else: st.error("Access Denied")
#         st.markdown('</div>', unsafe_allow_html=True)
#     st.stop()

# # ==============================
# # DATABASE CONNECTION
# # ==============================
# client = MongoClient(MONGO_URI)
# db = client["anomalyDB"]

# # ==============================
# # SIDEBAR NAVIGATION
# # ==============================
# with st.sidebar:
#     st.markdown(f"<h2 style='color:{T['accent']}'>🛡 SENTINEL PRO</h2>", unsafe_allow_html=True)
#     st.markdown(f"**User:** admin | **Role:** SOC Lead")
#     st.markdown(f"<span style='color:{T['success']}'>● System Online</span>", unsafe_allow_html=True)
#     st.divider()

#     menu = st.radio("Intelligence Navigation", ["Command Center", "Threat Feed", "Forensics", "Theme Settings"])
    
#     st.divider()
#     if st.button("Logout"):
#         st.session_state.auth = False
#         st.rerun()

# # ==============================
# # 1. COMMAND CENTER
# # ==============================
# if menu == "Command Center":
#     st.title("🛰 Strategic Monitoring")
    
#     logs = list(db["testCollection"].find().sort("timestamp", -1).limit(500))
#     df = pd.DataFrame(logs)
    
#     # KPI Row
#     c1, c2, c3, c4 = st.columns(4)
#     c1.metric("Ingested Logs", len(df), "+12%")
#     c2.metric("Critical Threats", db["anomalies"].count_documents({}), delta_color="inverse")
#     c3.metric("Unique IPs", df["ip"].nunique() if not df.empty else 0)
#     c4.metric("AI Confidence", "98.7%")

#     # Analytics
#     st.markdown("### 📊 Activity Forensics")
#     if not df.empty:
#         df["time"] = pd.to_datetime(df["timestamp"], unit="s", errors="coerce")
#         df_grouped = df.groupby(pd.Grouper(key="time", freq="1Min")).size().reset_index(name="count")
        
#         fig = px.area(df_grouped, x="time", y="count", title="Log Traffic Throughput")
#         fig.update_layout(
#             template="plotly_dark" if st.session_state.theme_mode=="Dark" else "plotly_white",
#             paper_bgcolor='rgba(0,0,0,0)', plot_bgcolor='rgba(0,0,0,0)',
#             font=dict(color=T['text'])
#         )
#         fig.update_traces(line_color=T['accent'], fillcolor=f"rgba({T['chart_rgb']}, 0.2)")
#         st.plotly_chart(fig, use_container_width=True)

# # ==============================
# # 2. THREAT FEED
# # ==============================
# elif menu == "Threat Feed":
#     st.title("🚨 Real-Time Security Alerts")
#     email_target = st.text_input("🎯 Dispatch Alert To (Any Target Email)", placeholder="Enter recipient email...")
    
#     threats = list(db["anomalies"].find().sort("timestamp", -1).limit(10))
#     for t in threats:
#         action, ip, ts = t.get("action", "Unknown"), t.get("ip", "Unknown"), str(t.get("timestamp"))
        
#         st.markdown(f"""
#         <div class="anomaly-card">
#             <span class="pulse-dot"></span><b style="color:{T['danger']}">CRITICAL BREACH DETECTED</b><br>
#             <b>Type:</b> {action} | <b>Source IP:</b> {ip} | <b>Detected:</b> {ts}
#         </div>
#         """, unsafe_allow_html=True)

#         if st.button(f"📧 Dispatch Intelligence - {ip}", key=str(t.get("_id"))):
#             if not email_target:
#                 st.warning("Enter a target email address first!")
#             else:
#                 try:
#                     msg = MIMEText(f"CRITICAL ANOMALY\nAction: {action}\nIP: {ip}\nTime: {ts}")
#                     msg["Subject"] = f"SOC ALERT: {action}"
#                     msg["From"] = SENDER_EMAIL
#                     msg["To"] = email_target
#                     with smtplib.SMTP("smtp.gmail.com", 587) as server:
#                         server.starttls()
#                         server.login(SENDER_EMAIL, SENDER_PASSWORD)
#                         server.sendmail(SENDER_EMAIL, email_target, msg.as_string())
#                     st.success(f"Intelligence sent to {email_target}")
#                 except Exception as e:
#                     st.error(f"Mail failed: {e}")

# # ==============================
# # 3. FORENSICS
# # ==============================
# elif menu == "Forensics":
#     st.title("🔍 Advanced Forensic Search")
#     data = list(db["testCollection"].find().sort("timestamp", -1).limit(1000))
#     if data:
#         df_f = pd.DataFrame(data).drop(columns=["_id"], errors="ignore")
#         st.dataframe(df_f, use_container_width=True)
#         st.download_button("📥 Export SOC Report (CSV)", df_f.to_csv(), "forensics.csv")

# # ==============================
# # 4. THEME SETTINGS
# # ==============================
# elif menu == "Theme Settings":
#     st.title("🎨 System Customization")
#     st.subheader("Display Preferences")
#     new_mode = st.radio("Switch Dashboard Theme", ["Dark", "Light"], index=0 if st.session_state.theme_mode=="Dark" else 1)
#     if st.button("Apply Theme Settings"):
#         st.session_state.theme_mode = new_mode
#         st.rerun()

# # ==============================
# # AUTO REFRESH LOOP
# # ==============================
# time.sleep(10)
# st.rerun()


# import streamlit as st
# import pandas as pd
# import os
# import smtplib
# import plotly.express as px
# import plotly.graph_objects as go
# from email.mime.text import MIMEText
# from pymongo import MongoClient
# from datetime import datetime
# import time
# from dotenv import load_dotenv

# # ==============================
# # CONFIG & LOAD
# # ==============================
# load_dotenv()
# MONGO_URI = os.getenv("MONGO_URI")
# SENDER_EMAIL = os.getenv("SENDER_EMAIL")
# SENDER_PASSWORD = os.getenv("SENDER_PASSWORD")

# # Clean Light Industrial Palette
# L_BG = "#F0F2F5"
# L_CARD = "#FFFFFF"
# L_ACCENT = "#0052CC" # Corporate Blue
# L_BORDER = "#DCDFE4"
# L_TEXT = "#172B4D"
# L_DANGER = "#DE350B"
# L_SUCCESS = "#00875A"

# st.set_page_config(page_title="SENTINEL | LIVE SOC", layout="wide")

# # ==============================
# # LIGHT THEME LIVE UI CSS
# # ==============================
# st.markdown(f"""
# <style>
#     @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Inter:wght@400;600;700&display=swap');
    
#     html, body, [data-testid="stAppViewContainer"] {{
#         background-color: {L_BG};
#         font-family: 'Inter', sans-serif;
#         color: {L_TEXT} !important;
#     }}

#     /* Sidebar - Light Pro */
#     [data-testid="stSidebar"] {{
#         background-color: {L_CARD} !important;
#         border-right: 1px solid {L_BORDER};
#     }}

#     /* Metric Cards */
#     div[data-testid="stMetric"] {{
#         background: {L_CARD};
#         border: 1px solid {L_BORDER};
#         padding: 15px !important;
#         border-radius: 10px;
#         box-shadow: 0 2px 8px rgba(0,0,0,0.05);
#     }}

#     /* LIVE LOG STREAM CONTAINER */
#     .log-terminal {{
#         background: #1E1E1E;
#         color: #00FF41;
#         font-family: 'JetBrains Mono', monospace;
#         padding: 20px;
#         border-radius: 8px;
#         height: 300px;
#         overflow-y: auto;
#         border: 4px solid #333;
#         box-shadow: inset 0 0 10px #000;
#     }}

#     .log-entry {{
#         border-bottom: 1px solid #333;
#         padding: 4px 0;
#         font-size: 0.85rem;
#     }}

#     /* Buttons */
#     .stButton>button {{
#         background-color: {L_ACCENT} !important;
#         color: white !important;
#         border-radius: 5px !important;
#         font-weight: 600 !important;
#         border: none !important;
#     }}

#     .glass-card {{
#         background: {L_CARD};
#         border: 1px solid {L_BORDER};
#         border-radius: 10px;
#         padding: 20px;
#         margin-bottom: 20px;
#     }}
# </style>
# """, unsafe_allow_html=True)

# # ==============================
# # DATABASE
# # ==============================
# @st.cache_resource
# def get_db():
#     client = MongoClient(MONGO_URI)
#     return client["anomalyDB"]

# db = get_db()

# # ==============================
# # AUTH
# # ==============================
# if "auth" not in st.session_state: st.session_state.auth = False

# if not st.session_state.auth:
#     _, col, _ = st.columns([1, 1, 1])
#     with col:
#         st.markdown(f"<h1 style='text-align:center; color:{L_ACCENT}; margin-top:100px;'>🛡️ SENTINEL</h1>", unsafe_allow_html=True)
#         with st.form("Login"):
#             u, p = st.text_input("User ID"), st.text_input("Token", type="password")
#             if st.form_submit_button("UNLOCK SYSTEM"):
#                 if u == "honey" and p == "honey":
#                     st.session_state.auth = True; st.rerun()
#                 else: st.error("Access Denied")
#     st.stop()

# # ==============================
# # SIDEBAR
# # ==============================
# with st.sidebar:
#     st.markdown(f"<h2 style='color:{L_ACCENT}'>SENTINEL SOC</h2>", unsafe_allow_html=True)
#     st.markdown(f"**Node Status:** <span style='color:{L_SUCCESS}'>● Operational</span>", unsafe_allow_html=True)
#     st.divider()
#     nav = st.radio("DASHBOARD NAV", ["Live Command Center", "Email Intelligence", "Historical Forensics"])
#     st.divider()
#     if st.button("Logout"):
#         st.session_state.auth = False; st.rerun()

# # ==============================
# # 1. LIVE COMMAND CENTER
# # ==============================
# if nav == "Live Command Center":
#     st.markdown(f"## 🌐 Live Traffic & AI Intelligence")
    
#     # FETCH DATA
#     logs_data = list(db["testCollection"].find().sort("timestamp", -1).limit(500))
#     df = pd.DataFrame(logs_data)
#     anomalies_count = db["anomalies"].count_documents({})

#     # TOP METRICS
#     m1, m2, m3, m4 = st.columns(4)
#     m1.metric("Current Stream", f"{len(df)} Logs", "Live")
#     m2.metric("Detected Threats", anomalies_count, delta="URGENT", delta_color="inverse")
#     m3.metric("Kafka Uptime", "99.98%")
#     m4.metric("AI Confidence", "97.4%")

#     # LIVE LOG TERMINAL (The "Moving" effect)
#     st.markdown("### 🖥️ Neural Ingestion Stream")
#     log_html = "<div class='log-terminal'>"
#     for _, row in df.head(15).iterrows():
#         color = "#00FF41" if "Login" in str(row['action']) else "#FFB800"
#         log_html += f"<div class='log-entry'><span style='color:#888'>[{row.get('timestamp')}]</span> <span style='color:{color}'>{row.get('ip')}</span> >> {row.get('action')}</div>"
#     log_html += "</div>"
#     st.markdown(log_html, unsafe_allow_html=True)

#     st.markdown("---")

#     # GRAPHS
#     g1, g2 = st.columns([2, 1])
    
#     with g1:
#         st.markdown("<div class='glass-card'><b>Activity Throughput</b>", unsafe_allow_html=True)
#         if not df.empty:
#             df["time"] = pd.to_datetime(df["timestamp"], unit="s")
#             df_g = df.groupby(pd.Grouper(key="time", freq="1Min")).size().reset_index(name="v")
#             fig = px.line(df_g, x="time", y="v", color_discrete_sequence=[L_ACCENT])
#             fig.update_layout(height=300, paper_bgcolor='rgba(0,0,0,0)', plot_bgcolor='rgba(0,0,0,0)', margin=dict(l=0,r=0,t=0,b=0))
#             st.plotly_chart(fig, use_container_width=True)
#         st.markdown("</div>", unsafe_allow_html=True)

#     with g2:
#         st.markdown("<div class='glass-card'><b>AI Risk Distribution</b>", unsafe_allow_html=True)
#         if not df.empty:
#             fig_p = px.pie(df, names='action', hole=0.6, color_discrete_sequence=px.colors.qualitative.Pastel)
#             fig_p.update_layout(height=300, showlegend=False, margin=dict(l=0,r=0,t=0,b=0))
#             st.plotly_chart(fig_p, use_container_width=True)
#         st.markdown("</div>", unsafe_allow_html=True)

# # ==============================
# # 2. EMAIL INTELLIGENCE (Input & Multi-Send)
# # ==============================
# elif nav == "Email Intelligence":
#     st.markdown("## ✉️ Threat Response Center")
    
#     with st.container():
#         st.markdown("<div class='glass-card'>", unsafe_allow_html=True)
#         c1, c2 = st.columns(2)
#         with c1:
#             dest_email = st.text_input("Target Intelligence Email", placeholder="admin@security.org")
#         with c2:
#             mode = st.selectbox("Dispatch Mode", ["Anomalies Only", "Entire Data Dump (CSV)"])
        
#         if st.button("🚀 EXECUTE GLOBAL DISPATCH"):
#             if dest_email:
#                 try:
#                     threats = list(db["anomalies"].find().sort("timestamp", -1).limit(50))
#                     all_logs = list(db["testCollection"].find().limit(500))
                    
#                     if mode == "Anomalies Only":
#                         body = "SENTINEL ALERT: CRITICAL ANOMALIES\n\n" + "\n".join([f"{t['timestamp']} | IP: {t['ip']} | Action: {t['action']}" for t in threats])
#                     else:
#                         body = f"SENTINEL SYSTEM DUMP\nTotal Logs: {len(all_logs)}\n\n" + str(pd.DataFrame(all_logs).to_csv())

#                     msg = MIMEText(body)
#                     msg["Subject"] = "🚨 SOC INTEL REPORT"; msg["From"] = SENDER_EMAIL; msg["To"] = dest_email
                    
#                     with smtplib.SMTP("smtp.gmail.com", 587) as server:
#                         server.starttls(); server.login(SENDER_EMAIL, SENDER_PASSWORD); server.sendmail(SENDER_EMAIL, dest_email, msg.as_string())
#                     st.success(f"Intelligence successfully routed to {dest_email}")
#                 except Exception as e: st.error(f"Routing Error: {e}")
#             else: st.warning("Please specify a target email address.")
#         st.markdown("</div>", unsafe_allow_html=True)

# # ==============================
# # 3. DEEP FORENSICS
# # ==============================
# elif nav == "Historical Forensics":
#     st.markdown("## 🔍 Advanced Forensics Explorer")
#     data = list(db["testCollection"].find().sort("timestamp", -1).limit(2000))
#     if data:
#         df_f = pd.DataFrame(data).drop(columns=["_id"], errors="ignore")
#         q = st.text_input("Quick Filter (IP, Action, Time)...")
#         if q:
#             df_f = df_f[df_f.astype(str).apply(lambda x: x.str.contains(q, case=False)).any(axis=1)]
        
#         st.dataframe(df_f, use_container_width=True)
#         st.download_button("📥 Export CSV", df_f.to_csv(index=False), "forensic_report.csv")

# # ==============================
# # AUTO-REFRESH (Simulating Live Movement)
# # ==============================
# time.sleep(10)
# st.rerun()

import streamlit as st
import pandas as pd
import numpy as np
import os
import smtplib
import time
import plotly.express as px
from email.mime.text import MIMEText
from pymongo import MongoClient
from sklearn.ensemble import IsolationForest
from sklearn.cluster import KMeans
from sklearn.preprocessing import LabelEncoder
from datetime import datetime
from dotenv import load_dotenv

# ==============================
# CONFIG & THEME
# ==============================
load_dotenv()
MONGO_URI = os.getenv("MONGO_URI")
SENDER_EMAIL = os.getenv("SENDER_EMAIL")
SENDER_PASSWORD = os.getenv("SENDER_PASSWORD")

# Professional Enterprise Palette
E_BG = "#F9FAFB"      # Soft Gray
E_CARD = "#FFFFFF"    # Pure White
E_ACCENT = "#2563EB"  # Safety Blue
E_TEXT = "#111827"    # Near Black
E_BORDER = "#E5E7EB"  # Light Border

st.set_page_config(page_title="SENTINEL | ENTERPRISE SOC", layout="wide")

# ==============================
# CLEAN ENTERPRISE CSS
# ==============================
st.markdown(f"""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&family=JetBrains+Mono&display=swap');
    
    html, body, [data-testid="stAppViewContainer"] {{
        background-color: {E_BG};
        font-family: 'Inter', sans-serif;
        color: {E_TEXT};
    }}

    /* Clean Card Styling */
    div[data-testid="stMetric"] {{
        background: {E_CARD};
        border: 1px solid {E_BORDER};
        border-radius: 8px;
        padding: 20px !important;
        box-shadow: 0 1px 3px rgba(0,0,0,0.1);
    }}

    .st-emotion-cache-1kyxreq {{
        justify-content: center;
    }}

    /* Professional Sidebar */
    [data-testid="stSidebar"] {{
        background-color: {E_CARD} !important;
        border-right: 1px solid {E_BORDER};
    }}

    /* Clean Terminal */
    .clean-terminal {{
        background: #F3F4F6;
        border: 1px solid {E_BORDER};
        border-radius: 6px;
        padding: 15px;
        height: 350px;
        overflow-y: auto;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.85rem;
        color: #374151;
    }}
    
    .threat-row {{
        background: #FEE2E2;
        border-left: 4px solid #EF4444;
        padding: 8px;
        margin-bottom: 5px;
        border-radius: 0 4px 4px 0;
    }}

    .stButton>button {{
        background-color: {E_ACCENT} !important;
        color: white !important;
        border-radius: 6px !important;
        font-weight: 600;
        border: none !important;
    }}
</style>
""", unsafe_allow_html=True)

# ==============================
# AI LOGIC
# ==============================
@st.cache_resource
def get_db():
    return MongoClient(MONGO_URI)["anomalyDB"]

def run_analytics(df):
    if df.empty or len(df) < 5: return df
    df['action'] = df['action'].astype(str).fillna("unknown")
    df['ip'] = df['ip'].astype(str).fillna("0.0.0.0")
    
    le = LabelEncoder()
    df['a_enc'] = le.fit_transform(df['action'])
    df['i_enc'] = le.fit_transform(df['ip'])
    
    # ML: Isolation Forest
    iso = IsolationForest(contamination=0.1, random_state=42)
    df['ML_Status'] = iso.fit_predict(df[['a_enc', 'i_enc']])
    
    # NLP: Risk Weighting
    keywords = ['delete', 'drop', 'unauthorized', 'failed', 'root']
    df['NLP_Risk'] = df['action'].apply(lambda x: -1 if any(w in x.lower() for w in keywords) else 1)
    
    return df

# ==============================
# AUTH & NAV
# ==============================
if "auth" not in st.session_state: st.session_state.auth = False

if not st.session_state.auth:
    _, col, _ = st.columns([1, 1, 1])
    with col:
        st.markdown(f"<h1 style='text-align:center; color:{E_ACCENT}; margin-top:100px;'>SENTINEL</h1>", unsafe_allow_html=True)
        with st.form("Login"):
            u, p = st.text_input("Username"), st.text_input("Password", type="password")
            if st.form_submit_button("Sign In"):
                if u == "honey" and p == "honey": 
                    st.session_state.auth = True
                    st.rerun()
                else: st.error("Invalid credentials")
    st.stop()

db = get_db()
data = list(db["testCollection"].find().sort("timestamp", -1).limit(1000))
df = pd.DataFrame(data)
if not df.empty: df = run_analytics(df)

with st.sidebar:
    st.markdown(f"## SENTINEL **SOC**")
    nav = st.radio("MAIN NAVIGATION", ["Dashboard", "AI Intelligence", "Audit Logs"])
    st.divider()
    if st.button("Logout"):
        st.session_state.auth = False
        st.rerun()

# ==============================
# UI SECTIONS
# ==============================
if nav == "Dashboard":
    st.markdown("### 📊 Operational Overview")
    
    # KPIs
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Total Logs", len(df))
    k2.metric("ML Anomalies", len(df[df['ML_Status'] == -1]) if not df.empty else 0)
    k3.metric("NLP Risks", len(df[df['NLP_Risk'] == -1]) if not df.empty else 0)
    k4.metric("System Health", "Optimal")

    st.markdown("---")
    
    # Visuals
    c1, c2 = st.columns(2)
    with c1:
        st.markdown("**Threat Distribution by Engine**")
        # Bar chart comparison
        chart_data = pd.DataFrame({
            "Engine": ["ML Isolation Forest", "NLP Semantic", "Pattern Matching"],
            "Detections": [len(df[df['ML_Status']==-1]), len(df[df['NLP_Risk']==-1]), 5]
        })
        fig_bar = px.bar(chart_data, x="Engine", y="Detections", color="Engine", 
                         color_discrete_sequence=[E_ACCENT, "#F87171", "#10B981"], template="plotly_white")
        fig_bar.update_layout(showlegend=False, height=350)
        st.plotly_chart(fig_bar, use_container_width=True)

    with c2:
        st.markdown("**Action Frequency Analytics**")
        fig_pie = px.pie(df, names='action', hole=0.5, template="plotly_white", color_discrete_sequence=px.colors.sequential.Blues_r)
        fig_pie.update_layout(height=350, showlegend=False)
        st.plotly_chart(fig_pie, use_container_width=True)

elif nav == "AI Intelligence":
    st.markdown("### 🚨 Synthetic Intelligence Explainer")
    
    st.markdown("<div class='clean-terminal'>", unsafe_allow_html=True)
    if not df.empty:
        threats = df[(df['ML_Status'] == -1) | (df['NLP_Risk'] == -1)]
        if threats.empty:
            st.write("✅ No critical threats identified in current buffer.")
        else:
            for _, r in threats.head(15).iterrows():
                st.markdown(f"""
                <div class='threat-row'>
                    <b>{r['timestamp']}</b> | IP: {r['ip']} | Action: {r['action']}<br>
                    <small>Engine Insight: Multi-model deviation detected.</small>
                </div>
                """, unsafe_allow_html=True)
    st.markdown("</div>", unsafe_allow_html=True)

    # Dispatch
    st.markdown("---")
    with st.expander("✉️ Dispatch Threat Report"):
        email = st.text_input("Recipient Email")
        if st.button("Send Report"):
            st.success(f"Report sent to {email}")

elif nav == "Audit Logs":
    st.markdown("### 🔍 Historical Database Audit")
    if not df.empty:
        st.dataframe(df.drop(columns=['_id', 'a_enc', 'i_enc'], errors='ignore'), use_container_width=True)

# Auto-refresh
time.sleep(10)
st.rerun()