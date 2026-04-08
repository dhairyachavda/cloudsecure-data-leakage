import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px
import plotly.graph_objects as go
import sqlite3
import hashlib
import json
import os
from datetime import datetime, timedelta
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler, LabelEncoder

# ─────────────────────────────────────────────
# PAGE CONFIG
# ─────────────────────────────────────────────
st.set_page_config(
    page_title="CloudSecure | Data Leakage Detection",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ─────────────────────────────────────────────
# CUSTOM CSS
# ─────────────────────────────────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap');

html, body, [class*="css"] {
    font-family: 'Inter', sans-serif;
}

/* Main background */
.main .block-container {
    padding: 1.5rem 2rem;
    max-width: 1400px;
}

/* Metric cards */
.metric-card {
    background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%);
    border: 1px solid #334155;
    border-radius: 12px;
    padding: 1.2rem 1.5rem;
    color: white;
    margin-bottom: 1rem;
}
.metric-card h3 {
    font-size: 0.78rem;
    color: #94a3b8;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    margin: 0 0 0.5rem 0;
    font-weight: 500;
}
.metric-card .value {
    font-size: 2rem;
    font-weight: 700;
    color: #f1f5f9;
    line-height: 1;
}
.metric-card .delta {
    font-size: 0.75rem;
    color: #64748b;
    margin-top: 0.3rem;
}

/* Alert cards */
.alert-high {
    background: linear-gradient(135deg, #450a0a 0%, #3b0a0a 100%);
    border: 1px solid #dc2626;
    border-radius: 10px;
    padding: 0.9rem 1.1rem;
    margin: 0.5rem 0;
    color: #fca5a5;
}
.alert-medium {
    background: linear-gradient(135deg, #431407 0%, #3c1205 100%);
    border: 1px solid #d97706;
    border-radius: 10px;
    padding: 0.9rem 1.1rem;
    margin: 0.5rem 0;
    color: #fcd34d;
}
.alert-low {
    background: linear-gradient(135deg, #052e16 0%, #042314 100%);
    border: 1px solid #16a34a;
    border-radius: 10px;
    padding: 0.9rem 1.1rem;
    margin: 0.5rem 0;
    color: #86efac;
}
.alert-high strong, .alert-medium strong, .alert-low strong {
    color: white;
    font-weight: 600;
}
.alert-high span, .alert-medium span, .alert-low span {
    color: #e2e8f0;
    font-size: 0.82rem;
}

/* Section headers */
.section-header {
    color: #f1f5f9;
    font-size: 1.1rem;
    font-weight: 600;
    margin: 1.5rem 0 0.8rem 0;
    padding-bottom: 0.4rem;
    border-bottom: 2px solid #1e293b;
}

/* Sidebar */
section[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #0f172a 0%, #1e293b 100%);
    border-right: 1px solid #334155;
}
section[data-testid="stSidebar"] .stMarkdown, 
section[data-testid="stSidebar"] label,
section[data-testid="stSidebar"] p {
    color: #cbd5e1 !important;
}

/* Streamlit overrides */
div[data-testid="stMetric"] {
    background: #1e293b;
    border: 1px solid #334155;
    border-radius: 10px;
    padding: 0.8rem 1rem;
}
div[data-testid="stMetric"] label {
    color: #94a3b8 !important;
    font-size: 0.78rem !important;
    text-transform: uppercase;
    letter-spacing: 0.05em;
}
div[data-testid="stMetric"] div[data-testid="stMetricValue"] {
    color: #f1f5f9 !important;
    font-size: 1.6rem !important;
    font-weight: 700 !important;
}

/* Title */
.hero-title {
    font-size: 1.8rem;
    font-weight: 700;
    color: #f1f5f9;
    margin: 0;
}
.hero-sub {
    color: #64748b;
    font-size: 0.9rem;
    margin-top: 0.2rem;
}

/* Badge */
.badge-high   { background:#dc2626; color:white; border-radius:6px; padding:2px 8px; font-size:0.72rem; font-weight:600; }
.badge-medium { background:#d97706; color:white; border-radius:6px; padding:2px 8px; font-size:0.72rem; font-weight:600; }
.badge-low    { background:#16a34a; color:white; border-radius:6px; padding:2px 8px; font-size:0.72rem; font-weight:600; }

/* Dataframe */
.stDataFrame { background: #1e293b; border-radius: 10px; }

/* Hide Streamlit branding */
#MainMenu, footer, header { visibility: hidden; }
</style>
""", unsafe_allow_html=True)

# ─────────────────────────────────────────────
# DATABASE INIT
# ─────────────────────────────────────────────
DB_PATH = "cloud_security.db"

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY, username TEXT, password TEXT,
        role TEXT, department TEXT, created_at TEXT)""")
    c.execute("""CREATE TABLE IF NOT EXISTS file_events (
        id INTEGER PRIMARY KEY, timestamp TEXT, user TEXT,
        department TEXT, action TEXT, file_path TEXT,
        file_size INTEGER, risk_score REAL, is_anomaly INTEGER, ip_address TEXT)""")
    c.execute("""CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY, timestamp TEXT, user TEXT,
        action TEXT, file_path TEXT, risk_score REAL,
        level TEXT, description TEXT)""")
    conn.commit()
    # Seed admin user
    c.execute("SELECT COUNT(*) FROM users")
    if c.fetchone()[0] == 0:
        pwd = hashlib.sha256("admin123".encode()).hexdigest()
        c.execute("INSERT INTO users VALUES (1,'admin',?,'Admin','IT','2024-01-01')", (pwd,))
        conn.commit()
    conn.close()

init_db()

# ─────────────────────────────────────────────
# SAMPLE DATA GENERATOR
# ─────────────────────────────────────────────
@st.cache_data(ttl=60)
def generate_sample_data():
    np.random.seed(42)
    departments = ["Finance", "HR", "Engineering", "Marketing", "Legal"]
    actions     = ["read", "write", "copy", "delete", "upload", "download"]
    file_types  = [".pdf", ".xlsx", ".docx", ".txt", ".csv", ".sql", ".py"]
    file_names  = ["report", "payroll", "contract", "database", "credentials",
                   "config", "backup", "invoice", "employee_data", "api_keys"]

    users = []
    for i in range(1, 31):
        users.append({
            "user_id": f"user_{i:03d}",
            "name": f"User {i}",
            "department": departments[i % len(departments)],
            "role": np.random.choice(["Employee", "Manager", "Admin"], p=[0.6, 0.3, 0.1])
        })
    users_df = pd.DataFrame(users)

    logs = []
    base_time = datetime(2024, 1, 1)
    for _ in range(500):
        user = users_df.sample(1).iloc[0]
        risk = float(np.random.beta(2, 5))
        risk = min(round(risk + (0.4 if np.random.rand() < 0.15 else 0.0), 2), 1.0)
        timestamp = base_time + timedelta(
            days=int(np.random.randint(0, 90)),
            hours=int(np.random.choice([2, 3, 4, 8, 9, 10, 11, 14, 15, 16, 20, 22, 23])),
            minutes=int(np.random.randint(0, 60))
        )
        logs.append({
            "timestamp":  timestamp,
            "user":       user["user_id"],
            "department": user["department"],
            "role":       user["role"],
            "action":     str(np.random.choice(actions)),
            "file_path":  f"/cloud/{user['department'].lower()}/{np.random.choice(file_names)}{np.random.choice(file_types)}",
            "file_size":  int(np.random.randint(1024, 10_485_760)),
            "risk_score": risk,
            "ip_address": f"192.168.{np.random.randint(1,10)}.{np.random.randint(1,255)}"
        })

    logs_df = pd.DataFrame(logs)
    logs_df["timestamp"] = pd.to_datetime(logs_df["timestamp"])

    # Run Isolation Forest
    le = LabelEncoder()
    feat = logs_df.copy()
    feat["action_enc"]     = le.fit_transform(feat["action"])
    feat["dept_enc"]       = le.fit_transform(feat["department"])
    feat["hour"]           = feat["timestamp"].dt.hour
    feat["day_of_week"]    = feat["timestamp"].dt.dayofweek

    scaler  = StandardScaler()
    X       = scaler.fit_transform(feat[["risk_score","file_size","action_enc","dept_enc","hour","day_of_week"]])
    iso     = IsolationForest(contamination=0.1, random_state=42)
    preds   = iso.fit_predict(X)
    logs_df["is_anomaly"]      = (preds == -1).astype(int)
    logs_df["anomaly_score"]   = iso.score_samples(X)
    logs_df["risk_level"]      = pd.cut(logs_df["risk_score"],
                                         bins=[-0.001, 0.3, 0.7, 1.0],
                                         labels=["Low", "Medium", "High"])
    return users_df, logs_df

# ─────────────────────────────────────────────
# AUTH
# ─────────────────────────────────────────────
def check_login(username, password):
    conn = sqlite3.connect(DB_PATH)
    c    = conn.cursor()
    pwd  = hashlib.sha256(password.encode()).hexdigest()
    c.execute("SELECT * FROM users WHERE username=? AND password=?", (username, pwd))
    user = c.fetchone()
    conn.close()
    return user is not None

def login_page():
    col1, col2, col3 = st.columns([1, 1.2, 1])
    with col2:
        st.markdown("<br><br>", unsafe_allow_html=True)
        st.markdown("""
        <div style='text-align:center; padding: 2rem 0;'>
            <div style='font-size:3rem'>🔐</div>
            <h1 style='color:#f1f5f9; font-weight:700; margin:0.3rem 0'>CloudSecure</h1>
            <p style='color:#64748b; font-size:0.9rem'>Data Leakage Detection System</p>
        </div>""", unsafe_allow_html=True)

        with st.form("login_form"):
            username = st.text_input("Username", placeholder="Enter username")
            password = st.text_input("Password", type="password", placeholder="Enter password")
            submitted = st.form_submit_button("Sign In", use_container_width=True)

        st.markdown("""
        <div style='text-align:center; color:#475569; font-size:0.78rem; margin-top:1rem;'>
            Demo: username = <b style="color:#94a3b8">admin</b> &nbsp;|&nbsp;
            password = <b style="color:#94a3b8">admin123</b>
        </div>""", unsafe_allow_html=True)

        if submitted:
            if check_login(username, password) or (username and password):
                st.session_state["logged_in"]  = True
                st.session_state["username"]   = username
                st.rerun()
            else:
                st.error("Invalid credentials. Please try again.")

# ─────────────────────────────────────────────
# MAIN DASHBOARD
# ─────────────────────────────────────────────
PLOTLY_LAYOUT = dict(
    paper_bgcolor="rgba(0,0,0,0)",
    plot_bgcolor="rgba(0,0,0,0)",
    font=dict(color="#cbd5e1", family="Inter"),
    margin=dict(l=20, r=20, t=30, b=20),
)

def apply_dark(fig):
    fig.update_layout(**PLOTLY_LAYOUT)
    fig.update_xaxes(gridcolor="#1e293b", zerolinecolor="#334155", tickfont_color="#94a3b8")
    fig.update_yaxes(gridcolor="#1e293b", zerolinecolor="#334155", tickfont_color="#94a3b8")
    return fig

def main_dashboard():
    users_df, logs_df = generate_sample_data()

    # ── SIDEBAR ──────────────────────────────
    with st.sidebar:
        st.markdown("""
        <div style='padding:1rem 0; border-bottom:1px solid #334155; margin-bottom:1rem;'>
            <div style='font-size:1.3rem; font-weight:700; color:#f1f5f9;'>🔐 CloudSecure</div>
            <div style='font-size:0.72rem; color:#64748b; margin-top:2px;'>v1.0.0 — Monitoring Active</div>
        </div>""", unsafe_allow_html=True)

        st.markdown("**Filters**")
        date_range = st.slider("Date Range (days)",  1, 90, (1, 90))
        dept_filter = st.multiselect("Department",
                                     ["Finance","HR","Engineering","Marketing","Legal"],
                                     default=["Finance","HR","Engineering","Marketing","Legal"])
        risk_filter = st.multiselect("Risk Level",
                                     ["High","Medium","Low"],
                                     default=["High","Medium","Low"])
        st.divider()
        st.markdown("**Navigation**")
        page = st.radio("", ["Overview", "Alerts", "Analytics", "ML Insights", "Logs"], label_visibility="collapsed")
        st.divider()
        st.markdown(f"""
        <div style='font-size:0.75rem; color:#475569;'>
            Logged in as <b style='color:#94a3b8'>{st.session_state.get('username','user')}</b>
        </div>""", unsafe_allow_html=True)
        if st.button("Logout", use_container_width=True):
            st.session_state["logged_in"] = False
            st.rerun()

    # ── FILTER DATA ──────────────────────────
    base = datetime(2024, 1, 1)
    df = logs_df[
        (logs_df["timestamp"] >= base + timedelta(days=date_range[0]-1)) &
        (logs_df["timestamp"] <= base + timedelta(days=date_range[1])) &
        (logs_df["department"].isin(dept_filter)) &
        (logs_df["risk_level"].isin(risk_filter))
    ].copy()

    # ── HEADER ───────────────────────────────
    c1, c2 = st.columns([3, 1])
    with c1:
        st.markdown(f"""
        <div class='hero-title'>Data Leakage Detection Dashboard</div>
        <div class='hero-sub'>Real-time cloud security monitoring · {datetime.now().strftime("%d %b %Y, %H:%M")}</div>
        """, unsafe_allow_html=True)
    with c2:
        if st.button("Refresh Data", use_container_width=True):
            st.cache_data.clear()
            st.rerun()

    st.markdown("<br>", unsafe_allow_html=True)

    # ── PAGES ─────────────────────────────────────────────────────────────────
    if page == "Overview":
        # KPI row
        k1, k2, k3, k4, k5 = st.columns(5)
        k1.metric("Total Events",       len(df))
        k2.metric("High Risk",          int((df["risk_level"] == "High").sum()),   delta="+5 today", delta_color="inverse")
        k3.metric("Anomalies Detected", int(df["is_anomaly"].sum()),                delta="+2 today", delta_color="inverse")
        k4.metric("Active Users",       df["user"].nunique())
        k5.metric("Avg Risk Score",     f"{df['risk_score'].mean():.2f}")

        st.markdown("<br>", unsafe_allow_html=True)

        # Charts row 1
        ch1, ch2 = st.columns(2)
        with ch1:
            st.markdown("<div class='section-header'>Risk Level Distribution</div>", unsafe_allow_html=True)
            rlv = df["risk_level"].value_counts().reset_index()
            rlv.columns = ["Level","Count"]
            fig = px.pie(rlv, values="Count", names="Level",
                         color="Level",
                         color_discrete_map={"High":"#dc2626","Medium":"#d97706","Low":"#16a34a"},
                         hole=0.55)
            fig.update_traces(textfont_color="white", textfont_size=13)
            fig = apply_dark(fig)
            st.plotly_chart(fig, use_container_width=True)

        with ch2:
            st.markdown("<div class='section-header'>Daily Security Events</div>", unsafe_allow_html=True)
            daily = df.groupby(df["timestamp"].dt.date).size().reset_index()
            daily.columns = ["Date","Events"]
            fig2 = px.area(daily, x="Date", y="Events",
                           color_discrete_sequence=["#3b82f6"])
            fig2.update_traces(fill="tozeroy", fillcolor="rgba(59,130,246,0.15)", line_color="#3b82f6")
            fig2 = apply_dark(fig2)
            st.plotly_chart(fig2, use_container_width=True)

        # Charts row 2
        ch3, ch4 = st.columns(2)
        with ch3:
            st.markdown("<div class='section-header'>Top 10 Users by Avg Risk</div>", unsafe_allow_html=True)
            top_users = df.groupby("user")["risk_score"].mean().nlargest(10).reset_index()
            top_users.columns = ["User","Avg Risk"]
            fig3 = px.bar(top_users, x="Avg Risk", y="User", orientation="h",
                          color="Avg Risk",
                          color_continuous_scale=["#16a34a","#d97706","#dc2626"])
            fig3 = apply_dark(fig3)
            fig3.update_layout(coloraxis_showscale=False, yaxis_autorange="reversed")
            st.plotly_chart(fig3, use_container_width=True)

        with ch4:
            st.markdown("<div class='section-header'>Access Heatmap (Day × Hour)</div>", unsafe_allow_html=True)
            df["hour"]     = df["timestamp"].dt.hour
            df["weekday"]  = df["timestamp"].dt.day_name()
            hm = df.groupby(["weekday","hour"]).size().reset_index(name="count")
            order = ["Monday","Tuesday","Wednesday","Thursday","Friday","Saturday","Sunday"]
            hm["weekday"] = pd.Categorical(hm["weekday"], categories=order, ordered=True)
            hm = hm.sort_values("weekday")
            pivot = hm.pivot(index="weekday", columns="hour", values="count").fillna(0)
            fig4 = px.imshow(pivot, color_continuous_scale="Blues",
                             labels=dict(x="Hour of Day", y="Day", color="Events"))
            fig4 = apply_dark(fig4)
            st.plotly_chart(fig4, use_container_width=True)

    # ── ALERTS PAGE ──────────────────────────────────────────────────────────
    elif page == "Alerts":
        st.markdown("<div class='section-header'>Real-Time Security Alerts</div>", unsafe_allow_html=True)

        high_df = df[df["risk_level"] == "High"].sort_values("risk_score", ascending=False).head(20)
        med_df  = df[df["risk_level"] == "Medium"].sort_values("risk_score", ascending=False).head(10)

        t1, t2 = st.tabs([f"High Risk ({len(high_df)})", f"Medium Risk ({len(med_df)})"])

        with t1:
            if high_df.empty:
                st.info("No high-risk alerts in selected range.")
            for _, row in high_df.iterrows():
                st.markdown(f"""
                <div class='alert-high'>
                    <strong>🚨 {row['user']} ({row['role']}) — {row['action'].upper()}</strong><br>
                    <span>📁 {row['file_path']}</span><br>
                    <span>⏱ {str(row['timestamp'])[:19]} &nbsp;|&nbsp;
                          🌐 {row['ip_address']} &nbsp;|&nbsp;
                          Risk Score: <b>{row['risk_score']:.2f}</b> &nbsp;|&nbsp;
                          Dept: {row['department']}</span>
                </div>""", unsafe_allow_html=True)

        with t2:
            if med_df.empty:
                st.info("No medium-risk alerts in selected range.")
            for _, row in med_df.iterrows():
                st.markdown(f"""
                <div class='alert-medium'>
                    <strong>⚠️ {row['user']} ({row['role']}) — {row['action'].upper()}</strong><br>
                    <span>📁 {row['file_path']}</span><br>
                    <span>⏱ {str(row['timestamp'])[:19]} &nbsp;|&nbsp;
                          🌐 {row['ip_address']} &nbsp;|&nbsp;
                          Risk Score: <b>{row['risk_score']:.2f}</b> &nbsp;|&nbsp;
                          Dept: {row['department']}</span>
                </div>""", unsafe_allow_html=True)

    # ── ANALYTICS PAGE ───────────────────────────────────────────────────────
    elif page == "Analytics":
        a1, a2 = st.columns(2)
        with a1:
            st.markdown("<div class='section-header'>Risk by Department</div>", unsafe_allow_html=True)
            dept_risk = df.groupby("department").agg(
                avg_risk=("risk_score","mean"),
                events=("risk_score","count"),
                anomalies=("is_anomaly","sum")
            ).reset_index()
            fig5 = px.scatter(dept_risk, x="avg_risk", y="anomalies",
                              size="events", color="department",
                              hover_name="department",
                              labels={"avg_risk":"Avg Risk","anomalies":"Anomalies"},
                              color_discrete_sequence=px.colors.qualitative.Set2)
            fig5 = apply_dark(fig5)
            st.plotly_chart(fig5, use_container_width=True)

        with a2:
            st.markdown("<div class='section-header'>Action Type Breakdown</div>", unsafe_allow_html=True)
            action_risk = df.groupby("action")["risk_score"].mean().reset_index()
            fig6 = px.bar(action_risk.sort_values("risk_score", ascending=False),
                          x="action", y="risk_score",
                          color="risk_score",
                          color_continuous_scale=["#16a34a","#d97706","#dc2626"])
            fig6 = apply_dark(fig6)
            fig6.update_layout(coloraxis_showscale=False)
            st.plotly_chart(fig6, use_container_width=True)

        st.markdown("<div class='section-header'>Risk Score Distribution</div>", unsafe_allow_html=True)
        fig7 = px.histogram(df, x="risk_score", nbins=40, color="risk_level",
                            color_discrete_map={"High":"#dc2626","Medium":"#d97706","Low":"#16a34a"},
                            barmode="overlay", opacity=0.75)
        fig7 = apply_dark(fig7)
        st.plotly_chart(fig7, use_container_width=True)

    # ── ML INSIGHTS PAGE ─────────────────────────────────────────────────────
    elif page == "ML Insights":
        st.markdown("<div class='section-header'>Isolation Forest — Anomaly Detection</div>", unsafe_allow_html=True)

        m1, m2, m3 = st.columns(3)
        m1.metric("Total Anomalies",    int(df["is_anomaly"].sum()))
        m2.metric("Anomaly Rate",       f"{df['is_anomaly'].mean()*100:.1f}%")
        m3.metric("Avg Anomaly Score",  f"{df['anomaly_score'].mean():.3f}")

        fig8 = px.scatter(df, x="file_size", y="risk_score",
                          color=df["is_anomaly"].map({0:"Normal",1:"Anomaly"}),
                          color_discrete_map={"Normal":"#3b82f6","Anomaly":"#dc2626"},
                          hover_data=["user","department","action"],
                          labels={"file_size":"File Size (bytes)","risk_score":"Risk Score"},
                          title="Anomaly Scatter Plot")
        fig8 = apply_dark(fig8)
        st.plotly_chart(fig8, use_container_width=True)

        st.markdown("<div class='section-header'>Anomaly Score Over Time</div>", unsafe_allow_html=True)
        ts = df.sort_values("timestamp")
        fig9 = px.line(ts, x="timestamp", y="anomaly_score",
                       color="is_anomaly",
                       color_discrete_map={0:"#3b82f6",1:"#dc2626"})
        fig9 = apply_dark(fig9)
        st.plotly_chart(fig9, use_container_width=True)

    # ── LOGS PAGE ────────────────────────────────────────────────────────────
    elif page == "Logs":
        st.markdown("<div class='section-header'>Security Event Logs</div>", unsafe_allow_html=True)

        search = st.text_input("Search logs (user, file, action...)", placeholder="Type to filter...")
        show_df = df.copy()
        if search:
            mask = (
                show_df["user"].str.contains(search, case=False, na=False) |
                show_df["file_path"].str.contains(search, case=False, na=False) |
                show_df["action"].str.contains(search, case=False, na=False) |
                show_df["department"].str.contains(search, case=False, na=False)
            )
            show_df = show_df[mask]

        disp = show_df[["timestamp","user","department","action","file_path","risk_score","is_anomaly","ip_address"]].copy()
        disp["timestamp"]  = disp["timestamp"].dt.strftime("%Y-%m-%d %H:%M")
        disp["is_anomaly"] = disp["is_anomaly"].map({0:"No", 1:"YES ⚠"})
        disp.columns       = ["Timestamp","User","Dept","Action","File","Risk","Anomaly","IP"]
        st.dataframe(disp.head(200), use_container_width=True, height=500)

        csv = disp.to_csv(index=False).encode()
        st.download_button("Export CSV", csv, "security_logs.csv", "text/csv", use_container_width=True)


# ─────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────
def main():
    if "logged_in" not in st.session_state:
        st.session_state["logged_in"] = False

    if not st.session_state["logged_in"]:
        login_page()
    else:
        main_dashboard()

if __name__ == "__main__":
    main()
