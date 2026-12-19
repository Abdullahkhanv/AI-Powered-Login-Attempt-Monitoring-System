
import os
import io
import random
from datetime import datetime, timedelta

import streamlit as st
import pandas as pd
import plotly.express as px
from groq import Groq


# =========================================================
# 1. PAGE CONFIGURATION
# =========================================================

st.set_page_config(
    page_title="Login Security Monitor",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# =========================================================
# 2. CUSTOM CSS - MODERN CYBERSECURITY UI
# =========================================================

st.markdown("""
<style>
    .stApp {
        background-color: #101116;
        color: #F1F1F1;
    }

    [data-testid="stSidebar"] {
        background-color: #191A22;
    }

    .main-title {
        font-size: 34px;
        font-weight: 800;
        color: #F5F5F5;
        margin-bottom: 5px;
    }

    .subtitle {
        color: #A5A5B0;
        font-size: 15px;
        margin-bottom: 25px;
    }

    .metric-card {
        background: #1C1D27;
        padding: 20px;
        border-radius: 14px;
        border: 1px solid #30313D;
        margin-bottom: 10px;
    }

    .metric-label {
        color: #A5A5B0;
        font-size: 14px;
    }

    .metric-value {
        color: #FFFFFF;
        font-size: 30px;
        font-weight: bold;
        margin-top: 5px;
    }

    .section-title {
        color: #F1F1F1;
        font-size: 21px;
        font-weight: 700;
        margin-top: 15px;
    }

    div.stButton > button {
        background-color: #E63946;
        color: white;
        border: none;
        border-radius: 8px;
        font-weight: 600;
        padding: 9px 18px;
    }

    div.stButton > button:hover {
        background-color: #C92A38;
        color: white;
    }

    .alert-box {
        background-color: #351D24;
        border-left: 4px solid #E63946;
        padding: 14px;
        border-radius: 8px;
        margin-bottom: 10px;
    }

    .safe-box {
        background-color: #173329;
        border-left: 4px solid #2ECC71;
        padding: 14px;
        border-radius: 8px;
        margin-bottom: 10px;
    }

    h1, h2, h3 {
        color: #F5F5F5 !important;
    }
</style>
""", unsafe_allow_html=True)


# =========================================================
# 3. GROQ API CONFIGURATION
# =========================================================

# Recommended: Add GROQ_API_KEY to Streamlit Secrets.
# For local development, you can also set it as an
# environment variable.
#
# Never publish your real API key on a public GitHub repo.

GROQ_API_KEY = (
    st.secrets.get("GROQ_API_KEY", "")
    if hasattr(st, "secrets")
    else ""
)

GROQ_API_KEY = GROQ_API_KEY or os.getenv("GROQ_API_KEY", "")


def get_groq_client():
    """Create Groq client only when an API key is available."""

    if not GROQ_API_KEY:
        return None

    return Groq(api_key=GROQ_API_KEY)


# =========================================================
# 4. GENERATE SAMPLE LOGIN DATA
# =========================================================

def generate_sample_data():

    random.seed(42)

    usernames = [
        "abdullah",
        "student01",
        "student02",
        "admin",
        "ali",
        "hassan",
        "sara",
        "student03"
    ]

    normal_ips = [
        "192.168.1.10",
        "192.168.1.15",
        "192.168.1.20",
        "10.0.0.5",
        "10.0.0.8"
    ]

    suspicious_ip = "185.45.22.91"

    records = []

    now = datetime.now()

    # Generate ordinary login attempts
    for i in range(70):

        username = random.choice(usernames)
        ip_address = random.choice(normal_ips)

        status = random.choices(
            ["Success", "Failed"],
            weights=[75, 25]
        )[0]

        timestamp = now - timedelta(
            minutes=random.randint(1, 10000)
        )

        records.append({
            "username": username,
            "ip_address": ip_address,
            "timestamp": timestamp,
            "status": status
        })

    # Generate repeated failed attempts from one IP
    for i in range(8):

        records.append({
            "username": "admin",
            "ip_address": suspicious_ip,
            "timestamp": now - timedelta(minutes=30-i*2),
            "status": "Failed"
        })

    df = pd.DataFrame(records)

    return df.sort_values(
        "timestamp",
        ascending=False
    ).reset_index(drop=True)


# =========================================================
# 5. CSV DATA VALIDATION
# =========================================================

def validate_csv(uploaded_file):

    try:

        df = pd.read_csv(uploaded_file)

        required_columns = [
            "username",
            "ip_address",
            "timestamp",
            "status"
        ]

        # Check required columns
        missing = [
            col for col in required_columns
            if col not in df.columns
        ]

        if missing:
            return None, (
                "Missing columns: " + ", ".join(missing)
            )

        df = df[required_columns].copy()

        # Remove incomplete records
        df = df.dropna(
            subset=required_columns
        )

        # Convert timestamp
        df["timestamp"] = pd.to_datetime(
            df["timestamp"],
            errors="coerce"
        )

        df = df.dropna(subset=["timestamp"])

        # Normalize status
        status_mapping = {
            "success": "Success",
            "successful": "Success",
            "failed": "Failed",
            "failure": "Failed"
        }

        df["status"] = (
            df["status"]
            .astype(str)
            .str.strip()
            .str.lower()
            .map(status_mapping)
        )

        df = df.dropna(subset=["status"])

        df["username"] = (
            df["username"].astype(str).str.strip()
        )

        df["ip_address"] = (
            df["ip_address"].astype(str).str.strip()
        )

        df = df[
            (df["username"] != "") &
            (df["ip_address"] != "")
        ]

        if df.empty:
            return None, "No valid login records found."

        return df.sort_values(
            "timestamp",
            ascending=False
        ).reset_index(drop=True), None

    except Exception as e:

        return None, f"Unable to read CSV file: {e}"


# =========================================================
# 6. DETECT SUSPICIOUS LOGIN ATTEMPTS
# =========================================================

def detect_suspicious_activity(df, threshold=5):

    failed_records = df[
        df["status"] == "Failed"
    ].copy()

    if failed_records.empty:
        return pd.DataFrame()

    # Count failed attempts per IP
    suspicious = (
        failed_records
        .groupby("ip_address")
        .agg(
            failed_attempts=("status", "count"),
            affected_users=("username", "nunique"),
            last_attempt=("timestamp", "max")
        )
        .reset_index()
    )

    suspicious = suspicious[
        suspicious["failed_attempts"] >= threshold
    ]

    suspicious["risk_level"] = suspicious[
        "failed_attempts"
    ].apply(
        lambda x: "High" if x >= threshold * 2 else "Medium"
    )

    return suspicious.sort_values(
        "failed_attempts",
        ascending=False
    ).reset_index(drop=True)


# =========================================================
# 7. AI SECURITY ANALYSIS
# =========================================================

def analyze_with_ai(df, suspicious_df, question):

    client = get_groq_client()

    if client is None:
        return (
            "Groq API key is missing. "
            "Please configure GROQ_API_KEY in Streamlit Secrets."
        )

    total = len(df)

    successful = int(
        (df["status"] == "Success").sum()
    )

    failed = int(
        (df["status"] == "Failed").sum()
    )

    suspicious_count = len(suspicious_df)

    # Send aggregated information instead of raw records
    stats = {
        "total_login_attempts": total,
        "successful_attempts": successful,
        "failed_attempts": failed,
        "suspicious_ip_count": suspicious_count,
        "suspicious_ip_details": (
            suspicious_df.to_dict(orient="records")
            if not suspicious_df.empty
            else []
        )
    }

    prompt = f"""
You are an educational cybersecurity analyst.

Analyze the following login monitoring statistics.

LOGIN STATISTICS:
{stats}

STUDENT QUESTION:
{question}

Please provide:

1. A clear security analysis.
2. Possible suspicious behavior.
3. Potential security risks.
4. Practical security recommendations.
5. A beginner-friendly explanation.

Important:
- Do not claim that an IP address is malicious without evidence.
- Explain that repeated failures are indicators, not proof of an attack.
- Do not invent information.
- Keep the response organized and understandable.
"""

    try:

        # Groq LLM integration
        chat_completion = client.chat.completions.create(
            messages=[
                {
                    "role": "user",
                    "content": prompt
                }
            ],
            model="llama-3.3-70b-versatile",
            temperature=0.3,
            max_tokens=1500
        )

        return chat_completion.choices[0].message.content

    except Exception as e:

        return (
            "AI analysis could not be completed.\n\n"
            f"Error: {str(e)}\n\n"
            "Please check your API key, internet connection, "
            "model availability, and Groq account limits."
        )


# =========================================================
# 8. SIDEBAR NAVIGATION
# =========================================================

st.sidebar.markdown(
    "# 🛡️ LOGIN MONITOR"
)

st.sidebar.caption(
    "AI-Powered Cybersecurity Dashboard"
)

st.sidebar.divider()

page = st.sidebar.radio(
    "NAVIGATION",
    [
        "Dashboard",
        "Login Activity",
        "Suspicious Activities",
        "AI Security Assistant",
        "Security Reports"
    ]
)

st.sidebar.divider()

st.sidebar.markdown(
    "### ⚙️ Monitoring Settings"
)

threshold = st.sidebar.slider(
    "Failed attempt threshold",
    min_value=3,
    max_value=20,
    value=5
)

st.sidebar.caption(
    "An alert is generated when an IP "
    "reaches the selected failed-attempt threshold."
)

st.sidebar.divider()

st.sidebar.caption(
    "Developed with Python + Streamlit + Groq AI"
)


# =========================================================
# 9. DATA SOURCE
# =========================================================

st.sidebar.markdown("### 📂 Data Source")

data_source = st.sidebar.radio(
    "Select login data",
    [
        "Sample Data",
        "Upload CSV"
    ]
)

if data_source == "Sample Data":

    if (
        "sample_data" not in st.session_state
        or st.session_state.get("reset_sample", False)
    ):

        st.session_state.sample_data = generate_sample_data()
        st.session_state.reset_sample = False

    df = st.session_state.sample_data.copy()

else:

    uploaded_file = st.sidebar.file_uploader(
        "Upload login CSV",
        type=["csv"]
    )

    if uploaded_file is None:

        st.title("🛡️ Login Attempt Monitoring System")

        st.info(
            "Upload a CSV file to start monitoring login activity."
        )

        st.code(
            "username,ip_address,timestamp,status\n"
            "student01,192.168.1.10,2026-12-19 10:00:00,Success\n"
            "student02,185.45.22.91,2026-12-19 10:05:00,Failed"
        )

        st.stop()

    df, error = validate_csv(uploaded_file)

    if error:

        st.error(error)
        st.stop()


# =========================================================
# 10. CALCULATE DASHBOARD STATISTICS
# =========================================================

total_attempts = len(df)

successful_attempts = int(
    (df["status"] == "Success").sum()
)

failed_attempts = int(
    (df["status"] == "Failed").sum()
)

success_rate = (
    successful_attempts / total_attempts * 100
    if total_attempts > 0 else 0
)

suspicious_df = detect_suspicious_activity(
    df,
    threshold
)

suspicious_count = len(suspicious_df)


# =========================================================
# 11. DASHBOARD HEADER
# =========================================================

st.markdown(
    '<div class="main-title">🛡️ Login Attempt Monitoring System</div>',
    unsafe_allow_html=True
)

st.markdown(
    '<div class="subtitle">'
    'Monitor login activities • Detect suspicious behavior • '
    'Analyze security with AI'
    '</div>',
    unsafe_allow_html=True
)


# =========================================================
# 12. DASHBOARD PAGE
# =========================================================

if page == "Dashboard":

    st.markdown("## 📊 Security Overview")

    col1, col2, col3, col4 = st.columns(4)

    metrics = [
        (col1, "Total Attempts", total_attempts),
        (col2, "Successful", successful_attempts),
        (col3, "Failed", failed_attempts),
        (col4, "Suspicious IPs", suspicious_count)
    ]

    for col, label, value in metrics:

        with col:

            st.markdown(
                f"""
                <div class="metric-card">
                    <div class="metric-label">{label}</div>
                    <div class="metric-value">{value}</div>
                </div>
                """,
                unsafe_allow_html=True
            )

    st.markdown("### 📈 Login Statistics")

    chart_col1, chart_col2 = st.columns(2)

    with chart_col1:

        status_counts = (
            df["status"]
            .value_counts()
            .rename_axis("Status")
            .reset_index(name="Count")
        )

        fig = px.pie(
            status_counts,
            names="Status",
            values="Count",
            hole=0.55,
            title="Login Success vs Failure"
        )

        fig.update_layout(
            template="plotly_dark",
            paper_bgcolor="#1C1D27",
            plot_bgcolor="#1C1D27",
            font_color="white"
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

    with chart_col2:

        daily = df.copy()

        daily["Date"] = (
            daily["timestamp"].dt.date
        )

        daily_counts = (
            daily.groupby(
                ["Date", "status"]
            )
            .size()
            .reset_index(name="Attempts")
        )

        fig2 = px.bar(
            daily_counts,
            x="Date",
            y="Attempts",
            color="status",
            barmode="group",
            title="Daily Login Activity"
        )

        fig2.update_layout(
            template="plotly_dark",
            paper_bgcolor="#1C1D27",
            plot_bgcolor="#1C1D27",
            font_color="white"
        )

        st.plotly_chart(
            fig2,
            use_container_width=True
        )

    st.markdown("### 🚨 Security Status")

    if suspicious_count > 0:

        st.warning(
            f"{suspicious_count} IP address(es) reached "
            f"the {threshold}-failure alert threshold."
        )

    else:

        st.success(
            "No IP addresses have reached the configured alert threshold."
        )

    st.markdown("### 🕒 Recent Login Attempts")

    st.dataframe(
        df.head(10),
        use_container_width=True,
        hide_index=True
    )


# =========================================================
# 13. LOGIN ACTIVITY PAGE
# =========================================================

elif page == "Login Activity":

    st.markdown("## 📋 Login Activity Records")

    col1, col2 = st.columns(2)

    with col1:

        status_filter = st.selectbox(
            "Filter by login status",
            [
                "All",
                "Success",
                "Failed"
            ]
        )

    with col2:

        search_username = st.text_input(
            "Search username"
        )

    filtered_df = df.copy()

    if status_filter != "All":

        filtered_df = filtered_df[
            filtered_df["status"] == status_filter
        ]

    if search_username:

        filtered_df = filtered_df[
            filtered_df["username"]
            .str.contains(
                search_username,
                case=False,
                na=False
            )
        ]

    st.dataframe(
        filtered_df,
        use_container_width=True,
        hide_index=True
    )

    st.caption(
        f"Displaying {len(filtered_df)} records."
    )


# =========================================================
# 14. SUSPICIOUS ACTIVITIES PAGE
# =========================================================

elif page == "Suspicious Activities":

    st.markdown("## 🚨 Suspicious Login Activities")

    st.write(
        "This section identifies IP addresses with repeated "
        "failed login attempts."
    )

    if suspicious_df.empty:

        st.success(
            "No suspicious IP addresses detected "
            "under the current threshold."
        )

    else:

        st.warning(
            f"{suspicious_count} suspicious IP address(es) detected."
        )

        st.dataframe(
            suspicious_df,
            use_container_width=True,
            hide_index=True
        )

        st.markdown("### 🔍 Security Alerts")

        for _, row in suspicious_df.iterrows():

            st.markdown(
                f"""
                <div class="alert-box">
                    <b>⚠️ Suspicious IP:</b> {row['ip_address']}<br>
                    <b>Failed Attempts:</b> {row['failed_attempts']}<br>
                    <b>Affected Users:</b> {row['affected_users']}<br>
                    <b>Risk Indicator:</b> {row['risk_level']}<br>
                </div>
                """,
                unsafe_allow_html=True
            )

        st.info(
            "These are rule-based alerts, not proof of unauthorized access."
        )


# =========================================================
# 15. AI SECURITY ASSISTANT PAGE
# =========================================================

elif page == "AI Security Assistant":

    st.markdown("## 🤖 AI Security Assistant")

    st.write(
        "Ask the AI assistant to analyze login statistics "
        "and explain cybersecurity risks."
    )

    if not GROQ_API_KEY:

        st.warning(
            "Groq API key is not configured. "
            "AI analysis will be unavailable until you add it."
        )

    st.markdown("### 📊 Current Monitoring Summary")

    col1, col2, col3 = st.columns(3)

    col1.metric("Total Attempts", total_attempts)
    col2.metric("Failed Attempts", failed_attempts)
    col3.metric("Suspicious IPs", suspicious_count)

    st.markdown("### 💬 Ask Your Security Question")

    question = st.text_area(
        "Enter your question",
        placeholder=(
            "Example: Analyze the failed login attempts "
            "and explain possible security risks."
        ),
        height=120
    )

    if st.button("🚀 Generate AI Analysis"):

        if not question.strip():

            st.warning("Please enter a question first.")

        elif not GROQ_API_KEY:

            st.error(
                "Please configure your Groq API key first."
            )

        else:

            with st.spinner(
                "AI is analyzing login security data..."
            ):

                answer = analyze_with_ai(
                    df,
                    suspicious_df,
                    question
                )

            st.markdown("### 🧠 AI Security Report")

            st.markdown(answer)


# =========================================================
# 16. SECURITY REPORTS PAGE
# =========================================================

elif page == "Security Reports":

    st.markdown("## 📑 Security Reports")

    st.markdown("### 📊 Report Summary")

    report_data = {
        "Metric": [
            "Total Login Attempts",
            "Successful Attempts",
            "Failed Attempts",
            "Success Rate (%)",
            "Suspicious IP Addresses"
        ],

        "Value": [
            total_attempts,
            successful_attempts,
            failed_attempts,
            round(success_rate, 2),
            suspicious_count
        ]
    }

    report_df = pd.DataFrame(report_data)

    st.dataframe(
        report_df,
        use_container_width=True,
        hide_index=True
    )

    st.markdown("### 📥 Download Reports")

    # Convert login records to CSV
    csv_data = df.to_csv(
        index=False
    ).encode("utf-8")

    st.download_button(
        label="⬇️ Download Login Activity CSV",
        data=csv_data,
        file_name="login_activity_report.csv",
        mime="text/csv"
    )

    # Convert suspicious records to CSV
    suspicious_csv = suspicious_df.to_csv(
        index=False
    ).encode("utf-8")

    st.download_button(
        label="⬇️ Download Suspicious Activity CSV",
        data=suspicious_csv,
        file_name="suspicious_activity_report.csv",
        mime="text/csv"
    )

    st.markdown("### 🛡️ Security Recommendations")

    st.markdown("""
    1. Use strong and unique passwords.
    2. Enable multi-factor authentication.
    3. Monitor repeated failed login attempts.
    4. Review suspicious IP addresses.
    5. Avoid sharing login credentials.
    6. Regularly review login activity reports.
    """)


# =========================================================
# 17. APPLICATION FOOTER
# =========================================================

st.divider()

st.caption(
    "🛡️ Login Attempt Monitoring System | "
    "Educational Cybersecurity Project | "
    "Python + Streamlit + Groq AI"
)
