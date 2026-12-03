import streamlit as st
from detector import parse_log, detect

st.set_page_config(page_title="Failed Login Detector", layout="wide")
st.title("Failed Login Detector")
st.write("Upload an SSH authentication log to find suspicious login activity.")

threshold = st.sidebar.slider("Failures needed for an alert", 3, 20, 5)
minutes = st.sidebar.slider("Time window (minutes)", 1, 60, 5)
user_limit = st.sidebar.slider("Usernames needed for an alert", 2, 20, 4)

file = st.file_uploader("Log file", type=["log", "txt"])
use_sample = st.checkbox("Use the sample log (made-up data)")

if file:
    text = file.getvalue().decode("utf-8", errors="ignore")
elif use_sample:
    with open("sample_auth.log") as f:
        text = f.read()
else:
    st.stop()

df = parse_log(text)
if df.empty:
    st.warning("No SSH login lines were found in this file.")
    st.stop()

alerts = detect(df, threshold, minutes, user_limit)
failed = df[df.status == "Failed"]

a, b, c = st.columns(3)
a.metric("Login events", len(df))
b.metric("Failed logins", len(failed))
c.metric("Alerts", len(alerts))

st.subheader("Alerts")
if alerts.empty:
    st.success("No alerts with the current settings.")
else:
    st.dataframe(alerts, hide_index=True)
    st.download_button("Download report (CSV)", alerts.to_csv(index=False),
                       "alerts.csv", "text/csv")

st.subheader("Top IPs by failed logins")
if not failed.empty:
    st.bar_chart(failed.ip.value_counts().head(10))
