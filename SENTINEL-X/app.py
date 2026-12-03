import streamlit as st
from core.analyzers import analyze_url, analyze_email, analyze_file
from core.reports import make_report
from datetime import datetime
import pandas as pd

st.set_page_config(page_title="SENTINEL X", page_icon="🛡️", layout="wide")
st.markdown("""
<style>
.stApp {background:#080d18;color:#e8f1ff}
[data-testid="stSidebar"] {background:#0d1627}
h1,h2,h3 {color:#00e5ff}
div[data-testid="stMetric"] {background:#101d30;padding:14px;border:1px solid #183b54;border-radius:12px}
.small-muted {color:#91a7c2;font-size:12px}
</style>
""", unsafe_allow_html=True)

if "history" not in st.session_state:
    st.session_state.history = []

st.sidebar.title("🛡️ SENTINEL X")
st.sidebar.caption("Digital Threat Intelligence Workbench")
page = st.sidebar.radio("WORKSPACE", ["Overview", "URL Scanner", "Email Analyzer", "File Inspector", "Investigation History"])
st.sidebar.markdown("---")
st.sidebar.markdown("**Developed by Deepak Kumar**")
st.sidebar.markdown('<p class="small-muted">Local analysis workspace · v1.0.0</p>', unsafe_allow_html=True)

def record(kind, target, result):
    st.session_state.history.insert(0, {
        "Time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "Type": kind, "Target": target[:100],
        "Risk": result["risk"], "Score": result["score"],
        "Summary": result["summary"]
    })

st.title("SENTINEL X")
st.caption("See the Threat Before It Strikes.  |  Digital Threat Intelligence Workbench")

if page == "Overview":
    st.subheader("Command Overview")
    h = st.session_state.history
    c1,c2,c3 = st.columns(3)
    c1.metric("Investigations", len(h))
    c2.metric("High / Critical", sum(x["Risk"] in ("HIGH","CRITICAL") for x in h))
    c3.metric("Latest Activity", h[0]["Time"].split(" ")[1] if h else "—")
    st.markdown("### Quick access")
    st.write("Use the scanners to inspect a URL, review suspicious email text, or calculate file fingerprints.")
    st.info("This version performs local heuristic analysis. It does not execute files or guarantee that a target is safe.")
    if h:
        st.dataframe(pd.DataFrame(h).head(8), use_container_width=True, hide_index=True)
    else:
        st.success("Workspace ready. No investigations have been run yet.")

elif page == "URL Scanner":
    st.subheader("URL Threat Scanner")
    url = st.text_input("Enter a URL", placeholder="https://example.com/login")
    if st.button("Analyze URL", type="primary"):
        result = analyze_url(url)
        record("URL", url, result)
        st.session_state.last_result = result
        st.session_state.last_target = url
        st.session_state.last_kind = "URL"
    if st.session_state.get("last_kind") == "URL":
        r = st.session_state.last_result
        st.metric("Risk assessment", r["risk"], f"Risk score: {r['score']}/100")
        st.write(r["summary"])
        for item in r["findings"]: st.write("•", item)
        st.download_button("Download investigation report", make_report("URL", st.session_state.last_target, r), "sentinel_url_report.txt")

elif page == "Email Analyzer":
    st.subheader("Email Phishing Analyzer")
    sender = st.text_input("Sender address (optional)")
    subject = st.text_input("Email subject (optional)")
    body = st.text_area("Paste email content", height=220, placeholder="Paste the message here...")
    if st.button("Analyze Email", type="primary"):
        target = f"From: {sender}\nSubject: {subject}\n\n{body}"
        result = analyze_email(target)
        record("EMAIL", subject or sender or "Email content", result)
        st.session_state.last_result, st.session_state.last_target, st.session_state.last_kind = result, target, "EMAIL"
    if st.session_state.get("last_kind") == "EMAIL":
        r = st.session_state.last_result
        st.metric("Risk assessment", r["risk"], f"Risk score: {r['score']}/100")
        st.write(r["summary"])
        for item in r["findings"]: st.write("•", item)
        st.download_button("Download investigation report", make_report("EMAIL", st.session_state.last_target, r), "sentinel_email_report.txt")

elif page == "File Inspector":
    st.subheader("File Fingerprint Inspector")
    uploaded = st.file_uploader("Choose a file (file is read, not executed)")
    if uploaded and st.button("Inspect File", type="primary"):
        result = analyze_file(uploaded.getvalue(), uploaded.name)
        record("FILE", uploaded.name, result)
        st.session_state.last_result, st.session_state.last_target, st.session_state.last_kind = result, uploaded.name, "FILE"
    if st.session_state.get("last_kind") == "FILE":
        r = st.session_state.last_result
        st.metric("Risk assessment", r["risk"], f"Risk score: {r['score']}/100")
        st.write(r["summary"])
        for item in r["findings"]: st.write("•", item)
        st.download_button("Download inspection report", make_report("FILE", st.session_state.last_target, r), "sentinel_file_report.txt")

elif page == "Investigation History":
    st.subheader("Investigation History")
    if st.session_state.history:
        df = pd.DataFrame(st.session_state.history)
        st.dataframe(df, use_container_width=True, hide_index=True)
        st.download_button("Export history CSV", df.to_csv(index=False).encode("utf-8"), "sentinel_history.csv", "text/csv")
        if st.button("Clear session history"):
            st.session_state.history = []
            st.rerun()
    else:
        st.info("No investigations in this session.")
