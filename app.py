import streamlit as st
import base64
import dkim
import re
import ssl
from backend import (
    authenticate_gmail, get_email_list, get_email_raw,
    extract_urls, analyze_content, analyze_urls,
    check_dmarc, rule_based_check, classify_email
)

st.set_page_config(page_title="Fraud Email Detector", page_icon="🛡️", layout="wide")


def extract_domain(from_email):
    match = re.search(r"@([^\s>]+)", from_email or "")
    return match.group(1).lower() if match else "unknown"


trusted_domains = {"example.com", "trusted.org", "yourcompany.com"}

# --- Sidebar Controls ---
with st.sidebar:
    st.header("⚙️ Settings")
    max_results = st.slider("Emails to load", 10, 100, 50, step=10)
    refresh = st.button("🔄 Refresh Inbox")

# --- Fetch Emails (fresh Gmail client per call to prevent SSL reuse errors) ---
if "emails" not in st.session_state or st.session_state.get("limit") != max_results or refresh:
    with st.spinner("Fetching recent emails..."):
        try:
            service = authenticate_gmail()
            st.session_state.emails = get_email_list(service, max_results=max_results)
        except ssl.SSLError:
            service = authenticate_gmail()
            st.session_state.emails = get_email_list(service, max_results=max_results)
        st.session_state.limit = max_results

emails = st.session_state.emails

# --- Header ---
st.title("🛡️ Fraud Email Detector")
st.caption("Analyze Gmail messages using DKIM, DMARC, keyword rules, and URL inspection.")
st.divider()

if not emails:
    st.warning("No emails found.")
    st.stop()

# --- Email Selection ---
email_display = [f"{e['subject']} — {e['from']}" for e in emails]
selected_indices = st.multiselect(
    "Select emails to analyze",
    options=list(range(len(email_display))),
    format_func=lambda i: email_display[i],
    placeholder="Choose one or more emails...",
)

if st.button("🔍 Run Detailed Analysis", type="primary"):
    if not selected_indices:
        st.warning("Please select at least one email to analyze.")
        st.stop()

    service = authenticate_gmail()
    results = []
    progress = st.progress(0)

    for step, idx in enumerate(selected_indices, start=1):
        email = emails[idx]
        subject = email["subject"]
        from_email = email["from"]
        sender_domain = extract_domain(from_email)

        try:
            try:
                msg = get_email_raw(service, email["id"])
            except ssl.SSLError:
                service = authenticate_gmail()
                msg = get_email_raw(service, email["id"])
            raw_data = base64.urlsafe_b64decode(msg["raw"].encode("ASCII"))
            snippet = msg.get("snippet", "")
        except Exception as e:
            st.error(f"Error decoding '{subject}': {e}")
            continue

        # Run security checks
        try:
            dkim_verified = bool(dkim.verify(raw_data))
            dkim_text = "✅ Passed" if dkim_verified else "❌ Failed"
        except Exception:
            dkim_verified = False
            dkim_text = "⚠️ Error"

        dmarc_status = check_dmarc(sender_domain)
        dmarc_text = "✅ Found" if "DMARC record found" in dmarc_status else "❌ Missing"
        keywords = rule_based_check(subject, snippet)
        suspicious_phrases = analyze_content(snippet)
        urls = extract_urls(snippet)
        url_issues = analyze_urls(urls, sender_domain)

        classification, reasons, score = classify_email(
            dkim_verified, dmarc_status, keywords, suspicious_phrases, url_issues, sender_domain
        )
        if sender_domain in trusted_domains:
            classification = "Trusted Sender — Safe"

        results.append({
            "subject": subject,
            "from": from_email,
            "domain": sender_domain,
            "dkim": dkim_text,
            "dmarc": dmarc_text,
            "keywords": keywords,
            "phrases": suspicious_phrases,
            "url_issues": url_issues,
            "classification": classification,
            "reasons": reasons,
            "score": score,
            "snippet": snippet,
        })
        progress.progress(step / len(selected_indices))

    progress.empty()

    if not results:
        st.warning("No emails could be analyzed.")
        st.stop()

    # --- Summary Metrics ---
    safe_labels = {"Trusted Sender — Safe", "Completely Safe", "Likely Safe"}
    safe_cnt = sum(1 for r in results if r["classification"] in safe_labels)
    susp_cnt = sum(1 for r in results if r["classification"] == "Suspicious (Prank/Spam)")
    risk_cnt = len(results) - safe_cnt - susp_cnt

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Emails Scanned", len(results))
    m2.metric("Safe", safe_cnt)
    m3.metric("Suspicious", susp_cnt)
    m4.metric("High Risk", risk_cnt)
    st.divider()

    # --- Email Cards ---
    for r in results:
        with st.container(border=True):
            top_left, top_right = st.columns([3, 1.2])
            with top_left:
                st.subheader(r["subject"])
                st.caption(f"From: {r['from']}  |  Domain: `{r['domain']}`")
            with top_right:
                verdict = r["classification"]
                if verdict in safe_labels:
                    st.success(f"🟢 {verdict}")
                elif verdict == "Suspicious (Prank/Spam)":
                    st.warning(f"🟠 {verdict}")
                else:
                    st.error(f"🔴 {verdict}")

            c1, c2, c3, c4 = st.columns(4)
            c1.write(f"**DKIM:** {r['dkim']}")
            c2.write(f"**DMARC:** {r['dmarc']}")
            c3.write(f"**Keywords:** {len(r['keywords'])}")
            c4.write(f"**Risk Score:** {r['score']}")

            with st.expander("View detailed reasons & preview"):
                for reason in r["reasons"]:
                    st.write(f"- {reason}")
                if r["url_issues"]:
                    st.write("**URL Issues:**")
                    for issue in r["url_issues"]:
                        st.write(f"- {issue}")
                if r["snippet"]:
                    st.caption(f"Preview: {r['snippet']}")