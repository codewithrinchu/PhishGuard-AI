import streamlit as st

from detector.predictor import predict_url
from detector.features import extract_features
from detector.risk_engine import calculate_risk
from detector.ssl_checker import check_ssl
from detector.logger import log_scan
from detector.virustotal import check_url_virustotal


st.set_page_config(
    page_title="PhishGuard AI",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ PhishGuard AI")
st.caption(
    "Machine Learning • SSL Validation • VirusTotal • Heuristic Risk Analysis"
)

st.divider()

url = st.text_input(
    "🌐 Enter Website URL",
    placeholder="https://example.com"
)

if st.button("🔍 Analyze URL", use_container_width=True):

    if url.strip() == "":
        st.warning("Please enter a valid URL.")
        st.stop()

    with st.spinner("Analyzing URL..."):

        prediction, confidence = predict_url(url)

        features = extract_features(url)

        risk_score, reasons = calculate_risk(features)

        ssl_valid, ssl_message = check_ssl(url)

        vt_result = check_url_virustotal(url)

        log_scan(url, prediction, risk_score)

    st.divider()

    ####################################################################
    # TOP DASHBOARD
    ####################################################################

    col1, col2, col3 = st.columns(3)

    with col1:

        st.subheader("Prediction")

        if prediction.lower() == "safe":
            st.success("🟢 SAFE")
        else:
            st.error("🔴 PHISHING")

    with col2:

        st.subheader("Confidence")

        st.metric(
            label="AI Confidence",
            value=f"{confidence}%"
        )

    with col3:

        st.subheader("Risk Score")

        st.metric(
            label="Overall Risk",
            value=f"{risk_score}/100"
        )

    ####################################################################
    # RISK BAR
    ####################################################################

    st.subheader("Overall Risk Level")

    st.progress(min(risk_score / 100, 1.0))

    if risk_score <= 30:
        st.success("🟢 LOW RISK")

    elif risk_score <= 70:
        st.warning("🟡 MEDIUM RISK")

    else:
        st.error("🔴 HIGH RISK")

    st.divider()

    ####################################################################
    # SECOND ROW
    ####################################################################

    left, right = st.columns(2)

    with left:

        st.subheader("🔒 SSL Certificate")

        if ssl_valid:
            st.success(ssl_message)
        else:
            st.error(ssl_message)

    with right:

        st.subheader("🌍 VirusTotal")

        if vt_result.get("success"):

            c1, c2 = st.columns(2)

            with c1:
                st.metric("🟢 Harmless", vt_result["harmless"])
                st.metric("🔴 Malicious", vt_result["malicious"])

            with c2:
                st.metric("🟠 Suspicious", vt_result["suspicious"])
                st.metric("⚪ Undetected", vt_result["undetected"])

        else:

            st.warning(vt_result["message"])

    st.divider()

    ####################################################################
    # RISK FACTORS
    ####################################################################

    st.subheader("⚠️ Risk Factors")

    if len(reasons) == 0:

        st.success("No suspicious indicators detected.")

    else:

        for reason in reasons:
            st.write(f"• {reason}")

    st.divider()

    ####################################################################
    # FEATURE VISUALIZATION
    ####################################################################

    st.subheader("📊 URL Feature Analysis")

    feature_col1, feature_col2 = st.columns(2)

    with feature_col1:

        st.metric("URL Length", features["url_length"])
        st.metric("Dots", features["dots"])
        st.metric("Hyphens", features["hyphens"])
        st.metric("Digits", features["digits"])

    with feature_col2:

        st.metric("@ Symbol", "Yes" if features["has_at"] else "No")
        st.metric("HTTPS", "Yes" if features["https"] else "No")
        st.metric("IP Address", "Yes" if features["ip_address"] else "No")
        st.metric("Long URL", "Yes" if features["long_url"] else "No")

    st.divider()

    ####################################################################
    # KEYWORDS
    ####################################################################

    st.subheader("🔍 Suspicious Keywords")

    if features["keywords"]:

        for keyword in features["keywords"]:
            st.badge(keyword)

    else:

        st.success("No suspicious keywords detected.")

    st.divider()

    ####################################################################
    # RAW FEATURES
    ####################################################################

    with st.expander("📄 Technical Details"):

        st.json(features)

    st.divider()

    st.info(
        "PhishGuard AI combines Machine Learning, heuristic analysis, SSL "
        "inspection and VirusTotal threat intelligence to assess potentially "
        "malicious URLs."
    )