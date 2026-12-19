import streamlit as st
import pandas as pd

from io import BytesIO
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from detector import analyze_message, EXAMPLES, SAFE_STEPS


# =========================================================
# 1. PAGE CONFIGURATION
# =========================================================

st.set_page_config(
    page_title="LoanSentry | Fraud Protection",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


# =========================================================
# 2. SESSION STATE
# =========================================================

if "history" not in st.session_state:
    st.session_state.history = []

if "last_result" not in st.session_state:
    st.session_state.last_result = None

if "last_analysis_time" not in st.session_state:
    st.session_state.last_analysis_time = None

if "last_analysis_language" not in st.session_state:
    st.session_state.last_analysis_language = "English"


# The labels shown in the UI are separated from the language
# keys used by detector.py.
LANGUAGE_OPTIONS = {
    "English": "English",
    "हिन्दी": "Hindi",
    "मराठी": "Marathi",
}


def get_language_value(data, language_key, fallback=""):
    """Safely read a translated value from detector output."""
    if isinstance(data, dict):
        return data.get(language_key, data.get("English", fallback))
    return fallback


def get_safe_steps(language_key):
    """Return safety steps with a safe fallback for missing translations."""
    return SAFE_STEPS.get(language_key, SAFE_STEPS.get("English", []))


def get_category(score):
    """Convert the detector score into the app's risk categories."""
    if score >= 50:
        return "High Risk"
    if score >= 25:
        return "Medium Risk"
    return "Low Risk"


def normalize_history(history):
    """
    Normalize current and older session records.
    This prevents dashboard errors if records were created
    before the upgraded analytics fields were added.
    """
    normalized = []

    for index, item in enumerate(history, start=1):
        row = dict(item)

        row.setdefault("timestamp", "Earlier session")
        row.setdefault("score", 0)
        row.setdefault("category", get_category(row["score"]))
        row.setdefault("indicators", 0)
        row.setdefault("urls", 0)
        row.setdefault("language", "Unknown")
        row.setdefault("detection_types", "")
        row.setdefault("url_warnings", 0)

        row["score"] = int(row.get("score") or 0)
        row["indicators"] = int(row.get("indicators") or 0)
        row["urls"] = int(row.get("urls") or 0)
        row["url_warnings"] = int(row.get("url_warnings") or 0)

        if isinstance(row["detection_types"], list):
            row["detection_types"] = " | ".join(
                str(value) for value in row["detection_types"]
            )

        row.setdefault("analysis_id", index)
        normalized.append(row)

    return pd.DataFrame(normalized)


# =========================================================
# 3. PDF REPORT GENERATOR
# =========================================================

def generate_pdf(result, language_key, timestamp):
    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=45,
        leftMargin=45,
        topMargin=45,
        bottomMargin=45,
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontSize=22,
        textColor=colors.HexColor("#243B64"),
        spaceAfter=12,
    )

    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#243B64"),
        spaceBefore=14,
        spaceAfter=8,
    )

    body_style = ParagraphStyle(
        "ReportBody",
        parent=styles["BodyText"],
        fontSize=9,
        leading=14,
        spaceAfter=6,
    )

    story = [
        Paragraph("LoanSentry Analysis Report", title_style),
        Paragraph(
            "Regional-Language Fake-Loan Message and Link Checker",
            body_style,
        ),
        Paragraph("HACKDAY 2.0 | FIN07 | DECODEP", body_style),
        Spacer(1, 15),
    ]

    metadata = [
        ["Report Generated", timestamp],
        ["Language", language_key],
        ["Risk Score", f"{result.get('score', 0)}/100"],
        ["Risk Classification", str(result.get("label", "Not available"))],
        ["Warning Indicators", str(len(result.get("reasons", [])))],
        ["URLs Detected", str(len(result.get("urls", [])))],
    ]

    metadata_table = Table(metadata, colWidths=[150, 330])
    metadata_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#E8EEF7")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#172338")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("PADDING", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    story.append(metadata_table)

    story.append(Paragraph("Risk Assessment", heading_style))
    summary = get_language_value(
        result.get("summary", {}),
        language_key,
        "No summary available.",
    )
    story.append(Paragraph(escape(str(summary)), body_style))
    story.append(
        Paragraph(
            "This is a rule-based warning score, not a verified probability of fraud.",
            body_style,
        )
    )

    story.append(Paragraph("Detection Explanations", heading_style))
    reasons = result.get("reasons", [])

    if reasons:
        for reason in reasons:
            story.append(
                Paragraph(
                    f"<b>{escape(str(reason.get('title', 'Warning indicator')))}</b>",
                    body_style,
                )
            )
            detail = get_language_value(
                reason.get("detail", {}),
                language_key,
                "Details are not available.",
            )
            story.append(Paragraph(escape(str(detail)), body_style))
            story.append(
                Paragraph(
                    f"Matched text: {escape(str(reason.get('match', '')))}",
                    body_style,
                )
            )
    else:
        story.append(
            Paragraph("No configured warning patterns detected.", body_style)
        )

    story.append(Paragraph("URL Analysis", heading_style))
    url_details = result.get("url_details", [])

    if url_details:
        for item in url_details:
            story.append(
                Paragraph(
                    f"URL: {escape(str(item.get('url', '')))}",
                    body_style,
                )
            )
            flags = item.get("flags", [])
            if flags:
                for flag in flags:
                    story.append(
                        Paragraph(
                            f"Warning: {escape(str(flag))}",
                            body_style,
                        )
                    )
            else:
                story.append(
                    Paragraph(
                        "No configured suspicious URL pattern found. "
                        "The destination has not been verified.",
                        body_style,
                    )
                )
    elif result.get("urls"):
        for url in result["urls"]:
            story.append(
                Paragraph(f"URL: {escape(str(url))}", body_style)
            )
    else:
        story.append(Paragraph("No URL detected.", body_style))

    story.append(Paragraph("Safety Recommendations", heading_style))
    for step in get_safe_steps(language_key):
        story.append(Paragraph(f"- {escape(str(step))}", body_style))

    story.append(Spacer(1, 15))
    story.append(
        Paragraph(
            "<b>Privacy Notice:</b> This report does not contain the original "
            "message content. LoanSentry is an educational prototype and does "
            "not guarantee detection of all fraudulent messages.",
            body_style,
        )
    )
    story.append(Spacer(1, 12))
    story.append(
        Paragraph(
            "LoanSentry | HACKDAY 2.0 | FIN07 | DECODEP",
            body_style,
        )
    )

    document.build(story)
    buffer.seek(0)
    return buffer.getvalue()


# =========================================================
# 4. CUSTOM DESIGN
# =========================================================

st.markdown(
    """
    <style>
    .stApp {
        background-color: #0b1120;
    }

    .block-container {
        padding-top: 2rem;
        padding-bottom: 2rem;
    }

    div[data-testid="stMetric"] {
        background: #172338;
        padding: 17px 18px;
        border-radius: 12px;
        border: 1px solid #263750;
    }

    div[data-testid="stMetricLabel"] {
        color: #b8c7dc;
    }

    div[data-testid="stMetricValue"] {
        color: #ffffff;
    }

    .stButton button, .stDownloadButton button {
        border-radius: 9px;
        font-weight: 600;
    }

    .section-note {
        color: #aab8cc;
        font-size: 0.9rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


# =========================================================
# 5. HEADER
# =========================================================

st.title("🛡️ LoanSentry")
st.markdown(
    "**Regional-Language Fake-Loan Message and Link Checker**"
)
st.caption("HACKDAY 2.0 | FIN07 | DECODEP")
st.info(
    "Educational prototype. Messages are processed by this Streamlit-hosted app "
    "and are not sent to external analysis APIs. Do not enter real OTPs, "
    "PINs, passwords or confidential banking details."
)


# =========================================================
# 6. SIDEBAR
# =========================================================

st.sidebar.title("🛡️ LoanSentry")

page = st.sidebar.radio(
    "Navigation",
    ["Message Analyzer", "Analytics Dashboard", "About"],
)

language_label = st.sidebar.selectbox(
    "Select Language",
    list(LANGUAGE_OPTIONS.keys()),
)
language_key = LANGUAGE_OPTIONS[language_label]

st.sidebar.divider()
st.sidebar.metric(
    "Messages Analyzed",
    len(st.session_state.history),
)
st.sidebar.caption("Analytics are stored only for this session.")


# =========================================================
# 7. PAGE: MESSAGE ANALYZER
# =========================================================

if page == "Message Analyzer":

    st.header("🔍 Analyze Loan Message")

    example = st.selectbox(
        "Try a synthetic example",
        ["-- Select Example --"] + list(EXAMPLES.keys()),
    )

    default_message = EXAMPLES.get(example, "")

    message = st.text_area(
        "Paste your loan message",
        value=default_message,
        height=160,
        placeholder="Enter a loan-related message...",
    )

    st.caption(
        "Use synthetic messages. Do not paste real OTPs, PINs, passwords "
        "or confidential banking details."
    )

    if st.button("Analyze Message", type="primary", use_container_width=True):

        if not message.strip():
            st.warning("Please enter a message.")
        else:
            result = analyze_message(message)
            score = int(result.get("score", 0))
            category = get_category(score)

            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            detection_types = [
                str(reason.get("title", "Warning indicator"))
                for reason in result.get("reasons", [])
            ]

            url_details = result.get("url_details", [])
            url_warnings = sum(
                1 for item in url_details if item.get("flags")
            )

            # Store analytics only. The original message is never stored.
            st.session_state.history.append(
                {
                    "timestamp": timestamp,
                    "score": score,
                    "category": category,
                    "indicators": len(result.get("reasons", [])),
                    "urls": len(result.get("urls", [])),
                    "url_warnings": url_warnings,
                    "language": language_key,
                    "detection_types": " | ".join(detection_types),
                }
            )

            st.session_state.last_result = result
            st.session_state.last_analysis_time = timestamp
            st.session_state.last_analysis_language = language_key

    # Display the most recent analysis.
    if st.session_state.last_result is not None:

        result = st.session_state.last_result
        report_language = st.session_state.last_analysis_language

        st.divider()
        st.header("Analysis Results")

        col1, col2, col3 = st.columns(3)

        col1.metric("Risk Score", f"{result.get('score', 0)}/100")
        col2.metric("Warning Indicators", len(result.get("reasons", [])))
        col3.metric("URLs Detected", len(result.get("urls", [])))

        st.progress(min(max(int(result.get("score", 0)), 0), 100) / 100)

        st.subheader(result.get("label", get_category(result.get("score", 0))))
        st.write(
            get_language_value(
                result.get("summary", {}),
                report_language,
                "No summary available.",
            )
        )

        st.caption(
            "This is a rule-based warning score, not a verified probability "
            "of fraud. A low score does not prove that a message is legitimate."
        )

        st.subheader("🚨 Detection Explanations")

        reasons = result.get("reasons", [])
        if reasons:
            for reason in reasons:
                with st.expander(reason.get("title", "Warning indicator")):
                    st.write(
                        get_language_value(
                            reason.get("detail", {}),
                            report_language,
                            "Details are not available.",
                        )
                    )
                    st.code(str(reason.get("match", "")))
        else:
            st.success(
                "No configured warning patterns detected. "
                "This does not prove the message is legitimate."
            )

        st.subheader("🔗 URL Analysis")

        url_details = result.get("url_details", [])
        if url_details:
            for item in url_details:
                st.write(f"**URL:** `{item.get('url', '')}`")
                flags = item.get("flags", [])
                if flags:
                    for flag in flags:
                        st.warning(flag)
                else:
                    st.info(
                        "No configured suspicious URL patterns found. "
                        "The destination has not been verified."
                    )
        elif result.get("urls"):
            for url in result["urls"]:
                st.write(f"- `{url}`")
        else:
            st.write("No URL detected.")

        st.subheader("🛡️ Safety Recommendations")
        for step in get_safe_steps(report_language):
            st.markdown(f"- {step}")

        st.divider()
        st.subheader("📄 Download Analysis Report")

        pdf_data = generate_pdf(
            result,
            report_language,
            st.session_state.last_analysis_time,
        )

        st.download_button(
            label="📥 Download PDF Report",
            data=pdf_data,
            file_name="LoanSentry_Analysis_Report.pdf",
            mime="application/pdf",
            type="primary",
        )


# =========================================================
# 8. PAGE: UPGRADED ANALYTICS DASHBOARD
# =========================================================

elif page == "Analytics Dashboard":

    st.header("📊 Fraud Analytics Dashboard")
    st.caption(
        "Explore risk patterns, warning indicators, language coverage "
        "and analysis history from this session."
    )

    if not st.session_state.history:

        st.info(
            "No messages analyzed yet. Open Message Analyzer and test "
            "some synthetic messages in English, Hindi and Marathi."
        )

        st.subheader("What this dashboard will show")
        preview_cols = st.columns(4)
        preview_cols[0].metric("Total Analyzed", "0")
        preview_cols[1].metric("Average Score", "0/100")
        preview_cols[2].metric("URLs Detected", "0")
        preview_cols[3].metric("Warning Indicators", "0")

    else:

        df = normalize_history(st.session_state.history)

        # -------------------------------------------------
        # Dashboard filters
        # -------------------------------------------------

        st.subheader("Dashboard Filters")

        filter_col1, filter_col2 = st.columns(2)

        categories = ["All"] + [
            category
            for category in ["High Risk", "Medium Risk", "Low Risk"]
            if category in df["category"].unique()
        ]

        languages = ["All"] + sorted(
            language
            for language in df["language"].dropna().unique()
            if language != "Unknown"
        )

        selected_category = filter_col1.selectbox(
            "Risk category",
            categories,
        )

        selected_language = filter_col2.selectbox(
            "Analysis language",
            languages,
        )

        filtered_df = df.copy()

        if selected_category != "All":
            filtered_df = filtered_df[
                filtered_df["category"] == selected_category
            ]

        if selected_language != "All":
            filtered_df = filtered_df[
                filtered_df["language"] == selected_language
            ]

        if filtered_df.empty:
            st.warning("No records match the selected filters.")
        else:

            # -------------------------------------------------
            # Key performance indicators
            # -------------------------------------------------

            total = len(filtered_df)
            high = int((filtered_df["category"] == "High Risk").sum())
            medium = int((filtered_df["category"] == "Medium Risk").sum())
            low = int((filtered_df["category"] == "Low Risk").sum())

            average_score = float(filtered_df["score"].mean())
            total_urls = int(filtered_df["urls"].sum())
            total_indicators = int(filtered_df["indicators"].sum())
            total_url_warnings = int(filtered_df["url_warnings"].sum())

            high_risk_rate = (high / total * 100) if total else 0

            st.divider()
            st.subheader("Key Performance Indicators")

            metric_row1 = st.columns(4)
            metric_row1[0].metric("Total Analyzed", total)
            metric_row1[1].metric(
                "Average Risk Score",
                f"{average_score:.1f}/100",
            )
            metric_row1[2].metric("URLs Detected", total_urls)
            metric_row1[3].metric("Warning Indicators", total_indicators)

            metric_row2 = st.columns(4)
            metric_row2[0].metric("High Risk", high)
            metric_row2[1].metric("Medium Risk", medium)
            metric_row2[2].metric("Low Risk", low)
            metric_row2[3].metric(
                "High-Risk Share",
                f"{high_risk_rate:.1f}%",
            )

            # -------------------------------------------------
            # Risk distribution
            # -------------------------------------------------

            st.divider()
            st.subheader("1. Risk Distribution")

            risk_distribution = pd.DataFrame(
                {
                    "Risk Category": [
                        "High Risk",
                        "Medium Risk",
                        "Low Risk",
                    ],
                    "Messages": [high, medium, low],
                }
            )

            chart_col, detail_col = st.columns([1.5, 1])

            with chart_col:
                st.bar_chart(
                    risk_distribution.set_index("Risk Category"),
                    use_container_width=True,
                )

            with detail_col:
                st.dataframe(
                    risk_distribution,
                    hide_index=True,
                    use_container_width=True,
                )
                st.caption(
                    "Risk categories are assigned from the configured "
                    "rule-based score thresholds."
                )

            # -------------------------------------------------
            # Risk score trend
            # -------------------------------------------------

            st.divider()
            st.subheader("2. Risk Score Trend")

            trend_df = filtered_df.copy()
            trend_df["Analysis Number"] = range(1, len(trend_df) + 1)
            trend_df = trend_df.set_index("Analysis Number")

            st.line_chart(
                trend_df[["score"]],
                y="score",
                use_container_width=True,
                height=280,
            )

            st.caption(
                "The chart follows the order in which analyses were recorded "
                "in this session; it is not a measure of real-world fraud rates."
            )

            # -------------------------------------------------
            # Warning indicator breakdown
            # -------------------------------------------------

            st.divider()
            st.subheader("3. Warning Indicator Breakdown")

            indicator_rows = []
            for value in filtered_df["detection_types"].fillna(""):
                if value:
                    indicator_rows.extend(
                        item.strip()
                        for item in str(value).split("|")
                        if item.strip()
                    )

            if indicator_rows:
                indicator_counts = (
                    pd.Series(indicator_rows)
                    .value_counts()
                    .rename_axis("Warning Indicator")
                    .reset_index(name="Occurrences")
                )

                indicator_col, indicator_table_col = st.columns([1.5, 1])

                with indicator_col:
                    st.bar_chart(
                        indicator_counts.set_index("Warning Indicator"),
                        use_container_width=True,
                    )

                with indicator_table_col:
                    st.dataframe(
                        indicator_counts,
                        hide_index=True,
                        use_container_width=True,
                    )
            else:
                st.info(
                    "No warning indicators have been recorded for the "
                    "selected filters."
                )

            # -------------------------------------------------
            # Language analytics
            # -------------------------------------------------

            st.divider()
            st.subheader("4. Regional Language Insights")

            language_df = (
                filtered_df["language"]
                .value_counts()
                .rename_axis("Language")
                .reset_index(name="Messages")
            )

            if not language_df.empty:
                language_chart_col, language_table_col = st.columns([1.5, 1])

                with language_chart_col:
                    st.bar_chart(
                        language_df.set_index("Language"),
                        use_container_width=True,
                    )

                with language_table_col:
                    st.dataframe(
                        language_df,
                        hide_index=True,
                        use_container_width=True,
                    )

            # -------------------------------------------------
            # URL analysis summary
            # -------------------------------------------------

            st.divider()
            st.subheader("5. URL Analysis Summary")

            url_col1, url_col2, url_col3 = st.columns(3)
            url_col1.metric("URLs Found", total_urls)
            url_col2.metric("URLs With Pattern Warnings", total_url_warnings)
            url_col3.metric(
                "URLs Without Configured Flags",
                max(total_urls - total_url_warnings, 0),
            )

            st.caption(
                "A URL without a configured warning flag is not verified safe. "
                "LoanSentry does not perform live domain reputation checks."
            )

            # -------------------------------------------------
            # Analysis history
            # -------------------------------------------------

            st.divider()
            st.subheader("6. Analysis History")

            display_columns = [
                "timestamp",
                "score",
                "category",
                "language",
                "indicators",
                "urls",
                "url_warnings",
            ]

            history_display = filtered_df[display_columns].copy()
            history_display.columns = [
                "Timestamp",
                "Risk Score",
                "Risk Category",
                "Language",
                "Indicators",
                "URLs",
                "URL Warnings",
            ]

            st.dataframe(
                history_display,
                hide_index=True,
                use_container_width=True,
            )

            # -------------------------------------------------
            # Export filtered and complete analytics
            # -------------------------------------------------

            st.divider()
            st.subheader("7. Export Analytics")

            export_col1, export_col2 = st.columns(2)

            filtered_csv = filtered_df.to_csv(index=False).encode("utf-8-sig")
            complete_csv = df.to_csv(index=False).encode("utf-8-sig")

            with export_col1:
                st.download_button(
                    label="📥 Download Filtered Analytics",
                    data=filtered_csv,
                    file_name="LoanSentry_Filtered_Analytics.csv",
                    mime="text/csv",
                    use_container_width=True,
                )

            with export_col2:
                st.download_button(
                    label="📥 Download Complete Session Data",
                    data=complete_csv,
                    file_name="LoanSentry_Analytics.csv",
                    mime="text/csv",
                    use_container_width=True,
                )

            # -------------------------------------------------
            # Clear session data
            # -------------------------------------------------

            st.divider()

            with st.expander("⚙️ Session Data Controls"):
                st.warning(
                    "Clearing analytics permanently removes the records "
                    "held in this current app session."
                )

                confirm_clear = st.checkbox(
                    "I understand that this will clear all session analytics."
                )

                if st.button(
                    "🗑️ Clear Session Analytics",
                    disabled=not confirm_clear,
                ):
                    st.session_state.history = []
                    st.session_state.last_result = None
                    st.session_state.last_analysis_time = None
                    st.session_state.last_analysis_language = "English"
                    st.rerun()

        st.caption(
            "Privacy: analytics contain timestamps, scores, categories, "
            "language, indicator names and URL counts only. Original message "
            "contents and full URLs are not stored in the analytics history."
        )


# =========================================================
# 9. PAGE: ABOUT
# =========================================================

elif page == "About":

    st.header("About LoanSentry")

    st.write(
        """
        LoanSentry is a privacy-focused educational application designed
        to help smartphone users identify suspicious loan-related messages
        and links in English, Hindi and Marathi.
        """
    )

    st.subheader("Core Features")

    st.markdown(
        """
        - English, Hindi and Marathi warning-pattern detection
        - Advance-fee warning detection
        - OTP and PIN request detection
        - Urgency and guaranteed-approval warning detection
        - Suspicious URL pattern analysis
        - Explainable rule-based warning scores
        - Rule-based message processing by the hosted Streamlit app
        - Session-based analytics dashboard
        - Risk distribution and score trend charts
        - Regional language and warning-indicator insights
        - PDF analysis report generation
        - CSV analytics export
        """
    )

    st.subheader("Technology Stack")

    st.markdown(
        """
        - Python
        - Streamlit
        - Pandas
        - ReportLab
        - Regular Expressions
        - URL Parsing
        """
    )

    st.subheader("Privacy and Security")

    st.markdown(
        """
        - Original messages are not saved in analytics history.
        - PDF reports do not contain the original message content.
        - Analytics are maintained in the current app session.
        - Full URLs are not saved in analytics history.
        - URL destinations are not automatically opened.
        """
    )

    st.subheader("Important Limitations")

    st.warning(
        "LoanSentry is an educational, rule-based prototype. Its score is "
        "not a probability of fraud, it does not verify lender registration "
        "or live website reputation, and it cannot guarantee detection of "
        "all fraudulent messages. A low score does not mean a message is safe."
    )


# =========================================================
# 10. FOOTER
# =========================================================

st.divider()

st.caption(
    "LoanSentry | HACKDAY 2.0 | FIN07 | "
    "Built for safer digital lending awareness"
)