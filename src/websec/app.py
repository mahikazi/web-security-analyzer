import streamlit as st

from websec.models import Status
from websec.reporting import summarize, to_json
from websec.scanner import scan


st.set_page_config(
    page_title="WEBSEC | Web Security Analyzer",
    page_icon="W",
    layout="wide",
)


st.markdown(
    """
    <style>
        .stApp {
            font-family: Inter, -apple-system,
                BlinkMacSystemFont, "Helvetica Neue",
                Arial, sans-serif;
        }

        .block-container {
            max-width: 1100px;
            padding-top: 3rem;
            padding-bottom: 3rem;
        }

        h1, h2, h3 {
            font-family: Georgia, "Times New Roman", serif;
            font-weight: 400;
            letter-spacing: -0.8px;
        }

        .websec-brand {
            font-family: Georgia, "Times New Roman", serif;
            font-size: 72px;
            font-weight: 400;
            letter-spacing: -5px;
            line-height: 1.1;
            color: #171717;
            margin: 12px 0;
        }

        .eyebrow {
            font-size: 11px;
            font-weight: 500;
            letter-spacing: 2.5px;
            text-transform: uppercase;
            color: #737373;
            margin-bottom: 12px;
        }

        .subtitle {
            font-size: 15px;
            color: #737373;
            line-height: 1.7;
            margin-bottom: 24px;
        }

        div[data-testid="stMetric"] {
            background-color: #FFFFFF;
            border: 1px solid #DEDEDE;
            border-radius: 6px;
            padding: 18px;
        }

        div[data-testid="stMetricValue"] {
            font-family: Georgia, "Times New Roman", serif;
            font-weight: 400;
        }

        div[data-testid="stForm"] {
            background-color: #FFFFFF;
            border: 1px solid #DEDEDE;
            border-radius: 6px;
            padding: 24px;
        }

        div[data-testid="stExpander"] {
            background-color: #FFFFFF;
            border-radius: 6px;
        }

        .stButton button,
        .stDownloadButton button,
        .stFormSubmitButton button {
            border-radius: 4px;
            font-weight: 500;
            min-height: 42px;
        }

        section[data-testid="stSidebar"] {
            border-right: 1px solid #DEDEDE;
        }

        hr {
            border-color: #DEDEDE;
        }

        .footer {
            text-align: center;
            color: #737373;
            font-size: 12px;
            line-height: 1.8;
            padding: 20px 0;
        }
    </style>
    """,
    unsafe_allow_html=True,
)


def section_label(text: str) -> None:
    st.markdown(
        f'<div class="eyebrow">{text}</div>',
        unsafe_allow_html=True,
    )


with st.sidebar:
    st.markdown("## WEBSEC")
    st.caption("VERSION 1.0.0")

    st.divider()

    section_label("About")

    st.write(
        "A lightweight web security configuration "
        "analyzer built with Python."
    )

    section_label("Assessment scope")

    st.markdown(
        """
        - HTTP and HTTPS redirects
        - HTTP security headers
        - TLS certificate verification
        - Certificate expiration
        - Negotiated TLS protocol
        - Negotiated cipher
        """
    )

    st.divider()

    st.markdown(
        "[View source on GitHub]"
        "(https://github.com/mahikazi/web-security-analyzer)"
    )


section_label("Security analysis / Version 1.0")

st.markdown(
    '<div class="websec-brand">websec.</div>',
    unsafe_allow_html=True,
)

st.markdown(
    """
    <div class="subtitle">
        Web Security Analyzer<br>
        Inspect. Understand. Improve.
    </div>
    """,
    unsafe_allow_html=True,
)

st.divider()


if "scan_result" not in st.session_state:
    st.session_state.scan_result = None


section_label("01 / Target configuration")

with st.form("scan_form"):
    url = st.text_input(
        "Target URL",
        placeholder="https://example.com",
    )

    submitted = st.form_submit_button(
        "Run security analysis",
        type="primary",
        use_container_width=True,
    )


if submitted:
    st.session_state.scan_result = None

    if not url.strip():
        st.warning("Please enter a target URL.")

    else:
        with st.spinner("Analyzing target..."):
            st.session_state.scan_result = scan(
                url.strip()
            )


result = st.session_state.scan_result


if result is not None:
    st.divider()

    section_label("02 / Assessment overview")

    st.subheader("Scan summary")
    st.text(result.target)

    summary = summarize(result)

    columns = st.columns(5)

    columns[0].metric("Passed", summary["pass"])
    columns[1].metric("Failed", summary["fail"])
    columns[2].metric("Warnings", summary["warning"])
    columns[3].metric("Errors", summary["error"])
    columns[4].metric("Unknown", summary["unknown"])

    if summary["error"] > 0:
        st.warning(
            "Some checks encountered errors. "
            "The assessment may be incomplete."
        )

    st.divider()

    section_label("03 / Security findings")

    st.subheader("Detailed findings")

    selected_statuses = st.multiselect(
        "Filter by status",
        options=[status.value for status in Status],
        default=[status.value for status in Status],
        format_func=str.capitalize,
    )

    visible_findings = [
        finding
        for finding in result.findings
        if finding.status.value in selected_statuses
    ]

    st.caption(
        f"Showing {len(visible_findings)} of "
        f"{len(result.findings)} findings"
    )

    if not visible_findings:
        st.info("No findings match the selected filters.")

    for finding in visible_findings:
        with st.expander(
            f"{finding.check_id}  |  "
            f"{finding.title}  —  "
            f"{finding.status.value.upper()}",
            expanded=finding.status in {
                Status.FAIL,
                Status.ERROR,
            },
        ):
            left, right = st.columns(2)

            left.caption("STATUS")
            left.text(finding.status.value.upper())

            right.caption("SEVERITY")
            right.text(finding.severity.value.upper())

            st.divider()

            st.markdown("**Description**")
            st.text(finding.description)

            st.markdown("**Evidence**")
            st.code(finding.evidence, language="text")

            st.markdown("**Recommendation**")
            st.text(finding.recommendation)

    st.divider()

    section_label("04 / Report export")

    st.download_button(
        label="Export JSON report",
        data=to_json(result),
        file_name="websec-report.json",
        mime="application/json",
        use_container_width=True,
    )


st.divider()

st.markdown(
    """
    <div class="footer">
        WEBSEC &mdash; Web Security Analyzer<br>
        Configuration analysis, not a comprehensive
        security assessment.
    </div>
    """,
    unsafe_allow_html=True,
)
