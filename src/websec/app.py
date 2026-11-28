import streamlit as st

from websec.models import Status
from websec.reporting import summarize, to_json
from websec.scanner import scan


st.set_page_config(
    page_title="WEBSEC | Web Security Analyzer",
    page_icon="🛡️",
    layout="wide",
)


STATUS_ICONS = {
    Status.PASS: "🟢",
    Status.FAIL: "🔴",
    Status.WARNING: "🟡",
    Status.ERROR: "🔴",
    Status.UNKNOWN: "⚪",
}


st.title("WEBSEC")
st.subheader("Web Security Analyzer")

st.caption(
    "Analyze HTTPS redirects, HTTP security headers, "
    "and TLS certificate configurations."
)


with st.sidebar:
    st.header("About WEBSEC")

    st.write(
        "A Python-based security configuration analyzer "
        "built as a cybersecurity portfolio project."
    )

    st.markdown(
        """
        **Security checks**

        - HTTP and HTTPS redirects
        - HTTP security headers
        - TLS certificate verification
        - Certificate expiration
        - Negotiated TLS version and cipher
        """
    )

    st.warning(
        "Only scan websites you own or are "
        "authorized to assess."
    )


if "scan_result" not in st.session_state:
    st.session_state.scan_result = None


with st.form("scan_form"):
    url = st.text_input(
        "Target URL",
        placeholder="https://example.com",
    )

    authorized = st.checkbox(
        "I am authorized to assess this target."
    )

    submitted = st.form_submit_button(
        "Run Security Scan",
        type="primary",
    )


if submitted:
    if not url.strip():
        st.warning("Please enter a target URL.")

    elif not authorized:
        st.warning(
            "Confirm that you are authorized "
            "to assess this target."
        )

    else:
        with st.spinner("Running security scan..."):
            st.session_state.scan_result = scan(
                url.strip()
            )


result = st.session_state.scan_result


if result is not None:
    st.divider()

    st.subheader("Scan Overview")
    st.text(f"Target: {result.target}")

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

    st.subheader("Security Findings")

    selected_statuses = st.multiselect(
        "Filter by status",
        options=[status.value for status in Status],
        default=[status.value for status in Status],
    )

    visible_findings = [
        finding
        for finding in result.findings
        if finding.status.value in selected_statuses
    ]

    if not visible_findings:
        st.info("No findings match the selected filters.")

    for finding in visible_findings:
        icon = STATUS_ICONS[finding.status]

        with st.expander(
            f"{icon} {finding.check_id} — "
            f"{finding.title}",
            expanded=finding.status in {
                Status.FAIL,
                Status.ERROR,
            },
        ):
            left, right = st.columns(2)

            left.text(
                f"Status: {finding.status.value.upper()}"
            )

            right.text(
                f"Severity: {finding.severity.value.upper()}"
            )

            st.markdown("**Description**")
            st.text(finding.description)

            st.markdown("**Evidence**")
            st.code(finding.evidence, language="text")

            st.markdown("**Recommendation**")
            st.text(finding.recommendation)

    st.divider()

    st.download_button(
        label="Download JSON Report",
        data=to_json(result),
        file_name="websec-report.json",
        mime="application/json",
    )


st.divider()

st.caption(
    "WEBSEC performs configuration checks and does not "
    "replace a comprehensive security assessment."
)
