"""
app.py
------
Streamlit dashboard for Network Traffic Analysis & Threat Detection.

Run with:  streamlit run app.py

Sections
--------
  Overview        → capture-level statistics and charts
  Network Analysis → protocols, IPs, ports, IO graph, heatmap
  Threat Detection → alert table and severity breakdown
  Investigation    → per-alert deep-dive with SOC analysis
  Report           → downloadable Markdown security report
"""

import os
import sys
import tempfile
import warnings

warnings.filterwarnings("ignore")

import streamlit as st
import pandas as pd
import numpy as np

# Ensure src/ is importable regardless of working directory
sys.path.insert(0, os.path.dirname(__file__))

from src.packet_parser    import parse_pcap, get_capture_summary
from src.traffic_analysis import (
    plot_protocol_distribution, plot_top_src_ips, plot_top_dst_ips,
    plot_top_dst_ports, plot_traffic_over_time,
    plot_internal_vs_external, plot_tcp_flags,
    plot_packet_size_distribution, plot_top_dns_queries,
    get_protocol_info,
)
from src.ip_analysis import (
    get_ip_summary, get_port_summary, get_communication_pairs,
    get_unusual_port_traffic, plot_communication_heatmap, plot_bytes_per_src,
)
from src.threat_detection  import ThreatDetector, alerts_to_dataframe
from src.report_generator  import generate_report



st.set_page_config(
    page_title="NetWatch — Network Traffic Analysis",
    page_icon="",
    layout="wide",
    initial_sidebar_state="expanded",
)




for key in ("df", "alerts", "summary", "filename"):
    if key not in st.session_state:
        st.session_state[key] = None



with st.sidebar:
    st.title("NetWatch")
    st.caption("Network Traffic Analysis")

    st.markdown("---")
    st.markdown("### Upload Capture File")

    uploaded = st.file_uploader(
        "Drop a .pcap or .pcapng file",
        type=["pcap", "pcapng", "cap"],
        label_visibility="collapsed",
    )

    prefer_pyshark = st.checkbox(
        "Use PyShark / TShark engine",
        value=False,
        help="Enable if Wireshark/TShark is installed for richer protocol dissection. "
             "Falls back to Scapy automatically if TShark is not found.",
    )

    max_packets = st.slider("Max packets to analyse", 1000, 100_000, 50_000, 1000)

    st.markdown("---")

    # Detection thresholds
    with st.expander("Detection Thresholds"):
        port_scan_thresh   = st.number_input("Port scan — unique ports",  5,  200,  15)
        brute_force_thresh = st.number_input("Brute force — connections", 3,  500,  10)
        icmp_thresh        = st.number_input("ICMP packets threshold",    10, 5000,  50)
        dns_thresh         = st.number_input("DNS queries threshold",     10, 5000, 100)
        vol_pkt_thresh     = st.number_input("High volume — packets",    100, 50000, 500)




@st.cache_data(show_spinner=False)
def process_pcap(file_bytes: bytes, fname: str, max_pkts: int,
                 use_pyshark: bool, ps_thresh: int, bf_thresh: int,
                 icmp_t: int, dns_t: int, vol_t: int):
    """Parse and analyse a PCAP file. Cached by file content hash."""
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp:
        tmp.write(file_bytes)
        tmp_path = tmp.name

    try:
        df = parse_pcap(tmp_path, max_packets=max_pkts, prefer_pyshark=use_pyshark)
        summary = get_capture_summary(df)

        detector = ThreatDetector(
            df,
            port_scan_port_threshold    = ps_thresh,
            brute_force_threshold       = bf_thresh,
            icmp_threshold              = icmp_t,
            dns_threshold               = dns_t,
            high_volume_pkt_threshold   = vol_t,
        )
        alerts = detector.run_all_detections()
        return df, summary, alerts, None
    except Exception as exc:
        return None, None, None, str(exc)
    finally:
        try:
            os.unlink(tmp_path)
        except Exception:
            pass


# ── Trigger processing when a file is uploaded ───────────────────────────────
if uploaded is not None:
    with st.spinner("Parsing packets — please wait …"):
        df, summary, alerts, err = process_pcap(
            uploaded.read(), uploaded.name, max_packets,
            prefer_pyshark, port_scan_thresh, brute_force_thresh,
            icmp_thresh, dns_thresh, vol_pkt_thresh,
        )

    if err:
        st.error(f"Failed to parse file: {err}")
        st.info("Make sure the file is a valid .pcap or .pcapng capture.")
    else:
        st.session_state.df       = df
        st.session_state.alerts   = alerts
        st.session_state.summary  = summary
        st.session_state.filename = uploaded.name
        st.success(f"Parsed **{len(df):,} packets** from `{uploaded.name}`")


#  NO FILE UPLOADED — LANDING PAGE

if st.session_state.df is None:
    st.title("NetWatch")
    st.markdown("A Python-based network traffic analysis tool for SOC analysts.")
    st.info("Upload a `.pcap` or `.pcapng` file in the sidebar to begin analysis.")

    st.markdown("---")
    col1, col2, col3 = st.columns(3)
    with col1:
        st.subheader("Deep Packet Analysis")
        st.write("Extracts IP, port, protocol, TCP flags, DNS queries, and HTTP details from every packet in the capture.")
    with col2:
        st.subheader("Threat Detection")
        st.write("7 rule-based detection rules: port scan, brute force, ICMP flood, DNS anomaly, suspicious ports, high volume, and ARP anomaly.")
    with col3:
        st.subheader("SOC Investigation")
        st.write("Per-alert investigation views with Wireshark validation filters and step-by-step SOC analyst recommended actions.")


    st.markdown("---")
    st.subheader("Sample PCAP Files")
    st.markdown("""
    You can download free, legally safe PCAP samples from:
    * [Wireshark Sample Captures](https://wiki.wireshark.org/SampleCaptures)
    * [Malware Traffic Analysis](https://www.malware-traffic-analysis.net/)
    * [NETRESEC PCAP Repository](https://www.netresec.com/?page=PcapFiles)
    """)
    st.stop()



df       = st.session_state.df
alerts   = st.session_state.alerts
summary  = st.session_state.summary
filename = st.session_state.filename

# Top bar
st.title("NetWatch Dashboard")
st.caption(f"Analysing: `{filename}`")

high_count   = sum(1 for a in alerts if a.severity == "HIGH")
medium_count = sum(1 for a in alerts if a.severity == "MEDIUM")
low_count    = sum(1 for a in alerts if a.severity == "LOW")

if high_count > 0:
    st.error(f"{high_count} HIGH severity alert(s) detected — review immediately.")
elif medium_count > 0:
    st.warning(f"{medium_count} MEDIUM severity alert(s) detected.")
else:
    st.success("No HIGH or MEDIUM alerts. Continue routine monitoring.")


def _extract_wireshark_filter(recommended_action: str) -> str:
    """Try to extract a Wireshark filter from the recommended_action string."""
    for line in recommended_action.split("\n"):
        line = line.strip()
        if "filter:" in line.lower() or "filter :" in line.lower():
            parts = line.split(":", 1)
            if len(parts) > 1:
                return parts[1].strip().lstrip("1234567890. ").strip()
    return "ip.addr == <suspect_ip>"


tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "Overview",
    "Network Analysis",
    "Threat Detection",
    "Investigation",
    "Report",
])



with tab1:
    st.markdown("## Traffic Overview")

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Total Packets",       f"{summary['total_packets']:,}")
    c2.metric("Total Data",          f"{summary['total_bytes']/1024:.1f} KB")
    c3.metric("Unique Source IPs",   summary['unique_src_ips'])
    c4.metric("Unique Dest IPs",     summary['unique_dst_ips'])
    c5.metric("Protocols",           summary['unique_protocols'])

    st.markdown("---")

    c6, c7 = st.columns(2)
    c6.metric("Capture Start", summary['capture_start'][:19])
    c7.metric("Capture End",   summary['capture_end'][:19])

    c8, c9 = st.columns(2)
    c8.metric("Duration",          f"{summary['duration_sec']:.1f}s")
    c9.metric("Avg Packet Size",   f"{summary['avg_pkt_size']:.1f} bytes")

    st.markdown("---")
    st.markdown("### Protocol Distribution")
    col_a, col_b = st.columns([1, 1])
    with col_a:
        st.image(plot_protocol_distribution(df), use_container_width=True)
    with col_b:
        st.image(plot_packet_size_distribution(df), use_container_width=True)

    st.markdown("### Traffic Over Time (IO Graph)")
    # Adjust resolution based on capture duration
    duration = summary.get("duration_sec", 1)
    freq = "1s" if duration <= 300 else ("10s" if duration <= 3600 else "1min")
    st.image(plot_traffic_over_time(df, freq=freq), use_container_width=True)
    st.caption(f"Resolution: {freq} per interval.  "
               "Equivalent to Wireshark → Statistics → IO Graph.")

    st.markdown("### Alert Summary")
    ac1, ac2, ac3, ac4 = st.columns(4)
    ac1.metric("Total Alerts",  len(alerts))
    ac2.metric("High",       high_count)
    ac3.metric("Medium",     medium_count)
    ac4.metric("Low",        low_count)



with tab2:
    st.markdown("## Network Analysis")

    # ── Top IPs ──────────────────────────────────────────────────────────────
    st.markdown("### Top Active IP Addresses")
    col1, col2 = st.columns(2)
    with col1:
        st.image(plot_top_src_ips(df), use_container_width=True)
        st.caption("Equivalent to Wireshark → Statistics → Conversations (sorted by Packets A→B)")
    with col2:
        st.image(plot_top_dst_ips(df), use_container_width=True)
        st.caption("Equivalent to Wireshark → Statistics → Conversations (sorted by Packets B→A)")

    # ── Ports ────────────────────────────────────────────────────────────────
    st.markdown("### Port Activity")
    st.image(plot_top_dst_ports(df), use_container_width=True)
    st.caption("🔵 Blue = common/expected port  |  Red = uncommon port (investigate)")

    # ── Internal vs External ─────────────────────────────────────────────────
    st.markdown("### Internal vs External Traffic")
    col3, col4 = st.columns([1, 1])
    with col3:
        st.image(plot_internal_vs_external(df), use_container_width=True)
    with col4:
        st.image(plot_bytes_per_src(df), use_container_width=True)
        st.caption("Wireshark: Statistics → Conversations → sort by Bytes")

    # ── TCP Flags ────────────────────────────────────────────────────────────
    st.markdown("### TCP Flag Analysis")
    st.image(plot_tcp_flags(df), use_container_width=True)
    st.caption(
        "SYN-only packets without ACK responses indicate port scanning. "
        "Wireshark filter: `tcp.flags.syn==1 && tcp.flags.ack==0`"
    )

    # ── DNS ──────────────────────────────────────────────────────────────────
    st.markdown("### DNS Query Analysis")
    st.image(plot_top_dns_queries(df), use_container_width=True)
    st.caption("Wireshark filter: `dns.flags.response==0` to see only DNS queries.")

    # ── Communication Heatmap ────────────────────────────────────────────────
    st.markdown("### IP Communication Heatmap")
    st.image(plot_communication_heatmap(df), use_container_width=True)
    st.caption(
        "Darker cells = more packets between that IP pair. "
        "Wireshark: Statistics → Conversations → IPv4"
    )

    # ── Conversation Table ───────────────────────────────────────────────────
    st.markdown("### Top IP Conversations")
    pairs = get_communication_pairs(df, top_n=20)
    st.dataframe(pairs, use_container_width=True, height=350)
    st.caption("Each row = one src↔dst IP conversation pair, sorted by packet count.")

    # ── Protocol info ─────────────────────────────────────────────────────────
    st.markdown("### Protocol Security Reference")
    proto_list = df["protocol"].value_counts().index.tolist()
    for proto in proto_list[:8]:
        info = get_protocol_info(proto)
        with st.expander(f" {proto}"):
            st.markdown(f"**Description:** {info['description']}")
            st.markdown(f"**Security Note:** {info['security_note']}")
            st.code(info['wireshark_filter'], language="text")
            st.caption("Wireshark display filter")

    # ── Unusual ports ─────────────────────────────────────────────────────────
    unusual_ports = get_unusual_port_traffic(df)
    if not unusual_ports.empty:
        st.markdown("### Unusual Port Traffic")
        st.warning("The following packets were destined for non-standard ports:")
        st.dataframe(unusual_ports, use_container_width=True)
        st.caption(
            "Wireshark filter: `!(tcp.dstport in {80 443 53 22 25 110 143 8080})`"
        )



with tab3:
    st.markdown("## Threat Detection Alerts")

    if not alerts:
        st.success(
            "No suspicious patterns detected in this capture. "
            "All rule-based checks completed."
        )
    else:
        # Summary metrics
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Total Alerts", len(alerts))
        m2.metric("HIGH",   high_count,   delta="Triage required" if high_count else None,
                  delta_color="inverse" if high_count else "off")
        m3.metric("MEDIUM", medium_count)
        m4.metric("LOW",    low_count)

        st.markdown("---")
        st.info(
            "**Important:** These are **potentially suspicious** activity indicators "
            "generated by rule-based detection. They require manual investigation "
            "before any remediation action. Use the Wireshark filters provided in the "
            "Investigation tab to verify each finding."
        )

        # Alert table
        alert_df = alerts_to_dataframe(alerts)
        alert_df.insert(0, "🚨", alert_df["severity"].map(
            {"HIGH": "", "MEDIUM": "", "LOW": ""}
        ))

        display_cols = ["🚨", "alert_id", "alert_type", "severity",
                        "src_ip", "dst_ip", "port", "protocol",
                        "occurrences", "first_seen", "last_seen"]
        display_cols = [c for c in display_cols if c in alert_df.columns]

        st.dataframe(
            alert_df[display_cols],
            use_container_width=True,
            height=min(600, len(alert_df) * 40 + 60),
        )

        # Severity distribution chart (Matplotlib)
        import matplotlib.pyplot as plt
        from io import BytesIO

        sev_counts = alert_df["severity"].value_counts()
        fig, ax = plt.subplots(figsize=(5, 3))
        fig.patch.set_facecolor("#0d1117")
        ax.set_facecolor("#161b22")
        colors_map = {"HIGH": "#da3633", "MEDIUM": "#9e6a03", "LOW": "#238636"}
        bar_colors = [colors_map.get(s, "#58a6ff") for s in sev_counts.index]
        ax.bar(sev_counts.index, sev_counts.values, color=bar_colors, edgecolor="#0d1117")
        ax.set_ylabel("Alert Count", color="#8b949e", fontsize=9)
        ax.set_title("Alert Severity Distribution", color="#e6edf3",
                     fontsize=11, fontweight="bold")
        ax.tick_params(colors="#8b949e")
        for spine in ax.spines.values():
            spine.set_edgecolor("#21262d")
        buf = BytesIO()
        fig.savefig(buf, format="png", bbox_inches="tight", dpi=120,
                    facecolor=fig.get_facecolor())
        plt.close(fig)
        st.image(buf.getvalue(), width=420)



with tab4:
    st.markdown("## Alert Investigation")
    st.markdown(
        "Each section below provides a detailed SOC-analyst-style investigation view "
        "for a detected alert. This mirrors the workflow a real analyst would follow "
        "when triaging a SIEM alert — starting with the alert metadata, then validating "
        "in Wireshark, then deciding on a response action."
    )

    if not alerts:
        st.success("No alerts to investigate.")
    else:
        for alert in alerts:
            sev_color = {"HIGH": "#da3633", "MEDIUM": "#9e6a03", "LOW": "#238636"}
            badge_color = sev_color.get(alert.severity, "#8b949e")

            with st.expander(
                f"{'' if alert.severity=='HIGH' else '' if alert.severity=='MEDIUM' else ''} "
                f"  Alert #{alert.alert_id} — {alert.alert_type}  [{alert.severity}]",
                expanded=(alert.severity == "HIGH"),
            ):
                st.subheader(f"{alert.alert_type} (Severity: {alert.severity})")

                c1, c2, c3 = st.columns(3)
                c1.metric("Source IP",      alert.src_ip)
                c2.metric("Destination IP", alert.dst_ip)
                c3.metric("Port/Protocol",  f"{alert.port} / {alert.protocol}")

                c4, c5, c6 = st.columns(3)
                c4.metric("Occurrences", f"{alert.occurrences:,}")
                c5.metric("First Seen",  alert.first_seen[:19] if alert.first_seen != "N/A" else "N/A")
                c6.metric("Last Seen",   alert.last_seen[:19]  if alert.last_seen  != "N/A" else "N/A")

                st.markdown("#### What Was Observed")
                st.info(alert.reason)

                st.markdown("#### Rule Triggered")
                st.code(alert.rule_triggered, language="text")

                st.markdown("#### Wireshark Validation")
                wireshark_filter = _extract_wireshark_filter(alert.recommended_action)
                st.code(wireshark_filter, language="text")
                st.caption(
                    "Open the PCAP in Wireshark and paste this filter in the Display Filter bar "
                    "to manually verify this finding — the same way a SOC analyst would validate "
                    "an automated alert before escalating it."
                )

                st.markdown("#### Recommended Next Steps")
                steps = alert.recommended_action.strip().split("\n")
                for step in steps:
                    if step.strip():
                        st.markdown(f"- {step.strip()}")

                # Show matching packets from the DataFrame
                if alert.packets_df_indices:
                    st.markdown("#### Sample Matching Packets")
                    sample_indices = alert.packets_df_indices[:50]
                    sample_df = df.loc[[i for i in sample_indices if i < len(df)]]
                    show_cols = ["timestamp","src_ip","dst_ip","src_port",
                                 "dst_port","protocol","length","tcp_flags"]
                    show_cols = [c for c in show_cols if c in sample_df.columns]
                    st.dataframe(sample_df[show_cols], use_container_width=True, height=220)
                    st.caption(f"Showing up to 50 of {len(alert.packets_df_indices)} matching packets.")





with tab5:
    st.markdown("## Security Analysis Report")
    st.markdown(
        "This report summarises all findings from the traffic analysis in a format "
        "suitable for SOC documentation, incident tickets, or portfolio presentation."
    )

    report_md = generate_report(df, alerts, summary, filename)

    st.markdown(report_md)

    st.markdown("---")
    st.download_button(
        label="Download Report (.md)",
        data=report_md.encode("utf-8"),
        file_name=f"netwatch_report_{filename.replace('.','_')}.md",
        mime="text/markdown",
    )

    # Also offer a plain text download
    plain = report_md.replace("**", "").replace("*", "").replace("`", "").replace("#", "")
    st.download_button(
        label="Download Report (.txt)",
        data=plain.encode("utf-8"),
        file_name=f"netwatch_report_{filename.replace('.','_')}.txt",
        mime="text/plain",
    )

    st.info("""
    **Portfolio Note**\n
    This report was generated by an automated Python-based tool that mirrors the
    analysis workflow of a SOC Analyst L1. Packet-level findings were cross-validated
    using Wireshark during development. The tool demonstrates skills in:
    network traffic analysis · TCP/IP · threat detection · Python automation ·
    incident investigation · security reporting.
    """)
