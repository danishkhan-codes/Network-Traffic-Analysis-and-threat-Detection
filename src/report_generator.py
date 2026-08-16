"""
src/report_generator.py
------------------------
Generates a structured, downloadable security analysis report in Markdown format.

The report structure follows real SOC incident report templates:
  1. Executive Summary
  2. Capture Overview
  3. Protocol Analysis
  4. IP & Port Analysis
  5. Threat Alerts
  6. Investigation Details (per alert)
  7. Recommendations
  8. Appendix — Wireshark Validation Filters
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List

import pandas as pd

from src.threat_detection import Alert


#  HELPERS

def _hr() -> str:
    return "\n---\n"

def _section(title: str, level: int = 2) -> str:
    prefix = "#" * level
    return f"\n{prefix} {title}\n"

def _badge(severity: str) -> str:
    icons = {"HIGH": "", "MEDIUM": "", "LOW": ""}
    return icons.get(severity, "⚪")


#  REPORT GENERATOR

def generate_report(
    df: pd.DataFrame,
    alerts: List[Alert],
    capture_summary: dict,
    filename: str = "capture.pcap",
) -> str:
    """
    Generate a complete Markdown security analysis report.

    Parameters
    ----------
    df               : parsed packet DataFrame
    alerts           : list of Alert objects from ThreatDetector
    capture_summary  : dict from packet_parser.get_capture_summary()
    filename         : original PCAP filename (for the report header)

    Returns
    -------
    str — full Markdown document
    """
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines: List[str] = []

    # ── HEADER ───────────────────────────────────────────────────────────────
    lines += [
        "# Network Traffic Analysis — Security Report",
        "",
        f"**File Analysed:** `{filename}`",
        f"**Report Generated:** {now}",
        f"**Tool:** Network Traffic Analysis & Threat Detection v1.0",
        f"**Analyst Note:** *All findings are potentially suspicious and require "
        "further manual investigation before any remediation action is taken.*",
        "",
        "> This report was generated automatically by a Python-based analysis tool. "
        "Packet-level behaviour was validated using Wireshark during tool development. "
        "Wireshark filters are provided in each section to aid manual verification.",
        "",
    ]

    # ── EXECUTIVE SUMMARY ────────────────────────────────────────────────────
    high   = sum(1 for a in alerts if a.severity == "HIGH")
    medium = sum(1 for a in alerts if a.severity == "MEDIUM")
    low    = sum(1 for a in alerts if a.severity == "LOW")

    lines += [
        _section("1. Executive Summary"),
        f"Analysis of `{filename}` identified **{len(alerts)} potentially suspicious "
        f"activity indicator(s)**.",
        "",
        f"| Severity | Count |",
        f"|----------|-------|",
        f"| HIGH   | {high}  |",
        f"| MEDIUM | {medium} |",
        f"| LOW    | {low}  |",
        "",
    ]

    if high > 0:
        lines.append(
            "> **Action Required:** HIGH severity alerts were detected. "
            "These should be triaged immediately.")
    elif medium > 0:
        lines.append(
            "> **Review Recommended:** MEDIUM severity alerts were detected. "
            "Investigate during the next analyst shift.")
    else:
        lines.append(
            "> **Low Risk:** No HIGH or MEDIUM severity alerts detected in this capture. "
            "Continue routine monitoring.")

    # ── CAPTURE OVERVIEW ─────────────────────────────────────────────────────
    lines += [
        _section("2. Capture Overview"),
        f"| Metric | Value |",
        f"|--------|-------|",
        f"| Total Packets | {capture_summary.get('total_packets', 'N/A'):,} |",
        f"| Total Data Transferred | {capture_summary.get('total_bytes', 0)/1024:.2f} KB |",
        f"| Unique Source IPs | {capture_summary.get('unique_src_ips', 'N/A')} |",
        f"| Unique Destination IPs | {capture_summary.get('unique_dst_ips', 'N/A')} |",
        f"| Unique Protocols | {capture_summary.get('unique_protocols', 'N/A')} |",
        f"| Capture Start | {capture_summary.get('capture_start', 'N/A')} |",
        f"| Capture End | {capture_summary.get('capture_end', 'N/A')} |",
        f"| Duration | {capture_summary.get('duration_sec', 0):.1f} seconds |",
        f"| Avg Packet Size | {capture_summary.get('avg_pkt_size', 0):.1f} bytes |",
        "",
    ]

    # ── PROTOCOL ANALYSIS ────────────────────────────────────────────────────
    lines += [_section("3. Protocol Analysis")]
    proto_counts = df["protocol"].value_counts()
    lines += [
        "| Protocol | Packets | % of Traffic |",
        "|----------|---------|--------------|",
    ]
    total_pkts = len(df)
    for proto, count in proto_counts.head(10).items():
        pct = count / total_pkts * 100
        lines.append(f"| {proto} | {count:,} | {pct:.1f}% |")
    lines.append("")

    # ── IP ANALYSIS ──────────────────────────────────────────────────────────
    lines += [_section("4. IP & Port Analysis")]

    lines += [
        "### Top 10 Source IPs",
        "",
        "| Source IP | Packets | IP Type |",
        "|-----------|---------|---------|",
    ]
    src_counts = df.groupby("src_ip").agg(
        packets=("length","count"), ip_type=("src_ip_type","first")).reset_index()
    for _, row in src_counts.sort_values("packets", ascending=False).head(10).iterrows():
        lines.append(f"| {row.src_ip} | {row.packets:,} | {row.ip_type} |")
    lines.append("")

    lines += [
        "### Top 10 Destination IPs",
        "",
        "| Destination IP | Packets | IP Type |",
        "|----------------|---------|---------|",
    ]
    dst_counts = df.groupby("dst_ip").agg(
        packets=("length","count"), ip_type=("dst_ip_type","first")).reset_index()
    for _, row in dst_counts.sort_values("packets", ascending=False).head(10).iterrows():
        lines.append(f"| {row.dst_ip} | {row.packets:,} | {row.ip_type} |")
    lines.append("")

    lines += [
        "### Top 10 Destination Ports",
        "",
        "| Port | Packets | Protocol |",
        "|------|---------|----------|",
    ]
    port_df = df[df["dst_port"].notna()].copy()
    port_df["dst_port"] = port_df["dst_port"].astype(int)
    for (port, proto), count in (port_df.groupby(["dst_port","protocol"])
                                 .size().sort_values(ascending=False)
                                 .head(10).items()):
        lines.append(f"| {port} | {count:,} | {proto} |")
    lines.append("")

    # ── THREAT ALERTS ────────────────────────────────────────────────────────
    lines += [_section("5. Threat Detection Alerts")]

    if not alerts:
        lines += [
            "> No suspicious activity patterns detected in this capture.",
            "",
        ]
    else:
        lines += [
            f"**{len(alerts)} alert(s) generated. Review each carefully before taking action.**",
            "",
            "| # | Severity | Alert Type | Source IP | Destination | Port | Occurrences |",
            "|---|----------|------------|-----------|-------------|------|-------------|",
        ]
        for a in alerts:
            badge = _badge(a.severity)
            lines.append(
                f"| {a.alert_id} | {badge} {a.severity} | {a.alert_type} | "
                f"{a.src_ip} | {a.dst_ip} | {a.port} | {a.occurrences:,} |"
            )
        lines.append("")

    # ── INVESTIGATION DETAILS ────────────────────────────────────────────────
    lines += [_section("6. Investigation Details")]
    lines.append(
        "Each alert below includes the detection reasoning, Wireshark validation "
        "filter, and SOC analyst recommended next steps — following the standard "
        "**Identify → Analyse → Contain → Remediate** incident response cycle.\n"
    )

    for a in alerts:
        badge = _badge(a.severity)
        lines += [
            _section(f"Alert #{a.alert_id}: {a.alert_type}  {badge} {a.severity}", level=3),
            "",
            f"| Field | Value |",
            f"|-------|-------|",
            f"| **Alert Type** | {a.alert_type} |",
            f"| **Severity** | {badge} {a.severity} |",
            f"| **Source IP** | `{a.src_ip}` |",
            f"| **Destination IP** | `{a.dst_ip}` |",
            f"| **Port / Protocol** | {a.port} / {a.protocol} |",
            f"| **Occurrences** | {a.occurrences:,} packets |",
            f"| **First Seen** | {a.first_seen} |",
            f"| **Last Seen** | {a.last_seen} |",
            f"| **Rule Triggered** | `{a.rule_triggered}` |",
            "",
            "**What was observed:**",
            "",
            f"> {a.reason}",
            "",
            "**Why is this potentially suspicious:**",
            "",
            _get_why_suspicious(a.alert_type),
            "",
            "**Recommended Next Steps (SOC Analyst Actions):**",
            "",
        ]
        for step in a.recommended_action.strip().split("\n"):
            lines.append(f"{step}")
        lines.append("")
        lines.append(_hr())

    # ── RECOMMENDATIONS ──────────────────────────────────────────────────────
    lines += [
        _section("7. Overall Recommendations"),
        "",
        "Based on the analysis of this capture, the following general recommendations apply:",
        "",
        "1. **Validate all HIGH severity alerts immediately** — correlate with endpoint "
        "logs, firewall logs, and authentication logs.",
        "2. **Use Wireshark for manual packet inspection** — the filters provided "
        "in each alert section allow direct verification of detected patterns.",
        "3. **Implement network segmentation** — limit internal hosts from communicating "
        "with unexpected external IPs.",
        "4. **Enable IDS/IPS rules** for detected attack patterns (port scanning, brute "
        "force) on your network security devices.",
        "5. **Review firewall rules** — block any ports flagged as suspicious if they "
        "are not required for business operations.",
        "6. **Patch vulnerable services** — especially any authentication services "
        "(SSH, RDP, FTP) that received brute-force attempts.",
        "",
    ]

    # ── APPENDIX — WIRESHARK FILTERS ─────────────────────────────────────────
    lines += [
        _section("Appendix: Wireshark Validation Filters"),
        "",
        "Use these filters in Wireshark to manually verify the detected patterns:",
        "",
        "| Scenario | Wireshark Filter |",
        "|----------|-----------------|",
        "| All TCP SYN packets | `tcp.flags.syn==1 && tcp.flags.ack==0` |",
        "| All DNS queries | `dns.flags.response==0` |",
        "| HTTP traffic | `http` |",
        "| ICMP only | `icmp` |",
        "| ARP only | `arp` |",
        "| Traffic to/from specific IP | `ip.addr==<IP>` |",
        "| Specific destination port | `tcp.dstport==<PORT>` |",
        "| Large packets only | `frame.len > 1400` |",
        "| Non-standard ports | `!(tcp.dstport in {80 443 22 53 25})` |",
        "",
        "> **Note:** These Wireshark filters were used during development to validate "
        "that the Python tool correctly identifies the same patterns visible in the "
        "Wireshark GUI.",
        "",
    ]

    return "\n".join(lines)


def _get_why_suspicious(alert_type: str) -> str:
    """Return a brief explanation of why the alert type is suspicious."""
    explanations = {
        "Potential Port Scan": (
            "Port scanning is typically the first stage of an attack — the reconnaissance "
            "phase. Attackers scan many ports to discover which services are running and "
            "which might be vulnerable. While automated scanners (Nessus, Nmap) can trigger "
            "this rule legitimately, unauthorised scanning is a policy violation and "
            "potential precursor to exploitation."
        ),
        "Potential SSH Brute Force": (
            "Repeated login attempts to SSH suggest an attacker is trying to guess "
            "credentials using a password list (dictionary attack) or systematically "
            "(brute force). A single successful login after many failures indicates "
            "account compromise."
        ),
        "ICMP Anomaly / Potential Flood": (
            "ICMP is a diagnostic protocol — normal usage involves occasional pings. "
            "A flood of ICMP packets can be a Denial of Service (DoS) attack, a ping sweep "
            "for host discovery, or ICMP tunnelling where attackers hide command-and-control "
            "traffic inside ping packets."
        ),
        "DNS Anomaly / High Query Rate": (
            "DNS is fundamental to internet browsing, but it can be abused. High query "
            "rates may indicate DNS tunnelling (data exfiltration through DNS), "
            "DGA malware (malware that generates many domain names to find its C2 server), "
            "or a misconfigured resolver creating a query loop."
        ),
        "Suspicious Port Activity": (
            "Certain ports have no legitimate business use and are strongly associated with "
            "malware. Port 4444 is Metasploit's default listener. Port 1337 is used by "
            "various RATs and rootkits. Traffic on these ports warrants immediate investigation."
        ),
        "High Traffic Volume": (
            "An unusually high packet or byte count from one host can indicate data "
            "exfiltration (large outbound transfers), a compromised host participating in "
            "a DDoS botnet, or a misconfigured application generating excessive traffic."
        ),
        "ARP Anomaly / Possible Spoofing": (
            "ARP spoofing (poisoning) is a Man-in-the-Middle attack technique where an "
            "attacker sends fake ARP replies to redirect network traffic through their "
            "machine. This allows interception of credentials, session tokens, and "
            "sensitive data on the local network."
        ),
    }
    for key, explanation in explanations.items():
        if key in alert_type:
            return f"> {explanation}"
    return ("> This pattern may indicate malicious activity. "
            "Further investigation is required to determine intent.")
