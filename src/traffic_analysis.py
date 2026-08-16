"""
src/traffic_analysis.py
------------------------
Traffic overview statistics and Matplotlib chart generation.

All pandas Series/Index objects are explicitly converted to numpy arrays
or Python lists before being passed to matplotlib — required for
compatibility between old matplotlib 3.5.x (Anaconda) and pandas 2.x.
"""

import warnings
warnings.filterwarnings("ignore")

from io import BytesIO
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
import seaborn as sns

# ── Global chart style ────────────────────────────────────────────────────────
BACKGROUND   = "#0d1117"
SURFACE      = "#161b22"
ACCENT       = "#58a6ff"
ACCENT2      = "#3fb950"
ACCENT3      = "#f78166"
TEXT_PRIMARY = "#e6edf3"
TEXT_MUTED   = "#8b949e"
GRID_COLOR   = "#21262d"

PALETTE = [
    "#58a6ff", "#3fb950", "#f78166", "#d2a8ff",
    "#ffa657", "#79c0ff", "#56d364", "#ff7b72",
    "#a5d6ff", "#b3d4f5",
]


def _apply_dark_style(fig, ax) -> None:
    fig.patch.set_facecolor(BACKGROUND)
    ax.set_facecolor(SURFACE)
    ax.tick_params(colors=TEXT_MUTED, labelsize=9)
    ax.xaxis.label.set_color(TEXT_MUTED)
    ax.yaxis.label.set_color(TEXT_MUTED)
    ax.title.set_color(TEXT_PRIMARY)
    for spine in ax.spines.values():
        spine.set_edgecolor(GRID_COLOR)
    ax.grid(color=GRID_COLOR, linestyle="--", linewidth=0.6, alpha=0.7)


def fig_to_bytes(fig) -> bytes:
    buf = BytesIO()
    fig.savefig(buf, format="png", bbox_inches="tight", dpi=130,
                facecolor=fig.get_facecolor())
    plt.close(fig)
    return buf.getvalue()



def plot_protocol_distribution(df: pd.DataFrame) -> bytes:
    """
    Pie chart of protocol breakdown.
    Wireshark equivalent: Statistics → Protocol Hierarchy
    """
    counts = df["protocol"].value_counts().head(10)
    labels = list(counts.index)          # Python list — safe for all matplotlib versions
    values = counts.values.tolist()

    fig, ax = plt.subplots(figsize=(7, 5))
    fig.patch.set_facecolor(BACKGROUND)
    ax.set_facecolor(BACKGROUND)

    wedges, texts, autotexts = ax.pie(
        values,
        labels=labels,
        autopct="%1.1f%%",
        startangle=140,
        colors=PALETTE[:len(counts)],
        pctdistance=0.82,
        wedgeprops=dict(width=0.55, edgecolor=BACKGROUND, linewidth=2),
    )
    for t in texts:
        t.set_color(TEXT_MUTED)
        t.set_fontsize(9)
    for at in autotexts:
        at.set_color(TEXT_PRIMARY)
        at.set_fontsize(8)

    ax.set_title("Protocol Distribution", color=TEXT_PRIMARY, fontsize=13,
                 fontweight="bold", pad=12)
    ax.legend(labels, loc="lower right", fontsize=8,
              labelcolor=TEXT_MUTED, facecolor=SURFACE, edgecolor=GRID_COLOR)
    return fig_to_bytes(fig)



def plot_top_src_ips(df: pd.DataFrame, top_n: int = 10) -> bytes:
    """
    Horizontal bar chart of most active source IPs.
    Wireshark equivalent: Statistics → Conversations (IPv4), sort by packets.
    """
    counts = df["src_ip"].value_counts().head(top_n)
    labels = list(counts.index[::-1])    # plain list
    values = counts.values[::-1].tolist()

    fig, ax = plt.subplots(figsize=(8, 5))
    _apply_dark_style(fig, ax)

    y_pos = list(range(len(labels)))
    bars = ax.barh(y_pos, values, color=ACCENT, edgecolor=BACKGROUND, linewidth=0.8)
    ax.set_yticks(y_pos)
    ax.set_yticklabels(labels, fontsize=8, color=TEXT_MUTED)

    for bar, val in zip(bars, values):
        ax.text(bar.get_width() + max(values) * 0.01,
                bar.get_y() + bar.get_height() / 2,
                f"{val:,}", va="center", color=TEXT_MUTED, fontsize=8)

    ax.set_xlabel("Packet Count", color=TEXT_MUTED, fontsize=9)
    ax.set_title(f"Top {top_n} Source IP Addresses", color=TEXT_PRIMARY,
                 fontsize=13, fontweight="bold")
    fig.tight_layout()
    return fig_to_bytes(fig)



def plot_top_dst_ips(df: pd.DataFrame, top_n: int = 10) -> bytes:
    """
    Horizontal bar chart of most contacted destination IPs.
    Wireshark equivalent: Statistics → Conversations → IPv4 (Bytes B→A).
    """
    counts = df["dst_ip"].value_counts().head(top_n)
    labels = list(counts.index[::-1])
    values = counts.values[::-1].tolist()

    fig, ax = plt.subplots(figsize=(8, 5))
    _apply_dark_style(fig, ax)

    y_pos = list(range(len(labels)))
    bars = ax.barh(y_pos, values, color=ACCENT2, edgecolor=BACKGROUND, linewidth=0.8)
    ax.set_yticks(y_pos)
    ax.set_yticklabels(labels, fontsize=8, color=TEXT_MUTED)

    for bar, val in zip(bars, values):
        ax.text(bar.get_width() + max(values) * 0.01,
                bar.get_y() + bar.get_height() / 2,
                f"{val:,}", va="center", color=TEXT_MUTED, fontsize=8)

    ax.set_xlabel("Packet Count", color=TEXT_MUTED, fontsize=9)
    ax.set_title(f"Top {top_n} Destination IP Addresses", color=TEXT_PRIMARY,
                 fontsize=13, fontweight="bold")
    fig.tight_layout()
    return fig_to_bytes(fig)



def plot_top_dst_ports(df: pd.DataFrame, top_n: int = 15) -> bytes:
    """
    Bar chart of most targeted destination ports.
    Wireshark equivalent: Statistics → Endpoints or 'tcp.dstport == X'.
    """
    port_df = df[df["dst_port"].notna()].copy()
    port_df["dst_port"] = port_df["dst_port"].astype(int).astype(str)
    counts = port_df["dst_port"].value_counts().head(top_n)

    labels = list(counts.index)          # plain string list
    values = counts.values.tolist()

    colors = [ACCENT3 if int(p) not in
              [80, 443, 53, 22, 25, 110, 143, 8080] else ACCENT
              for p in labels]

    fig, ax = plt.subplots(figsize=(9, 5))
    _apply_dark_style(fig, ax)

    x_pos = list(range(len(labels)))
    bars = ax.bar(x_pos, values, color=colors, edgecolor=BACKGROUND, linewidth=0.8)
    ax.set_xticks(x_pos)
    ax.set_xticklabels(labels, fontsize=8, color=TEXT_MUTED)

    for bar, val in zip(bars, values):
        ax.text(bar.get_x() + bar.get_width() / 2,
                bar.get_height() + max(values) * 0.01,
                f"{val:,}", ha="center", color=TEXT_MUTED, fontsize=7.5)

    ax.set_xlabel("Destination Port", color=TEXT_MUTED, fontsize=9)
    ax.set_ylabel("Packet Count", color=TEXT_MUTED, fontsize=9)
    ax.set_title(f"Top {top_n} Destination Ports  (red = unusual port)",
                 color=TEXT_PRIMARY, fontsize=13, fontweight="bold")
    fig.tight_layout()
    return fig_to_bytes(fig)



def plot_traffic_over_time(df: pd.DataFrame, freq: str = "1s") -> bytes:
    """
    Line chart of packet count per time interval.
    Wireshark equivalent: Statistics → IO Graph.
    """
    ts = df.set_index("timestamp").resample(freq)["length"]
    pkt_count = ts.count()
    byte_sum  = ts.sum()

    # Convert index to numpy datetime64 — required for old matplotlib + pandas 2.x
    time_arr = pkt_count.index.to_numpy()
    pkt_arr  = pkt_count.values.astype(float)
    byte_arr = byte_sum.values.astype(float)

    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(10, 6), sharex=True)
    _apply_dark_style(fig, ax1)
    _apply_dark_style(fig, ax2)

    ax1.fill_between(time_arr, pkt_arr, color=ACCENT, alpha=0.6, linewidth=0)
    ax1.plot(time_arr, pkt_arr, color=ACCENT, linewidth=1)
    ax1.set_ylabel("Packets / interval", color=TEXT_MUTED, fontsize=9)
    ax1.set_title("Network Traffic Over Time  (IO Graph)", color=TEXT_PRIMARY,
                  fontsize=13, fontweight="bold")

    ax2.fill_between(time_arr, byte_arr, color=ACCENT2, alpha=0.5, linewidth=0)
    ax2.plot(time_arr, byte_arr, color=ACCENT2, linewidth=1)
    ax2.set_ylabel("Bytes / interval", color=TEXT_MUTED, fontsize=9)
    ax2.set_xlabel("Time (UTC)", color=TEXT_MUTED, fontsize=9)

    try:
        ax2.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M:%S"))
        fig.autofmt_xdate(rotation=30, ha="right")
    except Exception:
        pass

    fig.tight_layout(h_pad=0.4)
    return fig_to_bytes(fig)



def plot_internal_vs_external(df: pd.DataFrame) -> bytes:
    """
    Grouped bar chart: private vs public IP traffic.
    Wireshark equivalent: filter 'ip.src == 192.168.0.0/16'.
    """
    src_counts = df["src_ip_type"].value_counts()
    dst_counts = df["dst_ip_type"].value_counts()

    categories = sorted(set(src_counts.index.tolist()) | set(dst_counts.index.tolist()))
    src_vals = [int(src_counts.get(c, 0)) for c in categories]
    dst_vals = [int(dst_counts.get(c, 0)) for c in categories]
    x = list(range(len(categories)))

    fig, ax = plt.subplots(figsize=(8, 5))
    _apply_dark_style(fig, ax)

    width = 0.35
    ax.bar([i - width/2 for i in x], src_vals, width,
           label="Source IPs", color=ACCENT, edgecolor=BACKGROUND, linewidth=0.7)
    ax.bar([i + width/2 for i in x], dst_vals, width,
           label="Destination IPs", color=ACCENT2, edgecolor=BACKGROUND, linewidth=0.7)

    ax.set_xticks(x)
    ax.set_xticklabels(categories, color=TEXT_MUTED, fontsize=9)
    ax.set_ylabel("Packet Count", color=TEXT_MUTED, fontsize=9)
    ax.set_title("Internal vs External Traffic", color=TEXT_PRIMARY,
                 fontsize=13, fontweight="bold")
    ax.legend(fontsize=9, labelcolor=TEXT_MUTED, facecolor=SURFACE,
              edgecolor=GRID_COLOR)
    fig.tight_layout()
    return fig_to_bytes(fig)



def plot_tcp_flags(df: pd.DataFrame) -> bytes:
    """
    Horizontal bar chart of TCP flag combinations.
    Wireshark equivalent: tcp.flags.syn==1 / Expert Info.
    """
    tcp_df = df[(df["protocol"] == "TCP") & (df["tcp_flags"] != "N/A")].copy()
    if tcp_df.empty:
        fig, ax = plt.subplots(figsize=(6, 3))
        _apply_dark_style(fig, ax)
        ax.text(0.5, 0.5, "No TCP traffic in capture", ha="center", va="center",
                color=TEXT_MUTED, fontsize=12)
        ax.set_title("TCP Flag Distribution", color=TEXT_PRIMARY, fontsize=13)
        return fig_to_bytes(fig)

    counts = tcp_df["tcp_flags"].value_counts().head(12)
    labels = list(counts.index[::-1])    # plain list
    values = counts.values[::-1].tolist()

    fig, ax = plt.subplots(figsize=(9, 5))
    _apply_dark_style(fig, ax)

    palette = [ACCENT, ACCENT2, ACCENT3, "#d2a8ff", "#ffa657", "#79c0ff"] * 3
    y_pos = list(range(len(labels)))
    ax.barh(y_pos, values, color=palette[:len(labels)],
            edgecolor=BACKGROUND, linewidth=0.7)
    ax.set_yticks(y_pos)
    ax.set_yticklabels(labels, fontsize=9, color=TEXT_MUTED)

    ax.set_xlabel("Packet Count", color=TEXT_MUTED, fontsize=9)
    ax.set_title("TCP Flag Distribution", color=TEXT_PRIMARY,
                 fontsize=13, fontweight="bold")
    fig.tight_layout()
    return fig_to_bytes(fig)



def plot_packet_size_distribution(df: pd.DataFrame) -> bytes:
    """
    Histogram of packet sizes.
    Wireshark equivalent: Statistics → Packet Lengths.
    """
    fig, ax = plt.subplots(figsize=(9, 4))
    _apply_dark_style(fig, ax)

    # Convert to plain numpy array — avoids old matplotlib/pandas 2.x crash
    sizes = df["length"].clip(upper=1500).to_numpy().astype(float)
    ax.hist(sizes, bins=40, color=ACCENT, alpha=0.75,
            edgecolor=BACKGROUND, linewidth=0.5)

    ax.axvline(64,   color=ACCENT3,  linestyle="--", linewidth=1.2,
               label="Min Ethernet (64 B)")
    ax.axvline(1500, color="#d2a8ff", linestyle="--", linewidth=1.2,
               label="Max Ethernet (1500 B)")
    ax.set_xlabel("Packet Size (bytes)", color=TEXT_MUTED, fontsize=9)
    ax.set_ylabel("Count", color=TEXT_MUTED, fontsize=9)
    ax.set_title("Packet Size Distribution", color=TEXT_PRIMARY,
                 fontsize=13, fontweight="bold")
    ax.legend(fontsize=8, labelcolor=TEXT_MUTED, facecolor=SURFACE,
              edgecolor=GRID_COLOR)
    fig.tight_layout()
    return fig_to_bytes(fig)



def plot_top_dns_queries(df: pd.DataFrame, top_n: int = 15) -> bytes:
    """
    Horizontal bar chart of most queried domain names.
    Wireshark equivalent: dns.flags.response==0, then Statistics → DNS.
    """
    dns_df = df[(df["dns_query"] != "N/A") & (df["dns_query"].notna())]
    if dns_df.empty:
        fig, ax = plt.subplots(figsize=(6, 3))
        _apply_dark_style(fig, ax)
        ax.text(0.5, 0.5, "No DNS queries found in capture", ha="center",
                va="center", color=TEXT_MUTED, fontsize=12)
        ax.set_title("Top DNS Queries", color=TEXT_PRIMARY, fontsize=13)
        return fig_to_bytes(fig)

    counts = dns_df["dns_query"].value_counts().head(top_n)
    labels = list(counts.index[::-1])
    values = counts.values[::-1].tolist()

    fig, ax = plt.subplots(figsize=(9, max(4, len(labels) * 0.45)))
    _apply_dark_style(fig, ax)

    y_pos = list(range(len(labels)))
    ax.barh(y_pos, values, color=ACCENT2, edgecolor=BACKGROUND, linewidth=0.7)
    ax.set_yticks(y_pos)
    ax.set_yticklabels(labels, fontsize=8, color=TEXT_MUTED)

    ax.set_xlabel("Query Count", color=TEXT_MUTED, fontsize=9)
    ax.set_title(f"Top {top_n} DNS Queries", color=TEXT_PRIMARY,
                 fontsize=13, fontweight="bold")
    fig.tight_layout()
    return fig_to_bytes(fig)



PROTOCOL_INFO = {
    "TCP": {
        "description": "Transmission Control Protocol — reliable, connection-oriented transport.",
        "security_note": "Watch for SYN floods, RST injections, and unusual flag combinations. "
                         "Port scans often generate many SYN packets with no corresponding ACK.",
        "wireshark_filter": "tcp",
    },
    "UDP": {
        "description": "User Datagram Protocol — connectionless, low-overhead transport.",
        "security_note": "Used for DNS, DHCP, VoIP. Large UDP packets to unusual ports "
                         "may indicate data exfiltration or amplification DDoS.",
        "wireshark_filter": "udp",
    },
    "DNS": {
        "description": "Domain Name System — resolves human-readable names to IP addresses.",
        "security_note": "DNS tunnelling hides data in DNS queries. DGA malware generates "
                         "high volumes of random-looking domain queries.",
        "wireshark_filter": "dns",
    },
    "HTTP": {
        "description": "HyperText Transfer Protocol — unencrypted web traffic on port 80.",
        "security_note": "Because HTTP is unencrypted, credentials and content are visible "
                         "in plain text — exactly as seen in Wireshark. Always flag HTTP "
                         "auth or sensitive data in transit.",
        "wireshark_filter": "http",
    },
    "HTTPS/TLS": {
        "description": "Encrypted web traffic (TLS) on port 443.",
        "security_note": "While content is encrypted, metadata (SNI, certificate CN, "
                         "volume, timing) still reveals information. TLS to unusual ports "
                         "is suspicious.",
        "wireshark_filter": "tls",
    },
    "ICMP": {
        "description": "Internet Control Message Protocol — diagnostics (ping, traceroute).",
        "security_note": "ICMP flooding = potential DoS. ICMP tunnelling (e.g., with ptunnel) "
                         "hides C2 traffic inside ping packets. Wireshark filter: icmp.",
        "wireshark_filter": "icmp",
    },
    "ARP": {
        "description": "Address Resolution Protocol — maps IP addresses to MAC addresses.",
        "security_note": "ARP spoofing / poisoning enables MITM attacks on local networks. "
                         "Wireshark's arp filter combined with Expert Info reveals duplicate "
                         "IP-to-MAC mappings.",
        "wireshark_filter": "arp",
    },
}


def get_protocol_info(protocol: str) -> dict:
    """Return security context for a given protocol name."""
    return PROTOCOL_INFO.get(protocol, {
        "description": f"Protocol: {protocol}",
        "security_note": "No specific notes. Investigate if this protocol is unexpected "
                         "in your environment.",
        "wireshark_filter": protocol.lower(),
    })
