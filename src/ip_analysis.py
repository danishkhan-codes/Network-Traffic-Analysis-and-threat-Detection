"""
src/ip_analysis.py
------------------
IP address and port enrichment, communication matrix, and anomaly highlights.

Provides functions that go deeper than raw packet counts — helping analysts
understand WHO is talking to WHOM, and whether that communication is expected.

Wireshark parallel
------------------
These analyses mirror what you'd do in Wireshark via:
  - Statistics → Conversations (IPv4) — to see all IP pairs and their volumes
  - Statistics → Endpoints       — to see per-IP totals
  - Statistics → Service Response Time — to check port-service mapping
"""

import pandas as pd
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
from io import BytesIO
from typing import Tuple

from src.packet_parser import classify_ip, PORT_SERVICE_MAP

# ── Reuse the same dark palette from traffic_analysis ────────────────────────
BACKGROUND   = "#0d1117"
SURFACE      = "#161b22"
ACCENT       = "#58a6ff"
ACCENT2      = "#3fb950"
ACCENT3      = "#f78166"
TEXT_PRIMARY = "#e6edf3"
TEXT_MUTED   = "#8b949e"
GRID_COLOR   = "#21262d"
PALETTE = ["#58a6ff","#3fb950","#f78166","#d2a8ff","#ffa657",
           "#79c0ff","#56d364","#ff7b72","#a5d6ff","#b3d4f5"]


def _apply_dark(fig, ax) -> None:
    fig.patch.set_facecolor(BACKGROUND)
    ax.set_facecolor(SURFACE)
    ax.tick_params(colors=TEXT_MUTED, labelsize=9)
    ax.xaxis.label.set_color(TEXT_MUTED)
    ax.yaxis.label.set_color(TEXT_MUTED)
    ax.title.set_color(TEXT_PRIMARY)
    for spine in ax.spines.values():
        spine.set_edgecolor(GRID_COLOR)
    ax.grid(color=GRID_COLOR, linestyle="--", linewidth=0.5, alpha=0.6)


def _to_bytes(fig) -> bytes:
    buf = BytesIO()
    fig.savefig(buf, format="png", bbox_inches="tight", dpi=130,
                facecolor=fig.get_facecolor())
    plt.close(fig)
    return buf.getvalue()


#  IP SUMMARY TABLE

def get_ip_summary(df: pd.DataFrame) -> pd.DataFrame:
    """
    Build a per-IP summary table showing traffic volume, type, and role.

    Equivalent to Wireshark's Statistics → Endpoints (IPv4 tab).
    """
    # Source IP stats
    src = (df.groupby("src_ip")
             .agg(
                 packets_sent   = ("length", "count"),
                 bytes_sent     = ("length", "sum"),
                 first_seen     = ("timestamp", "min"),
                 last_seen      = ("timestamp", "max"),
             )
             .reset_index()
             .rename(columns={"src_ip": "ip_address"}))

    # Destination IP stats
    dst = (df.groupby("dst_ip")
             .agg(
                 packets_received = ("length", "count"),
                 bytes_received   = ("length", "sum"),
             )
             .reset_index()
             .rename(columns={"dst_ip": "ip_address"}))

    summary = src.merge(dst, on="ip_address", how="outer").fillna(0)
    summary["ip_type"]       = summary["ip_address"].apply(classify_ip)
    summary["packets_total"] = (summary["packets_sent"].astype(int) +
                                summary["packets_received"].astype(int))
    summary["bytes_total"]   = (summary["bytes_sent"].astype(int) +
                                summary["bytes_received"].astype(int))

    return (summary
            .sort_values("packets_total", ascending=False)
            .reset_index(drop=True))


#  PORT SUMMARY TABLE

def get_port_summary(df: pd.DataFrame) -> pd.DataFrame:
    """
    Build a summary of destination port activity.

    Wireshark equivalent: Statistics → Endpoints → TCP/UDP tab (Port column).
    """
    port_df = df[df["dst_port"].notna()].copy()
    port_df["dst_port"] = port_df["dst_port"].astype(int)

    summary = (port_df.groupby(["dst_port", "protocol"])
               .agg(
                   packet_count  = ("length", "count"),
                   byte_total    = ("length", "sum"),
                   unique_src_ips= ("src_ip", "nunique"),
               )
               .reset_index()
               .sort_values("packet_count", ascending=False)
               .reset_index(drop=True))

    summary["service"]     = summary["dst_port"].apply(
        lambda p: PORT_SERVICE_MAP.get(int(p), "Unknown"))
    summary["is_unusual"]  = ~summary["dst_port"].isin(
        [80, 443, 53, 22, 25, 110, 143, 8080, 8443, 21, 23, 3389,
         67, 68, 123, 161, 445, 139, 135, 3306, 5432, 1433])

    return summary


#  COMMUNICATION PAIRS

def get_communication_pairs(df: pd.DataFrame, top_n: int = 20) -> pd.DataFrame:
    """
    Build a table of the most active (src_ip, dst_ip) conversation pairs.

    Wireshark equivalent: Statistics → Conversations → IPv4 tab.
    This is one of the first things a SOC analyst checks — who is talking
    to whom, and how much data is flowing between them.
    """
    pairs = (df.groupby(["src_ip", "dst_ip"])
               .agg(
                   packets    = ("length", "count"),
                   bytes      = ("length", "sum"),
                   protocols  = ("protocol", lambda x: "/".join(sorted(x.unique()))),
                   first_seen = ("timestamp", "min"),
                   last_seen  = ("timestamp", "max"),
               )
               .reset_index()
               .sort_values("packets", ascending=False)
               .head(top_n)
               .reset_index(drop=True))

    pairs["src_type"] = pairs["src_ip"].apply(classify_ip)
    pairs["dst_type"] = pairs["dst_ip"].apply(classify_ip)
    return pairs


#  UNUSUAL PORT FLAGGING

COMMON_PORTS = {
    80, 443, 53, 22, 25, 110, 143, 8080, 8443, 21, 23, 3389,
    67, 68, 123, 161, 162, 445, 139, 135, 3306, 5432, 1433, 27017,
}

def get_unusual_port_traffic(df: pd.DataFrame) -> pd.DataFrame:
    """
    Return packets destined for ports outside the common/expected port list.

    In Wireshark you would do this with: !(tcp.dstport in {80 443 53 22 25 ...})
    Unusual ports can indicate:
      - Malware using non-standard ports for C2
      - Services running on unexpected ports
      - Data exfiltration through uncommon channels
    """
    port_df = df[df["dst_port"].notna()].copy()
    port_df["dst_port"] = port_df["dst_port"].astype(int)
    unusual = port_df[~port_df["dst_port"].isin(COMMON_PORTS)]

    if unusual.empty:
        return pd.DataFrame()

    summary = (unusual.groupby(["src_ip", "dst_ip", "dst_port", "protocol"])
               .agg(packets=("length","count"), bytes=("length","sum"))
               .reset_index()
               .sort_values("packets", ascending=False)
               .reset_index(drop=True))

    summary["service"] = summary["dst_port"].apply(
        lambda p: PORT_SERVICE_MAP.get(int(p), "Unknown / Suspicious"))
    return summary


#  CHART — COMMUNICATION HEATMAP  (Seaborn)

def plot_communication_heatmap(df: pd.DataFrame, top_n: int = 10) -> bytes:
    """
    Seaborn heatmap of traffic volume between top IP pairs.

    Wireshark equivalent: Statistics → Conversations matrix view.
    Dense heatmap cells reveal unexpected communication patterns — e.g.,
    a workstation talking heavily to an external IP it has never contacted before.
    """
    top_src = df["src_ip"].value_counts().head(top_n).index.tolist()
    top_dst = df["dst_ip"].value_counts().head(top_n).index.tolist()

    filtered = df[df["src_ip"].isin(top_src) & df["dst_ip"].isin(top_dst)]

    if filtered.empty:
        fig, ax = plt.subplots(figsize=(6, 4))
        _apply_dark(fig, ax)
        ax.text(0.5, 0.5, "Insufficient data for heatmap",
                ha="center", va="center", color=TEXT_MUTED)
        return _to_bytes(fig)

    matrix = (filtered.groupby(["src_ip","dst_ip"])["length"]
              .count()
              .unstack(fill_value=0))

    # Reindex to ensure consistent shape
    matrix = matrix.reindex(index=top_src, columns=top_dst, fill_value=0)

    fig, ax = plt.subplots(figsize=(max(8, top_n), max(5, top_n * 0.7)))
    fig.patch.set_facecolor(BACKGROUND)
    ax.set_facecolor(SURFACE)

    data = matrix.values.astype(float)
    # Pure matplotlib imshow heatmap — avoids old seaborn/pandas 2.x crash
    im = ax.imshow(data, cmap="YlOrRd", aspect="auto")

    # Annotate cells
    for i in range(data.shape[0]):
        for j in range(data.shape[1]):
            val = int(data[i, j])
            ax.text(j, i, str(val), ha="center", va="center",
                    color="white", fontsize=7)

    # Set axis tick labels
    ax.set_xticks(range(len(matrix.columns)))
    ax.set_yticks(range(len(matrix.index)))
    ax.set_xticklabels(matrix.columns, rotation=45, ha="right",
                       fontsize=8, color=TEXT_MUTED)
    ax.set_yticklabels(matrix.index, fontsize=8, color=TEXT_MUTED)

    cbar = fig.colorbar(im, ax=ax, shrink=0.8)
    cbar.ax.tick_params(colors=TEXT_MUTED)

    ax.set_title("IP Communication Heatmap (Packet Count)",
                 color=TEXT_PRIMARY, fontsize=13, fontweight="bold", pad=12)
    ax.set_xlabel("Destination IP", color=TEXT_MUTED, fontsize=9)
    ax.set_ylabel("Source IP", color=TEXT_MUTED, fontsize=9)
    for spine in ax.spines.values():
        spine.set_edgecolor(GRID_COLOR)

    fig.tight_layout()
    return _to_bytes(fig)


#  CHART — BYTES PER SOURCE IP  (Seaborn barplot)

def plot_bytes_per_src(df: pd.DataFrame, top_n: int = 10) -> bytes:
    """
    Bar chart of total bytes transmitted per source IP.
    Wireshark equivalent: Statistics → Conversations → sort by Bytes.
    """
    byte_df = (df.groupby("src_ip")["length"]
               .sum()
               .sort_values(ascending=False)
               .head(top_n)
               .reset_index())
    byte_df.columns = ["src_ip", "bytes"]
    byte_df["KB"] = byte_df["bytes"] / 1024

    # Convert to plain Python lists — avoids old matplotlib/pandas 2.x crash
    labels = byte_df["src_ip"].tolist()
    values = byte_df["KB"].tolist()
    x_pos  = list(range(len(labels)))

    fig, ax = plt.subplots(figsize=(9, 5))
    _apply_dark(fig, ax)

    bar_colors = [ACCENT, ACCENT2, ACCENT3] * (top_n // 3 + 1)
    ax.bar(x_pos, values, color=bar_colors[:len(labels)],
           edgecolor=BACKGROUND, linewidth=0.7)
    ax.set_xticks(x_pos)
    ax.set_xticklabels(labels, rotation=30, ha="right", fontsize=8, color=TEXT_MUTED)

    ax.set_xlabel("Source IP", color=TEXT_MUTED, fontsize=9)
    ax.set_ylabel("Total Bytes (KB)", color=TEXT_MUTED, fontsize=9)
    ax.set_title(f"Top {top_n} Source IPs by Data Volume",
                 color=TEXT_PRIMARY, fontsize=13, fontweight="bold")
    fig.tight_layout()
    return _to_bytes(fig)
