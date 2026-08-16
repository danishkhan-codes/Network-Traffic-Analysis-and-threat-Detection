"""
src/packet_parser.py
--------------------
Parses .pcap / .pcapng files into a structured Pandas DataFrame.

Design philosophy
-----------------
Wireshark is used manually to validate packet-level behaviour during
development — an analyst opens the same .pcap in Wireshark, inspects
individual packets, and confirms that what the Python tool reports matches
what Wireshark shows.  This mirrors the real SOC analyst workflow:
  - Wireshark = deep manual inspection & ground-truth validation
  - Python    = automated, scalable analysis over thousands of packets

Primary parser  : Scapy   (pure-Python, cross-platform)
Optional parser : PyShark (wraps TShark / Wireshark CLI for richer dissection)
"""

import os
import logging
from typing import Optional

import pandas as pd

logging.basicConfig(level=logging.INFO, format="%(levelname)s | %(message)s")
log = logging.getLogger(__name__)


#  CONSTANTS

# Mapping IP protocol numbers to human-readable names (RFC 790).
# These are the same labels shown in Wireshark's Protocol column.
PROTO_MAP = {
    1:  "ICMP",
    2:  "IGMP",
    6:  "TCP",
    17: "UDP",
    41: "IPv6",
    47: "GRE",
    50: "ESP",
    51: "AH",
    89: "OSPF",
    132:"SCTP",
}

# Well-known port → service name (same as Wireshark's port-to-service mapping)
PORT_SERVICE_MAP = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 110: "POP3", 143: "IMAP", 161: "SNMP",
    443: "HTTPS", 445: "SMB", 3389: "RDP", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 1433: "MSSQL", 3306: "MySQL",
    5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB",
}


#  IP CLASSIFICATION  (RFC 1918 / RFC 5735)

def classify_ip(ip: str) -> str:
    """
    Classify an IP address as Private, Public, Loopback, etc.

    Wireshark colour-rules similarly mark private vs public IPs.
    This classification helps analysts quickly identify internal east-west
    traffic vs outbound internet communication — a key triage step.
    """
    if not ip or ip in ("", "N/A"):
        return "Unknown"
    try:
        parts = [int(p) for p in ip.split(".")]
        if len(parts) != 4:
            return "Unknown"
        if parts[0] == 127:
            return "Loopback"
        if parts[0] == 10:
            return "Private"
        if parts[0] == 172 and 16 <= parts[1] <= 31:
            return "Private"
        if parts[0] == 192 and parts[1] == 168:
            return "Private"
        if parts[0] == 169 and parts[1] == 254:
            return "Link-Local"
        if 224 <= parts[0] <= 239:
            return "Multicast"
        if ip == "255.255.255.255":
            return "Broadcast"
        return "Public"
    except Exception:
        return "Unknown"


def port_to_service(port) -> str:
    """Return service name for a port number, or 'Unknown' if not in map."""
    try:
        return PORT_SERVICE_MAP.get(int(port), "Unknown")
    except Exception:
        return "Unknown"


#  SCAPY PARSER  (primary)

def _decode_tcp_flags_scapy(flags) -> str:
    """
    Convert Scapy TCP flags to a readable string like 'SYN', 'SYN|ACK'.
    In Wireshark these appear in the Info column and TCP Flags field.
    Knowing TCP flags is fundamental for detecting SYN scans, RST floods, etc.
    """
    flag_map = [
        ("F", "FIN"), ("S", "SYN"), ("R", "RST"), ("P", "PSH"),
        ("A", "ACK"), ("U", "URG"), ("E", "ECE"), ("C", "CWR"),
    ]
    flags_str = str(flags)
    parts = [name for char, name in flag_map if char in flags_str]
    return "|".join(parts) if parts else "None"


def _parse_with_scapy(filepath: str, max_packets: int) -> pd.DataFrame:
    """
    Parse PCAP using Scapy — a pure-Python packet manipulation library.

    During development, every field extracted here was cross-validated against
    Wireshark to ensure accuracy:
      - src/dst IP  → Wireshark's Source / Destination columns
      - TCP flags   → Wireshark's TCP > Flags field
      - DNS query   → Wireshark's Domain Name System > Queries section
      - Packet size → Wireshark's Length column
    """
    from scapy.all import rdpcap, IP, IPv6, TCP, UDP, ICMP, ARP, DNS, Raw

    try:
        packets = rdpcap(filepath)
    except Exception as exc:
        raise ValueError(f"Scapy could not read '{filepath}': {exc}") from exc

    records = []
    for i, pkt in enumerate(packets):
        if i >= max_packets:
            log.warning("Packet cap (%d) reached — truncating.", max_packets)
            break
        records.append(_extract_scapy_fields(pkt))

    if not records:
        raise ValueError("File parsed but contained no usable packets.")

    return _build_dataframe(records)


def _extract_scapy_fields(pkt) -> dict:
    """Build a flat record dict from one Scapy packet."""
    from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP, DNS

    rec = {
        "timestamp":   float(pkt.time) if hasattr(pkt, "time") else 0.0,
        "src_ip":      "N/A",
        "dst_ip":      "N/A",
        "src_port":    None,
        "dst_port":    None,
        "protocol":    "Unknown",
        "length":      len(pkt),
        "tcp_flags":   "N/A",
        "dns_query":   "N/A",
        "http_host":   "N/A",
        "http_method": "N/A",
        "http_uri":    "N/A",
    }

    # ── Network layer ─────────────────────────────────────────────────────
    if IP in pkt:
        rec["src_ip"]   = pkt[IP].src
        rec["dst_ip"]   = pkt[IP].dst
        rec["protocol"] = PROTO_MAP.get(pkt[IP].proto, str(pkt[IP].proto))
    elif IPv6 in pkt:
        rec["src_ip"]   = pkt[IPv6].src
        rec["dst_ip"]   = pkt[IPv6].dst
        rec["protocol"] = "IPv6"
    elif ARP in pkt:
        rec["src_ip"]   = pkt[ARP].psrc
        rec["dst_ip"]   = pkt[ARP].pdst
        rec["protocol"] = "ARP"

    # ── Transport layer ───────────────────────────────────────────────────
    if TCP in pkt:
        rec["src_port"] = pkt[TCP].sport
        rec["dst_port"] = pkt[TCP].dport
        rec["protocol"] = "TCP"
        rec["tcp_flags"] = _decode_tcp_flags_scapy(pkt[TCP].flags)

        # Crude HTTP detection: port 80 with a Raw payload starting with HTTP verb
        if pkt[TCP].dport == 80 or pkt[TCP].sport == 80:
            if Raw in pkt:
                raw = pkt[Raw].load
                for method in (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD "):
                    if raw.startswith(method):
                        rec["protocol"]    = "HTTP"
                        rec["http_method"] = method.decode().strip()
                        lines = raw.split(b"\r\n")
                        for line in lines:
                            if line.lower().startswith(b"host:"):
                                rec["http_host"] = line[5:].decode(errors="ignore").strip()
                            if line.startswith(method):
                                parts = line.split(b" ")
                                if len(parts) >= 2:
                                    rec["http_uri"] = parts[1].decode(errors="ignore")
                        break

    elif UDP in pkt:
        rec["src_port"] = pkt[UDP].sport
        rec["dst_port"] = pkt[UDP].dport
        rec["protocol"] = "UDP"

    # ── Application layer overrides ───────────────────────────────────────
    if ICMP in pkt:
        rec["protocol"] = "ICMP"

    if DNS in pkt and pkt[DNS].qd:
        try:
            qname = pkt[DNS].qd.qname.decode("utf-8", errors="ignore").rstrip(".")
            rec["dns_query"] = qname
            rec["protocol"]  = "DNS"
        except Exception:
            pass

    return rec


#  PYSHARK PARSER  (optional — requires TShark / Wireshark installed)

def _parse_with_pyshark(filepath: str, max_packets: int) -> pd.DataFrame:
    """
    Parse PCAP using PyShark, which internally calls TShark
    (the CLI version of Wireshark).

    When PyShark is available this gives us Wireshark's full protocol
    dissector library — the exact same engine used in the Wireshark GUI.
    This is the programmatic equivalent of opening the file in Wireshark.
    """
    import pyshark

    records = []
    cap = pyshark.FileCapture(filepath, keep_packets=False)
    try:
        for i, pkt in enumerate(cap):
            if i >= max_packets:
                break
            records.append(_extract_pyshark_fields(pkt))
    finally:
        cap.close()

    if not records:
        raise ValueError("PyShark returned no packets.")

    return _build_dataframe(records)


def _extract_pyshark_fields(pkt) -> dict:
    """Build a flat record dict from one PyShark packet."""
    rec = {
        "timestamp":   float(getattr(pkt, "sniff_timestamp", 0)),
        "src_ip":      "N/A", "dst_ip":  "N/A",
        "src_port":    None,  "dst_port": None,
        "protocol":    "Unknown", "length": 0,
        "tcp_flags":   "N/A",
        "dns_query":   "N/A", "http_host":   "N/A",
        "http_method": "N/A", "http_uri":    "N/A",
    }
    try:
        rec["length"] = int(pkt.length)
    except Exception:
        pass

    if hasattr(pkt, "ip"):
        rec["src_ip"]   = getattr(pkt.ip, "src", "N/A")
        rec["dst_ip"]   = getattr(pkt.ip, "dst", "N/A")
        rec["protocol"] = PROTO_MAP.get(int(getattr(pkt.ip, "proto", 0)), "Unknown")
    elif hasattr(pkt, "arp"):
        rec["src_ip"]   = getattr(pkt.arp, "src_proto_ipv4", "N/A")
        rec["dst_ip"]   = getattr(pkt.arp, "dst_proto_ipv4", "N/A")
        rec["protocol"] = "ARP"

    if hasattr(pkt, "tcp"):
        rec["src_port"] = int(getattr(pkt.tcp, "srcport", 0))
        rec["dst_port"] = int(getattr(pkt.tcp, "dstport", 0))
        rec["protocol"] = "TCP"
        flags_hex = getattr(pkt.tcp, "flags", "0x000")
        try:
            val = int(flags_hex, 16)
            names = []
            for bit, name in [(0x002,"SYN"),(0x010,"ACK"),(0x001,"FIN"),
                               (0x004,"RST"),(0x008,"PSH"),(0x020,"URG")]:
                if val & bit:
                    names.append(name)
            rec["tcp_flags"] = "|".join(names) or "None"
        except Exception:
            rec["tcp_flags"] = flags_hex

    elif hasattr(pkt, "udp"):
        rec["src_port"] = int(getattr(pkt.udp, "srcport", 0))
        rec["dst_port"] = int(getattr(pkt.udp, "dstport", 0))
        rec["protocol"] = "UDP"

    if hasattr(pkt, "icmp"):
        rec["protocol"] = "ICMP"
    if hasattr(pkt, "dns"):
        rec["protocol"] = "DNS"
        rec["dns_query"] = getattr(pkt.dns, "qry_name", "N/A")
    if hasattr(pkt, "http"):
        rec["protocol"]    = "HTTP"
        rec["http_host"]   = getattr(pkt.http, "host",           "N/A")
        rec["http_method"] = getattr(pkt.http, "request_method", "N/A")
        rec["http_uri"]    = getattr(pkt.http, "request_uri",    "N/A")
    if hasattr(pkt, "tls"):
        rec["protocol"] = "HTTPS/TLS"

    return rec


#  DATAFRAME BUILDER

def _build_dataframe(records: list) -> pd.DataFrame:
    """
    Convert raw record dicts into a clean, consistently-typed DataFrame.

    Column schema (mirrors fields you would inspect in Wireshark):
        timestamp    – packet capture time (UTC)
        src_ip       – source IP address
        dst_ip       – destination IP address
        src_port     – source port (TCP/UDP)
        dst_port     – destination port (TCP/UDP)
        protocol     – detected protocol name
        length       – packet size in bytes
        tcp_flags    – decoded TCP control flags
        dns_query    – DNS domain name queried (DNS packets only)
        http_host    – HTTP Host header (HTTP packets only)
        http_method  – HTTP verb (GET/POST/…)
        http_uri     – HTTP request URI
        src_ip_type  – Private / Public / Loopback / …
        dst_ip_type  – Private / Public / Loopback / …
        src_service  – well-known service name for src_port
        dst_service  – well-known service name for dst_port
    """
    df = pd.DataFrame(records)

    # Timestamps
    df["timestamp"] = pd.to_datetime(df["timestamp"], unit="s", utc=True,
                                     errors="coerce")

    # Integer / numeric columns
    df["src_port"] = pd.to_numeric(df["src_port"], errors="coerce").astype("Int64")
    df["dst_port"] = pd.to_numeric(df["dst_port"], errors="coerce").astype("Int64")
    df["length"]   = pd.to_numeric(df["length"],   errors="coerce").fillna(0).astype(int)

    # String defaults
    for col in ["src_ip","dst_ip","protocol","tcp_flags",
                "dns_query","http_host","http_method","http_uri"]:
        df[col] = df[col].fillna("N/A").astype(str)

    # Derived / enrichment columns
    df["src_ip_type"] = df["src_ip"].apply(classify_ip)
    df["dst_ip_type"] = df["dst_ip"].apply(classify_ip)
    df["src_service"] = df["src_port"].apply(port_to_service)
    df["dst_service"] = df["dst_port"].apply(port_to_service)

    return df.reset_index(drop=True)


#  PUBLIC API

def parse_pcap(filepath: str, max_packets: int = 50_000,
               prefer_pyshark: bool = False) -> pd.DataFrame:
    """
    Main entry point.  Parse a .pcap / .pcapng file into a DataFrame.

    Workflow (mirrors real analyst workflow):
      1. Analyst opens file in Wireshark → validates packet content manually
      2. This function parses the same file programmatically for bulk analysis

    Parameters
    ----------
    filepath       : path to the capture file
    max_packets    : safety cap (default 50 000)
    prefer_pyshark : if True and PyShark+TShark are installed, use them
                     (gives richer protocol dissection via Wireshark engine)

    Returns
    -------
    pd.DataFrame with 16 columns — see _build_dataframe() docstring.
    """
    if not os.path.isfile(filepath):
        raise FileNotFoundError(f"Capture file not found: {filepath}")

    ext = os.path.splitext(filepath)[1].lower()
    if ext not in (".pcap", ".pcapng", ".cap"):
        raise ValueError(f"Unsupported file type '{ext}'. Use .pcap or .pcapng.")

    if prefer_pyshark:
        try:
            log.info("Trying PyShark (Wireshark/TShark engine) …")
            df = _parse_with_pyshark(filepath, max_packets)
            log.info("PyShark parsed %d packets.", len(df))
            return df
        except Exception as exc:
            log.warning("PyShark unavailable (%s). Using Scapy.", exc)

    log.info("Using Scapy parser …")
    df = _parse_with_scapy(filepath, max_packets)
    log.info("Scapy parsed %d packets.", len(df))
    return df


def get_capture_summary(df: pd.DataFrame) -> dict:
    """Return high-level summary stats for the Overview dashboard section."""
    if df is None or df.empty:
        return {}
    duration = 0.0
    try:
        duration = (df["timestamp"].max() - df["timestamp"].min()).total_seconds()
    except Exception:
        pass
    return {
        "total_packets":    len(df),
        "total_bytes":      int(df["length"].sum()),
        "unique_src_ips":   int(df["src_ip"].nunique()),
        "unique_dst_ips":   int(df["dst_ip"].nunique()),
        "unique_protocols": int(df["protocol"].nunique()),
        "capture_start":    str(df["timestamp"].min()),
        "capture_end":      str(df["timestamp"].max()),
        "duration_sec":     round(duration, 2),
        "avg_pkt_size":     round(float(df["length"].mean()), 2),
    }
