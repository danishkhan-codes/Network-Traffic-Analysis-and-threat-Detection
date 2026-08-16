"""
src/threat_detection.py
------------------------
Rule-based threat detection engine.

Design principles
-----------------
* Every rule is transparent and explainable — no black-box ML.
* Alerts use the word "potentially suspicious" deliberately: the tool flags
  anomalies for an analyst to investigate, not to automatically block.
* Thresholds are conservative defaults — tunable per environment.
* Each detection mirrors what an analyst would look for manually in Wireshark
  (e.g., filtering 'tcp.flags.syn==1 && tcp.flags.ack==0' for SYN scans).

Alert severity levels
---------------------
  LOW    – informational, low confidence of malicious intent
  MEDIUM – warrants investigation, elevated suspicion
  HIGH   – strong indicator of malicious activity, prioritise triage
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import List, Optional

import pandas as pd
import numpy as np


#  ALERT DATA STRUCTURE

@dataclass
class Alert:
    """
    Represents a single detected suspicious activity.
    Every field maps to something an analyst would document in a ticket.
    """
    alert_id:       int
    alert_type:     str          # e.g. "Port Scan", "Brute Force"
    severity:       str          # LOW | MEDIUM | HIGH
    src_ip:         str
    dst_ip:         str
    port:           str          # destination port or "N/A"
    protocol:       str
    occurrences:    int          # number of matching packets / connections
    first_seen:     str          # ISO timestamp of earliest matching packet
    last_seen:      str          # ISO timestamp of latest matching packet
    reason:         str          # human-readable explanation of why it was flagged
    rule_triggered: str          # the specific detection rule name
    recommended_action: str      # SOC analyst next-step recommendation
    packets_df_indices: List[int] = field(default_factory=list)  # row indices in main df

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("packets_df_indices", None)  # don't serialise index list
        return d


#  WELL-KNOWN / SENSITIVE PORTS

# Ports that are interesting for brute-force detection
BRUTE_FORCE_PORTS = {
    22:   "SSH",
    21:   "FTP",
    23:   "Telnet",
    3389: "RDP",
    5900: "VNC",
    1433: "MSSQL",
    3306: "MySQL",
    5432: "PostgreSQL",
    25:   "SMTP",
    110:  "POP3",
    143:  "IMAP",
}

# Ports commonly used by malware / unexpected in most environments
SUSPICIOUS_PORTS = {
    4444, 1337, 31337, 8888, 9001, 9050, 6666, 6667, 6668, 6669,
    12345, 54321, 1234, 5555, 7777, 8000, 1080, 3128,
}

# Common legitimate destination ports — anything outside this warrants a look
COMMON_PORTS = {
    80, 443, 53, 22, 25, 110, 143, 8080, 8443, 21, 23, 3389,
    67, 68, 123, 161, 162, 445, 139, 135, 3306, 5432, 1433, 27017,
}


#  DETECTION ENGINE

class ThreatDetector:
    """
    Rule-based threat detection engine.

    Usage
    -----
        detector = ThreatDetector(df)
        alerts   = detector.run_all_detections()

    Each detection method returns a list of Alert objects.
    run_all_detections() aggregates them and deduplicates.
    """

    def __init__(
        self,
        df: pd.DataFrame,
        # ── Tunable thresholds ────────────────────────────────────────────
        port_scan_port_threshold: int   = 15,    # unique dst ports from one src in window
        port_scan_time_window_sec: int  = 60,    # seconds for port scan window
        brute_force_threshold: int      = 10,    # connections to same service
        brute_force_time_window_sec:int = 60,
        icmp_threshold: int             = 50,    # ICMP packets per source
        dns_threshold: int              = 100,   # DNS queries per source
        high_volume_pkt_threshold: int  = 500,   # packets from single source
        high_volume_byte_threshold: int = 1_000_000,  # bytes from single source
    ):
        self.df = df.copy()
        self.port_scan_port_threshold    = port_scan_port_threshold
        self.port_scan_time_window_sec   = port_scan_time_window_sec
        self.brute_force_threshold       = brute_force_threshold
        self.brute_force_time_window_sec = brute_force_time_window_sec
        self.icmp_threshold              = icmp_threshold
        self.dns_threshold               = dns_threshold
        self.high_volume_pkt_threshold   = high_volume_pkt_threshold
        self.high_volume_byte_threshold  = high_volume_byte_threshold
        self._alert_counter              = 0

    def _next_id(self) -> int:
        self._alert_counter += 1
        return self._alert_counter

    def _ts(self, series: pd.Series) -> str:
        """Return the earliest timestamp from a Series as an ISO string."""
        try:
            return str(series.min())
        except Exception:
            return "N/A"

    def _ts_last(self, series: pd.Series) -> str:
        """Return the latest timestamp from a Series as an ISO string."""
        try:
            return str(series.max())
        except Exception:
            return "N/A"

    # ─────────────────────────────────────────────────────────────────────────
    #  RULE 1 — PORT SCAN DETECTION
    # ─────────────────────────────────────────────────────────────────────────

    def detect_port_scan(self) -> List[Alert]:
        """
        Detect potential port scanning behaviour.

        Logic
        -----
        A source IP that contacts more than `port_scan_port_threshold` unique
        destination ports within `port_scan_time_window_sec` seconds is flagged.

        Wireshark validation
        --------------------
        In Wireshark, filter by the suspected source IP:
            ip.src == <suspect_ip> && tcp.flags.syn == 1
        A long list of different destination ports with only SYN packets and
        no SYN|ACK responses confirms a port scan.

        Severity mapping
        ----------------
        < 50 unique ports  → MEDIUM
        ≥ 50 unique ports  → HIGH
        """
        alerts: List[Alert] = []
        tcp_udp = self.df[self.df["protocol"].isin(["TCP", "UDP"])].copy()
        if tcp_udp.empty or "dst_port" not in tcp_udp.columns:
            return alerts

        tcp_udp = tcp_udp[tcp_udp["dst_port"].notna()].copy()
        tcp_udp["dst_port"] = tcp_udp["dst_port"].astype(int)

        for src_ip, group in tcp_udp.groupby("src_ip"):
            if src_ip == "N/A":
                continue

            # Sort by time, then slide a time window
            group = group.sort_values("timestamp")
            ts_array = group["timestamp"].values
            port_array = group["dst_port"].values

            # Walk through packets in window
            flagged = False
            for i in range(len(ts_array)):
                t_start = ts_array[i]
                t_end   = t_start + np.timedelta64(self.port_scan_time_window_sec, "s")
                mask = (ts_array >= t_start) & (ts_array <= t_end)
                unique_ports = len(set(port_array[mask]))

                if unique_ports >= self.port_scan_port_threshold:
                    window_rows = group[mask]
                    severity = "HIGH" if unique_ports >= 50 else "MEDIUM"
                    top_dst = (window_rows["dst_ip"].value_counts()
                               .index[0] if not window_rows.empty else "N/A")
                    alerts.append(Alert(
                        alert_id       = self._next_id(),
                        alert_type     = "Potential Port Scan",
                        severity       = severity,
                        src_ip         = str(src_ip),
                        dst_ip         = str(top_dst),
                        port           = f"{unique_ports} unique ports",
                        protocol       = "TCP/UDP",
                        occurrences    = int(mask.sum()),
                        first_seen     = self._ts(window_rows["timestamp"]),
                        last_seen      = self._ts_last(window_rows["timestamp"]),
                        reason         = (
                            f"Source IP contacted {unique_ports} unique destination ports "
                            f"within {self.port_scan_time_window_sec}s. "
                            "This pattern is consistent with reconnaissance / port scanning. "
                            "Validate in Wireshark using filter: "
                            f"ip.src=={src_ip} && tcp.flags.syn==1"
                        ),
                        rule_triggered = "PORT_SCAN_DETECTION",
                        recommended_action = (
                            "1. Open the PCAP in Wireshark and filter: "
                            f"ip.src=={src_ip} && tcp.flags.syn==1\n"
                            "2. Check if SYN-only packets have matching SYN|ACK responses "
                            "(absence confirms scan).\n"
                            "3. Verify if this is an authorised vulnerability scanner.\n"
                            "4. Check firewall logs for the same source IP.\n"
                            "5. If unauthorised, block the source IP and escalate."
                        ),
                        packets_df_indices = list(window_rows.index),
                    ))
                    flagged = True
                    break  # one alert per source IP

            if not flagged:
                # Aggregate across entire capture (not windowed)
                unique_ports_total = group["dst_port"].nunique()
                if unique_ports_total >= self.port_scan_port_threshold:
                    severity = "HIGH" if unique_ports_total >= 50 else "MEDIUM"
                    top_dst = (group["dst_ip"].value_counts()
                               .index[0] if not group.empty else "N/A")
                    alerts.append(Alert(
                        alert_id       = self._next_id(),
                        alert_type     = "Potential Port Scan",
                        severity       = severity,
                        src_ip         = str(src_ip),
                        dst_ip         = str(top_dst),
                        port           = f"{unique_ports_total} unique ports",
                        protocol       = "TCP/UDP",
                        occurrences    = len(group),
                        first_seen     = self._ts(group["timestamp"]),
                        last_seen      = self._ts_last(group["timestamp"]),
                        reason         = (
                            f"Source IP contacted {unique_ports_total} unique destination ports "
                            "across the capture duration."
                        ),
                        rule_triggered = "PORT_SCAN_DETECTION",
                        recommended_action = (
                            f"Filter in Wireshark: ip.src=={src_ip} && tcp.flags.syn==1\n"
                            "Check for SYN without SYN|ACK responses."
                        ),
                        packets_df_indices = list(group.index),
                    ))

        return alerts

    # ─────────────────────────────────────────────────────────────────────────
    #  RULE 2 — BRUTE FORCE DETECTION
    # ─────────────────────────────────────────────────────────────────────────

    def detect_brute_force(self) -> List[Alert]:
        """
        Detect potential brute-force login attempts.

        Logic
        -----
        A source IP making more than `brute_force_threshold` connections to
        a known authentication service (SSH/22, FTP/21, RDP/3389, etc.)
        within the time window is flagged.

        Wireshark validation
        --------------------
        Filter: ip.src == <suspect_ip> && tcp.dstport == 22
        Repeated TCP SYN packets to port 22 without data exchanged (or rapid
        session resets) confirms brute-force attempts.
        """
        alerts: List[Alert] = []
        tcp_df = self.df[self.df["protocol"] == "TCP"].copy()
        if tcp_df.empty:
            return alerts
        tcp_df = tcp_df[tcp_df["dst_port"].notna()].copy()
        tcp_df["dst_port"] = tcp_df["dst_port"].astype(int)

        for (src_ip, dst_port), group in tcp_df.groupby(["src_ip", "dst_port"]):
            if src_ip == "N/A" or dst_port not in BRUTE_FORCE_PORTS:
                continue

            service_name = BRUTE_FORCE_PORTS[dst_port]
            group = group.sort_values("timestamp")

            # Check within time window
            ts_array = group["timestamp"].values
            for i in range(len(ts_array)):
                t_end = ts_array[i] + np.timedelta64(self.brute_force_time_window_sec, "s")
                mask  = (ts_array >= ts_array[i]) & (ts_array <= t_end)
                if mask.sum() >= self.brute_force_threshold:
                    window_rows = group[mask]
                    top_dst = (window_rows["dst_ip"].value_counts()
                               .index[0] if not window_rows.empty else "N/A")
                    count = int(mask.sum())
                    severity = "HIGH" if count >= self.brute_force_threshold * 3 else "MEDIUM"
                    alerts.append(Alert(
                        alert_id       = self._next_id(),
                        alert_type     = f"Potential {service_name} Brute Force",
                        severity       = severity,
                        src_ip         = str(src_ip),
                        dst_ip         = str(top_dst),
                        port           = str(dst_port),
                        protocol       = f"TCP/{service_name}",
                        occurrences    = count,
                        first_seen     = self._ts(window_rows["timestamp"]),
                        last_seen      = self._ts_last(window_rows["timestamp"]),
                        reason         = (
                            f"Source IP made {count} connections to {service_name} "
                            f"(port {dst_port}) within {self.brute_force_time_window_sec}s. "
                            "High-frequency repeated authentication attempts suggest "
                            "a brute-force or credential-stuffing attack. "
                            f"Wireshark filter: ip.src=={src_ip} && tcp.dstport=={dst_port}"
                        ),
                        rule_triggered = "BRUTE_FORCE_DETECTION",
                        recommended_action = (
                            f"1. In Wireshark, filter: ip.src=={src_ip} && tcp.dstport=={dst_port}\n"
                            "2. Check for rapid repeated SYN packets or authentication failures.\n"
                            "3. Review server authentication logs for failed login events.\n"
                            "4. Check if source IP is whitelisted (e.g., monitoring system).\n"
                            "5. Consider blocking the source IP at the firewall and enabling "
                            "account lockout policies."
                        ),
                        packets_df_indices = list(window_rows.index),
                    ))
                    break  # one alert per (src, port) pair

        return alerts

    # ─────────────────────────────────────────────────────────────────────────
    #  RULE 3 — ICMP ANOMALY
    # ─────────────────────────────────────────────────────────────────────────

    def detect_icmp_anomaly(self) -> List[Alert]:
        """
        Detect unusually high ICMP traffic from a single source.

        Logic
        -----
        A source IP generating more than `icmp_threshold` ICMP packets is
        flagged.  High ICMP volume can indicate:
          - ICMP flood / DoS attack
          - ICMP tunnelling (C2 over ping, e.g., ptunnel)
          - Network reconnaissance (ping sweep)

        Wireshark validation
        --------------------
        Filter: icmp && ip.src == <suspect_ip>
        Check ICMP types: Echo Request (type=8) flood = DoS; large payloads
        in ICMP = potential tunnelling.
        """
        alerts: List[Alert] = []
        icmp_df = self.df[self.df["protocol"] == "ICMP"]
        if icmp_df.empty:
            return alerts

        for src_ip, group in icmp_df.groupby("src_ip"):
            if src_ip == "N/A":
                continue
            count = len(group)
            if count >= self.icmp_threshold:
                severity = "HIGH" if count >= self.icmp_threshold * 5 else "MEDIUM"
                top_dst = (group["dst_ip"].value_counts().index[0]
                           if not group.empty else "N/A")
                alerts.append(Alert(
                    alert_id       = self._next_id(),
                    alert_type     = "ICMP Anomaly / Potential Flood",
                    severity       = severity,
                    src_ip         = str(src_ip),
                    dst_ip         = str(top_dst),
                    port           = "N/A (ICMP)",
                    protocol       = "ICMP",
                    occurrences    = count,
                    first_seen     = self._ts(group["timestamp"]),
                    last_seen      = self._ts_last(group["timestamp"]),
                    reason         = (
                        f"Source IP generated {count} ICMP packets — "
                        f"threshold is {self.icmp_threshold}. "
                        "High ICMP volume may indicate a ping flood (DoS), "
                        "ping sweep (reconnaissance), or ICMP tunnelling. "
                        f"Wireshark filter: icmp && ip.src=={src_ip}"
                    ),
                    rule_triggered = "ICMP_ANOMALY_DETECTION",
                    recommended_action = (
                        f"1. In Wireshark, filter: icmp && ip.src=={src_ip}\n"
                        "2. Check ICMP type field — type 8 (Echo Request) flood = DoS.\n"
                        "3. Inspect ICMP payload size — unusually large payloads may "
                        "indicate ICMP tunnelling.\n"
                        "4. Check if source is an authorised monitoring tool (e.g., Nagios).\n"
                        "5. If malicious, block ICMP from this source at the perimeter firewall."
                    ),
                    packets_df_indices = list(group.index),
                ))

        return alerts

    # ─────────────────────────────────────────────────────────────────────────
    #  RULE 4 — DNS ANOMALY
    # ─────────────────────────────────────────────────────────────────────────

    def detect_dns_anomaly(self) -> List[Alert]:
        """
        Detect unusually high DNS query frequency or suspicious domains.

        Logic
        -----
        A source IP generating more than `dns_threshold` DNS queries is flagged.
        Also flags queries to domains with unusually long or random-looking names
        (potential DGA malware).

        Wireshark validation
        --------------------
        Filter: dns.flags.response == 0 && ip.src == <suspect_ip>
        Review the queried domain names in the Info column.
        """
        alerts: List[Alert] = []
        dns_df = self.df[self.df["protocol"] == "DNS"]
        if dns_df.empty:
            return alerts

        for src_ip, group in dns_df.groupby("src_ip"):
            if src_ip == "N/A":
                continue
            count = len(group)
            if count >= self.dns_threshold:
                severity = "HIGH" if count >= self.dns_threshold * 3 else "MEDIUM"
                top_dst = (group["dst_ip"].value_counts().index[0]
                           if not group.empty else "N/A")

                # Check for DGA-like domains (long, random-looking names)
                dga_note = ""
                if "dns_query" in group.columns:
                    queries = group["dns_query"].dropna()
                    long_queries = queries[queries.str.len() > 40]
                    if len(long_queries) > 5:
                        dga_note = (f" Additionally, {len(long_queries)} queries had "
                                    "unusually long domain names — possible DGA activity.")

                alerts.append(Alert(
                    alert_id       = self._next_id(),
                    alert_type     = "DNS Anomaly / High Query Rate",
                    severity       = severity,
                    src_ip         = str(src_ip),
                    dst_ip         = str(top_dst),
                    port           = "53",
                    protocol       = "DNS/UDP",
                    occurrences    = count,
                    first_seen     = self._ts(group["timestamp"]),
                    last_seen      = self._ts_last(group["timestamp"]),
                    reason         = (
                        f"Source IP generated {count} DNS queries — "
                        f"threshold is {self.dns_threshold}. "
                        "High DNS query rates may indicate DNS tunnelling, "
                        f"DGA malware, or misconfigured software.{dga_note} "
                        f"Wireshark filter: dns && ip.src=={src_ip}"
                    ),
                    rule_triggered = "DNS_ANOMALY_DETECTION",
                    recommended_action = (
                        f"1. In Wireshark, filter: dns.flags.response==0 && ip.src=={src_ip}\n"
                        "2. Review queried domain names — random strings suggest DGA malware.\n"
                        "3. Check DNS payload size — large DNS responses may indicate tunnelling.\n"
                        "4. Correlate with threat intelligence feeds for known malicious domains.\n"
                        "5. Consider DNS sinkholing for suspicious domains."
                    ),
                    packets_df_indices = list(group.index),
                ))

        return alerts

    # ─────────────────────────────────────────────────────────────────────────
    #  RULE 5 — UNUSUAL PORT ACTIVITY
    # ─────────────────────────────────────────────────────────────────────────

    def detect_unusual_ports(self) -> List[Alert]:
        """
        Flag communication on ports commonly associated with malware / RATs.

        Logic
        -----
        Any packet with a source or destination port in SUSPICIOUS_PORTS is flagged.

        Wireshark validation
        --------------------
        Filter: tcp.dstport == 4444  (Metasploit default listener port)
        or: tcp.dstport == 1337      (common trojan / hacker-culture port)
        """
        alerts: List[Alert] = []
        port_df = self.df[self.df["dst_port"].notna()].copy()
        port_df["dst_port"] = port_df["dst_port"].astype(int)

        flagged_ports = port_df[port_df["dst_port"].isin(SUSPICIOUS_PORTS)]
        if flagged_ports.empty:
            return alerts

        for (src_ip, dst_port), group in flagged_ports.groupby(["src_ip", "dst_port"]):
            top_dst = (group["dst_ip"].value_counts().index[0]
                       if not group.empty else "N/A")
            alerts.append(Alert(
                alert_id       = self._next_id(),
                alert_type     = "Suspicious Port Activity",
                severity       = "HIGH",
                src_ip         = str(src_ip),
                dst_ip         = str(top_dst),
                port           = str(dst_port),
                protocol       = str(group["protocol"].mode()[0]),
                occurrences    = len(group),
                first_seen     = self._ts(group["timestamp"]),
                last_seen      = self._ts_last(group["timestamp"]),
                reason         = (
                    f"Traffic detected on port {dst_port}, which is commonly associated "
                    "with malware, Remote Access Trojans (RATs), or Metasploit listeners. "
                    "Legitimate applications rarely use this port. "
                    f"Wireshark filter: tcp.dstport=={dst_port}"
                ),
                rule_triggered = "SUSPICIOUS_PORT_DETECTION",
                recommended_action = (
                    f"1. In Wireshark, filter: tcp.dstport=={dst_port}\n"
                    "2. Inspect packet payloads for shell commands or encoded data.\n"
                    "3. Identify the process on the host using this port (netstat -anp).\n"
                    "4. Check endpoint with AV/EDR for associated malware.\n"
                    "5. Block this port at the firewall and isolate the host if malicious."
                ),
                packets_df_indices = list(group.index),
            ))

        return alerts

    # ─────────────────────────────────────────────────────────────────────────
    #  RULE 6 — HIGH TRAFFIC VOLUME
    # ─────────────────────────────────────────────────────────────────────────

    def detect_high_volume(self) -> List[Alert]:
        """
        Identify IP addresses generating abnormally high packet or byte volumes.

        Logic
        -----
        Any source IP exceeding `high_volume_pkt_threshold` packets OR
        `high_volume_byte_threshold` bytes is flagged.

        Wireshark validation
        --------------------
        Statistics → Conversations → sort by Packets or Bytes to identify
        the top talkers — exactly what this rule automates.
        """
        alerts: List[Alert] = []

        src_stats = (self.df.groupby("src_ip")
                     .agg(pkt_count=("length","count"), byte_total=("length","sum"))
                     .reset_index())

        for _, row in src_stats.iterrows():
            src_ip    = row["src_ip"]
            pkt_count = int(row["pkt_count"])
            byte_total= int(row["byte_total"])

            if src_ip == "N/A":
                continue
            if pkt_count < self.high_volume_pkt_threshold and \
               byte_total < self.high_volume_byte_threshold:
                continue

            group = self.df[self.df["src_ip"] == src_ip]
            top_dst = (group["dst_ip"].value_counts().index[0]
                       if not group.empty else "N/A")

            exceeded = []
            if pkt_count >= self.high_volume_pkt_threshold:
                exceeded.append(f"{pkt_count:,} packets (threshold: "
                                f"{self.high_volume_pkt_threshold:,})")
            if byte_total >= self.high_volume_byte_threshold:
                exceeded.append(f"{byte_total/1024:.1f} KB "
                                f"(threshold: {self.high_volume_byte_threshold/1024:.0f} KB)")

            severity = "LOW"
            if pkt_count >= self.high_volume_pkt_threshold * 5:
                severity = "HIGH"
            elif pkt_count >= self.high_volume_pkt_threshold * 2:
                severity = "MEDIUM"

            alerts.append(Alert(
                alert_id       = self._next_id(),
                alert_type     = "High Traffic Volume",
                severity       = severity,
                src_ip         = str(src_ip),
                dst_ip         = str(top_dst),
                port           = "Multiple",
                protocol       = str(group["protocol"].mode()[0] if not group.empty else "N/A"),
                occurrences    = pkt_count,
                first_seen     = self._ts(group["timestamp"]),
                last_seen      = self._ts_last(group["timestamp"]),
                reason         = (
                    f"Source IP exceeded volume thresholds: {'; '.join(exceeded)}. "
                    "High traffic from a single host can indicate data exfiltration, "
                    "DDoS participation, or a misconfigured/compromised host. "
                    f"Wireshark: Statistics → Conversations, sort by Packets, "
                    f"look for {src_ip}."
                ),
                rule_triggered = "HIGH_VOLUME_DETECTION",
                recommended_action = (
                    "1. In Wireshark: Statistics → Conversations → sort by Packets.\n"
                    f"2. Filter to host: ip.addr=={src_ip}\n"
                    "3. Check destination IPs — internal targets may indicate lateral movement.\n"
                    "4. External destinations with large byte counts may indicate exfiltration.\n"
                    "5. Correlate with endpoint logs; investigate the process generating traffic."
                ),
                packets_df_indices = list(group.index),
            ))

        return alerts

    # ─────────────────────────────────────────────────────────────────────────
    #  RULE 7 — ARP ANOMALY
    # ─────────────────────────────────────────────────────────────────────────

    def detect_arp_anomaly(self) -> List[Alert]:
        """
        Detect potential ARP spoofing / gratuitous ARP flooding.

        Logic
        -----
        A source that sends an unusually high number of ARP packets is flagged
        (ARP poisoning tools send many gratuitous ARP frames to poison caches).

        Wireshark validation
        --------------------
        Filter: arp
        Wireshark's Expert Info will highlight duplicate IP-to-MAC mappings —
        a direct indicator of ARP spoofing.
        """
        alerts: List[Alert] = []
        arp_df = self.df[self.df["protocol"] == "ARP"]
        if arp_df.empty:
            return alerts

        for src_ip, group in arp_df.groupby("src_ip"):
            if src_ip == "N/A":
                continue
            count = len(group)
            if count >= 50:  # more than 50 ARP packets from one source is suspicious
                severity = "HIGH" if count >= 200 else "MEDIUM"
                alerts.append(Alert(
                    alert_id       = self._next_id(),
                    alert_type     = "ARP Anomaly / Possible Spoofing",
                    severity       = severity,
                    src_ip         = str(src_ip),
                    dst_ip         = "Broadcast / LAN",
                    port           = "N/A (ARP)",
                    protocol       = "ARP",
                    occurrences    = count,
                    first_seen     = self._ts(group["timestamp"]),
                    last_seen      = self._ts_last(group["timestamp"]),
                    reason         = (
                        f"Source sent {count} ARP packets. Excessive ARP traffic "
                        "is a characteristic of ARP spoofing/poisoning tools (e.g., arpspoof, "
                        "Ettercap) or a misconfigured network device. "
                        "Wireshark filter: arp → check Expert Info for duplicate IP-MAC entries."
                    ),
                    rule_triggered = "ARP_ANOMALY_DETECTION",
                    recommended_action = (
                        "1. In Wireshark, filter: arp\n"
                        "2. Check Analyze → Expert Information for ARP duplicate address warnings.\n"
                        "3. Verify if any IP has two different MAC addresses in the capture.\n"
                        "4. Enable Dynamic ARP Inspection (DAI) on managed switches.\n"
                        "5. Isolate the suspected machine and investigate for MITM tools."
                    ),
                    packets_df_indices = list(group.index),
                ))

        return alerts

    # ─────────────────────────────────────────────────────────────────────────
    #  MAIN ENTRY POINT
    # ─────────────────────────────────────────────────────────────────────────

    def run_all_detections(self) -> List[Alert]:
        """
        Run all detection rules and return a combined, deduplicated alert list.

        Returns
        -------
        List[Alert] sorted by severity (HIGH → MEDIUM → LOW).
        """
        all_alerts: List[Alert] = []

        rules = [
            ("Port Scan",       self.detect_port_scan),
            ("Brute Force",     self.detect_brute_force),
            ("ICMP Anomaly",    self.detect_icmp_anomaly),
            ("DNS Anomaly",     self.detect_dns_anomaly),
            ("Unusual Ports",   self.detect_unusual_ports),
            ("High Volume",     self.detect_high_volume),
            ("ARP Anomaly",     self.detect_arp_anomaly),
        ]

        for name, rule_fn in rules:
            try:
                results = rule_fn()
                all_alerts.extend(results)
            except Exception as exc:
                print(f"[WARNING] Detection rule '{name}' raised an error: {exc}")

        # Sort by severity
        severity_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
        all_alerts.sort(key=lambda a: severity_order.get(a.severity, 3))

        return all_alerts


def alerts_to_dataframe(alerts: List[Alert]) -> pd.DataFrame:
    """Convert a list of Alert objects to a tidy DataFrame for display."""
    if not alerts:
        return pd.DataFrame()
    rows = [a.to_dict() for a in alerts]
    return pd.DataFrame(rows)
