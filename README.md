# 🛡️ Network Traffic Analysis & Threat Detection

> A Python-based network traffic analysis and threat detection tool built as a **Junior SOC Analyst / Cybersecurity Analyst L1** portfolio project.

---

## 🔍 Project Overview

**NetWatch** is a network traffic analysis tool that processes `.pcap` and `.pcapng` packet capture files, performs automated threat detection using rule-based logic, and presents findings through a professional SOC-style dashboard.

The tool was developed using **Python** for automation and **Wireshark** for manual packet-level validation — mirroring the real workflow of a Security Operations Centre analyst.



---

## 🎯 Problem Statement

Security teams receive thousands of network packets per second. Manually analysing each one in Wireshark is not scalable. This tool bridges that gap by:

1. Automating the extraction and analysis of packet data from PCAP captures
2. Applying rule-based detection logic to flag potentially suspicious activity
3. Providing per-alert investigation guides with Wireshark filters for manual verification
4. Generating downloadable security reports for documentation

---

## ✨ Features

| Feature | Description |
|---------|-------------|
| **PCAP Parsing** | Extracts timestamp, IPs, ports, protocol, TCP flags, DNS queries, HTTP info |
| **Traffic Overview** | Total packets, bytes, unique IPs, IO graph, protocol breakdown |
| **Protocol Analysis** | TCP, UDP, DNS, HTTP, HTTPS, ICMP, ARP with security context |
| **IP & Port Analysis** | Top talkers, communication pairs, heatmap, unusual ports |
| **Threat Detection** | 7 rule-based detection rules (see Detection Rules section) |
| **Investigation View** | Per-alert SOC-style investigation with Wireshark filters |
| **Security Report** | Downloadable Markdown/text report with executive summary |
| **Dark Dashboard** | Professional Streamlit UI styled for a SOC environment |

---

## 🏗️ Architecture & Workflow

```
PCAP File
    │
    ▼
[packet_parser.py]
    Scapy reads all packets
    Extracts: IP, port, protocol, flags, DNS, HTTP
    Validates against Wireshark (manual)
    Returns: Pandas DataFrame
    │
    ▼
[traffic_analysis.py]
    Overview stats, IO graph
    Protocol distribution
    Top IPs / ports
    Matplotlib + Seaborn charts
    │
    ├──────────────────────────────────────►[ip_analysis.py]
    │                                         Communication pairs
    │                                         Heatmap
    │                                         Unusual ports
    │
    ▼
[threat_detection.py]
    7 rule-based detection rules
    Returns: List[Alert]
    │
    ▼
[report_generator.py]          [app.py — Streamlit Dashboard]
    Markdown security report        Overview | Network Analysis
    Executive summary               Threat Detection | Investigation
    Investigation details           Report | Download
    Wireshark filter appendix
```

---

## 🦈 Wireshark Integration

Wireshark was used throughout development as the **ground-truth validation tool**:

| Activity | Wireshark Role |
|----------|---------------|
| Verifying IP extraction | Compared Python output with Wireshark Source/Destination columns |
| Validating TCP flags | Cross-checked with Wireshark's TCP > Flags field |
| Confirming DNS query parsing | Verified with DNS > Queries section in Wireshark |
| Port scan detection | Validated with `tcp.flags.syn==1 && tcp.flags.ack==0` filter |
| Brute force detection | Verified with `ip.src==X && tcp.dstport==22` filter |
| Traffic IO graph | Compared with Wireshark's Statistics → IO Graph |

### Common Wireshark Filters Used

```wireshark
# Port scanning — SYN-only packets
tcp.flags.syn==1 && tcp.flags.ack==0

# SSH brute force — repeated connections to SSH
ip.src==<suspect_ip> && tcp.dstport==22

# DNS queries only (not responses)
dns.flags.response==0

# HTTP traffic
http

# ICMP only
icmp

# Traffic to/from a specific IP
ip.addr==<IP>

# Non-standard ports
!(tcp.dstport in {80 443 22 53 25 110 143 8080})

# Large packets (potential exfiltration)
frame.len > 1400
```

---

## 🔬 Detection Rules

| Rule | Trigger | Severity |
|------|---------|----------|
| **Port Scan** | Source IP contacts ≥15 unique dst ports within 60s | MEDIUM/HIGH |
| **Brute Force** | ≥10 connections to SSH/FTP/RDP/Telnet within 60s | MEDIUM/HIGH |
| **ICMP Flood** | Single source sends ≥50 ICMP packets | MEDIUM/HIGH |
| **DNS Anomaly** | Single source sends ≥100 DNS queries | MEDIUM/HIGH |
| **Suspicious Port** | Traffic on ports 4444, 1337, 31337, 6666, etc. | HIGH |
| **High Volume** | Source exceeds 500 packets or 1 MB | LOW/MEDIUM/HIGH |
| **ARP Anomaly** | Source sends ≥50 ARP packets | MEDIUM/HIGH |

> ⚠️ All detections are **potentially suspicious** — they require manual investigation before any action is taken.

---

## 🛠️ Technology Stack

| Technology | Purpose |
|------------|---------|
| **Python 3.9+** | Core application logic |
| **Scapy** | Primary PCAP parser — packet extraction |
| **PyShark** | Optional parser using Wireshark/TShark engine |
| **Pandas** | Data manipulation and analysis |
| **NumPy** | Numerical operations and array manipulation |
| **Matplotlib** | Chart generation (protocol, ports, IO graph) |
| **Seaborn** | Statistical charts (heatmap, distributions) |
| **Streamlit** | Interactive web dashboard |
| **Wireshark** | Manual packet-level validation (development tool) |

---

## 📦 Project Structure

```
network-traffic-analysis/
│
├── app.py                    ← Streamlit dashboard (main entry point)
├── requirements.txt          ← Python dependencies
├── README.md                 ← This file
├── .gitignore
│
├── src/
│   ├── __init__.py
│   ├── packet_parser.py      ← PCAP → DataFrame (Scapy + PyShark)
│   ├── traffic_analysis.py   ← Stats + Matplotlib/Seaborn charts
│   ├── threat_detection.py   ← 7 rule-based detection rules
│   ├── ip_analysis.py        ← IP/port enrichment + heatmap
│   └── report_generator.py   ← Markdown security report
│
├── data/                     ← Place sample PCAP files here
├── reports/                  ← Generated reports saved here
└── screenshots/              ← Dashboard screenshots
```

---

## ⚙️ Installation

### Prerequisites

- Python 3.9 or higher
- [Wireshark](https://www.wireshark.org/download.html) (for manual validation — optional for running the tool)
- Git

### Steps

```bash
# 1. Clone the repository
git clone https://github.com/yourusername/network-traffic-analysis.git
cd network-traffic-analysis

# 2. Create and activate a virtual environment (recommended)
python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # Linux/macOS

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the dashboard
streamlit run app.py
```

The dashboard will open at `http://localhost:8501`

---

## 🚀 How to Run

1. Open a terminal in the project directory
2. Run: `streamlit run app.py`
3. Upload a `.pcap` or `.pcapng` file using the sidebar
4. Navigate through the five dashboard tabs

### Using TShark / Wireshark (Optional)

If Wireshark is installed, enable the **"Use PyShark/TShark engine"** checkbox in the sidebar. This runs Wireshark's full dissector library programmatically for richer protocol detection.

---

## 📥 Sample PCAP Files

Use legally and safely obtained PCAP files only.

| Source | Description |
|--------|-------------|
| [Wireshark Sample Captures](https://wiki.wireshark.org/SampleCaptures) | Official test PCAPs |
| [Malware Traffic Analysis](https://www.malware-traffic-analysis.net/) | Real malware PCAPs for training |
| [NETRESEC PCAP Files](https://www.netresec.com/?page=PcapFiles) | Curated cybersecurity PCAPs |
| Your own lab | Capture from your own authorised network using Wireshark |

### Capturing Your Own Traffic (Lab Environment)

```bash
# In Wireshark:
# 1. Open Wireshark
# 2. Select your network interface
# 3. Click the blue shark fin to start capture
# 4. Generate traffic (browse a site, run nmap on your own machine, etc.)
# 5. Stop capture → File → Save As → .pcap

# Using tshark (CLI):
tshark -i <interface> -w output.pcap -c 1000
```

> ⚠️ **Legal Notice:** Only capture traffic on networks and systems you own or have explicit written permission to test.

---

## 🔎 Example Investigation

**Scenario:** Port scan detected from `192.168.1.105`

### Step 1 — Alert Received
```
Alert Type : Potential Port Scan
Severity   : MEDIUM
Source IP  : 192.168.1.105
Target     : 192.168.1.1
Ports      : 23 unique destination ports in 60s
```

### Step 2 — Wireshark Validation
Open PCAP in Wireshark and apply filter:
```
ip.src==192.168.1.105 && tcp.flags.syn==1 && tcp.flags.ack==0
```
Look for: multiple destination ports, SYN packets without SYN|ACK responses

### Step 3 — SOC Analysis
| Question | Answer |
|----------|--------|
| What happened? | Source contacted 23 unique ports in 60 seconds |
| Why suspicious? | Consistent with network reconnaissance / port scanning |
| Is it authorised? | Check if source is a known vulnerability scanner (e.g., Nessus) |
| Next step? | Review firewall logs, check source host, correlate with other activity |

### Step 4 — Recommended Action
1. Verify if `192.168.1.105` is an authorised scanner in your asset inventory
2. If unauthorised, block the IP at the perimeter firewall
3. Check if the scan succeeded — were any subsequent connections made to open ports?
4. Escalate to Tier 2 if the source is external or unknown

---

## ⚠️ Limitations

- This is a **beginner-to-intermediate** tool — not a replacement for enterprise IDS/IPS solutions
- Detection thresholds may need tuning for different network environments
- HTTP detection only applies to unencrypted port 80 traffic
- Does not decrypt TLS/HTTPS payloads
- Large PCAP files (>100 MB) may require increased memory and processing time
- Rule-based detection cannot detect sophisticated, slow, or low-volume attacks

---

## 🔮 Future Improvements

- [ ] Add GeoIP enrichment to map source IPs to countries
- [ ] Integrate with VirusTotal API for IP/domain reputation lookups
- [ ] Add YARA rule scanning for payload inspection
- [ ] Export reports as PDF
- [ ] Add PCAP file generation for testing (simulate attack scenarios)
- [ ] Machine learning baseline anomaly detection (isolation forest)
- [ ] Support for live traffic capture (streaming mode)
- [ ] Email alerting for HIGH severity detections



---

## 📄 Licence

This project is for educational purposes only. Use only on networks and systems you own or have explicit written permission to test.

---

## 👤 Author

[Your Name / GitHub Profile]
