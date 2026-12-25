# CodeAlpha_NetworkSniffer

Basic Python network packet sniffer built with **Scapy** for CodeAlpha Cybersecurity Internship (Task 1).

## What It Does
- Captures live IPv4 packets (`TCP`, `UDP`, `ICMP`, `OTHER`)
- Logs timestamps, source/destination IPs, ports, and a short payload preview to `captured_packets.txt`

## Setup & Usage
1. Install Python 3.x and Npcap (Windows).
2. Install dependencies:
   ```bash
   pip install -r requirements.txt