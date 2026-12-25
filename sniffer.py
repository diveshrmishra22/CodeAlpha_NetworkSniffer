from datetime import datetime
from scapy.all import IP, TCP, UDP, ICMP, Raw, sniff

LOG_FILE = "captured_packets.txt"


def process_packet(packet):
    if not packet.haslayer(IP):
        return

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    protocol = "OTHER"
    ports = ""

    if packet.haslayer(TCP):
        protocol = "TCP"
        ports = f" ({packet[TCP].sport} -> {packet[TCP].dport})"
    elif packet.haslayer(UDP):
        protocol = "UDP"
        ports = f" ({packet[UDP].sport} -> {packet[UDP].dport})"
    elif packet.haslayer(ICMP):
        protocol = "ICMP"

    payload_preview = ""
    if packet.haslayer(Raw):
        raw_bytes = bytes(packet[Raw].load)[:40]
        payload_preview = f" | Payload: {raw_bytes!r}"

    line = f"[{timestamp}] {protocol} | {src_ip} -> {dst_ip}{ports}{payload_preview}"
    print(line)

    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")


if __name__ == "__main__":
    print(f"Sniffing packets... Press Ctrl+C to stop. Saving to {LOG_FILE}")
    sniff(prn=process_packet, store=False)