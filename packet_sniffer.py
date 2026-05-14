from scapy.all import sniff, IP, TCP, UDP, ICMP
from collections import defaultdict
import time

packet_count = defaultdict(int)
first_seen = defaultdict(float)

THRESHOLD = 10
TIME_WINDOW = 5

def get_protocol(packet):
    if packet.haslayer(TCP):
        return "TCP"
    elif packet.haslayer(UDP):
        return "UDP"
    elif packet.haslayer(ICMP):
        return "ICMP"
    return "OTHER"

def analyze_packet(packet):
    if not packet.haslayer(IP):
        return

    src = packet[IP].src
    dst = packet[IP].dst
    proto = get_protocol(packet)
    now = time.time()

    if packet_count[src] == 0:
        first_seen[src] = now

    packet_count[src] += 1
    elapsed = now - first_seen[src]

    if elapsed > TIME_WINDOW:
        packet_count[src] = 1
        first_seen[src] = now
        elapsed = 0

    if packet_count[src] > THRESHOLD:
        print(f"[ALERT] {proto} flood from {src} --> {dst} | {packet_count[src]} packets in {elapsed:.1f}s")
    else:
        print(f"[OK]    {proto} | {src} --> {dst} | count: {packet_count[src]}")

print("=" * 55)
print("  Network Monitor — Stage 3")
print("  Watching eth0 | Threshold: 10 packets / 5 sec")
print("=" * 55 + "\n")

sniff(iface="eth0", prn=analyze_packet, store=False)
