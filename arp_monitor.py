from scapy.all import sniff, ARP

# Our memory: stores { ip: mac } mappings we've seen
arp_table = {}

def detect_arp_spoof(packet):
    if not packet.haslayer(ARP):
        return

    # ARP op=2 means it's a reply ("I have this IP, here's my MAC")
    if packet[ARP].op != 2:
        return

    sender_ip  = packet[ARP].psrc   # IP the sender claims to have
    sender_mac = packet[ARP].hwsrc  # MAC address of the sender

    # First time we're seeing this IP — just record it and move on
    if sender_ip not in arp_table:
        arp_table[sender_ip] = sender_mac
        print(f"[LEARNED]  {sender_ip} is at {sender_mac}")
        return

    # We've seen this IP before — check if the MAC matches
    known_mac = arp_table[sender_ip]

    if known_mac != sender_mac:
        print(f"[ALERT] ARP Spoofing detected!")
        print(f"        IP       : {sender_ip}")
        print(f"        Known MAC: {known_mac}")
        print(f"        New MAC  : {sender_mac}")
        print(f"        Possible MITM attack!\n")
    else:
        print(f"[OK]    {sender_ip} --> {sender_mac} (consistent)")

print("=" * 55)
print("  ARP Spoof Monitor")
print("  Watching for MITM attacks on eth0...")
print("=" * 55 + "\n")

sniff(iface="eth0", filter="arp", prn=detect_arp_spoof, store=False)
