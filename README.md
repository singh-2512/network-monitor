# Network Security Monitor

Two small Scapy scripts for a Linux lab network: one raises an alert when a single source sends a
burst of packets, the other detects ARP spoofing (a common man-in-the-middle technique).

## Scripts

| Script | What it does |
|---|---|
| `packet_sniffer.py` | Captures IP packets on `eth0`, labels each as TCP, UDP or ICMP, and counts packets per source IP in a 5-second window. More than 10 packets from one source in that window prints a flood alert. |
| `arp_monitor.py` | Watches ARP replies, learns which MAC address each IP belongs to, and alerts when a known IP suddenly answers from a different MAC. |

Both scripts listen on `eth0`. To use another interface, change the `iface` argument at the bottom
of the script.

## Requirements

- Linux (tested on Kali)
- Python 3 and Scapy
- Root privileges for packet capture

```bash
sudo pip3 install scapy --break-system-packages
```

## Usage

```bash
sudo python3 packet_sniffer.py     # per-source packet-rate alerts
sudo python3 arp_monitor.py        # ARP spoofing detection
```

## Example output

```
[OK]    ICMP | 172.24.210.53 --> 142.250.182.14 | count: 3
[ALERT] ICMP flood from 172.24.210.53 --> 142.250.182.14 | 11 packets in 2.3s
```

```
[LEARNED]  192.168.1.1 is at aa:bb:cc:dd:ee:ff
[ALERT] ARP Spoofing detected!
        IP       : 192.168.1.1
        Known MAC: aa:bb:cc:dd:ee:ff
        New MAC  : 11:22:33:44:55:66
        Possible MITM attack!
```

## Limits

- The flood check is a fixed per-source threshold. It does not track destination ports, so it does
  not detect port scans, and it cannot tell a distributed attack from normal busy traffic.
- The ARP check trusts the first MAC it sees for each IP. If the attacker answers first, the
  attacker's MAC becomes the trusted one.

Only run these on networks you own or are authorised to monitor.
