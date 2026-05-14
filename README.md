# Network Security Monitor

A Python-based network monitoring tool built with Scapy that detects suspicious traffic patterns and ARP spoofing attacks in real time.

## Features

- Live packet capture and IP extraction
- Protocol identification (TCP / UDP / ICMP)
- Port scan and DDoS detection via threshold-based alerting
- ARP spoofing and MITM attack detection
- Simulated attack testing script included

## Requirements

- Linux (Kali recommended)
- Python 3
- Scapy

## Installation

```bash
sudo pip3 install scapy --break-system-packages
```

## Usage

### Traffic Monitor (Port Scan / DDoS Detection)
```bash
sudo python3 sniffer.py
```

### ARP Spoof Monitor
```bash
sudo python3 arp_monitor.py
```

### Simulate an ARP Spoof Attack (for testing)
```bash
sudo python3 arp_test.py
```

## How It Works

### Traffic Analysis
Captures all IP packets on the network interface. Tracks how many packets each source IP sends within a time window. If any IP exceeds the threshold it gets flagged as suspicious.

### ARP Spoofing Detection
Builds a table of trusted IP → MAC mappings. If any IP suddenly appears with a different MAC address it means someone is sending fake ARP replies — a classic MITM attack technique.

## Demo

Normal traffic:[OK]    ICMP | 172.24.210.53 --> 142.250.182.14 | count: 3

Flood detected:[ALERT] ICMP flood from 172.24.210.53 --> 142.250.182.14 | 11 packets in 2.3s

ARP spoof detected:[LEARNED]  192.168.1.1 is at aa:bb:cc:dd:ee:ff
[ALERT] ARP Spoofing detected!
IP       : 192.168.1.1
Known MAC: aa:bb:cc:dd:ee:ff
New MAC  : 11:22:33:44:55:66
Possible MITM attack!
