# personal_portscan

A small collection of Python + **Scapy** network security scripts:
- **TCP SYN scan** (classic “half-open” probe)
- **TCP connect-style probe** (demonstrates the TCP handshake flow)
- **ICMP sniffing via ARP spoofing** (MITM technique for learning/experimentation)

This repo is intentionally minimal: each script is a focused experiment for understanding how packets, handshakes, and spoofing work under the hood.

> ⚠️ **Ethics / Legal note**
>
> Use these tools **only on systems you own or have explicit permission to test**. Scanning or spoofing networks you don’t control can be illegal and can absolutely ruin someone’s day (including yours).

---

## What’s inside

### `tcp-syn-scan.py`
Sends a TCP SYN packet to a target port and checks the response:
- **SYN/ACK** → port is likely **open**
- otherwise → port is likely **closed** (or filtered / silently dropped)

This is the “hello world” of port scanning.

### `tcp-connect-scan.py`
A more verbose script that shows the TCP flow and prints packet responses.
It demonstrates how the client and server exchange packets during connection setup/teardown.

> Note: This script is meant as a learning tool and may behave differently across OS/firewalls. See “Limitations”.

### `sniff-icmp-by-arp-spoofing.py`
Performs ARP spoofing between a **target** and a **destination** to place the machine in the middle, then attempts to sniff ICMP traffic.

It also enables Linux IP forwarding so packets can keep flowing through your machine (otherwise you’d just DoS the victim connection).

---

## Requirements

- Python 3.9+ (3.10+ recommended)
- Scapy
- **Admin/root privileges** (raw sockets + packet crafting)
- For ARP spoofing/sniffing:
  - Linux recommended (uses `/proc/sys/net/ipv4/ip_forward`)

Install Scapy:

```bash
pip install scapy
