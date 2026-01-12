# TCP SYN Scan using Scapy library
# coding: utf-8

import sys 
from scapy.all import IP, TCP, sr1

target_ip = sys.argv[1]
target_port = int(sys.argv[2])

# Creating SYN packet 
syn_packet = IP(dst=target_ip)/TCP(dport=target_port, flags='S')

# Send the packet and wait for a response
response_packet = sr1(syn_packet)

# If we receive a SYN/ACK packet, it means the port is open
if (response_packet.haslayer(TCP) and 
    response_packet[TCP].flags == "SA"):
    print(f"Port {target_port} is open :0")
else:
    print(f"Port {target_port} is closed :()")


