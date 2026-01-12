# TCP CONNECT scan using Scapy library version 1 
# coding: utf-8 

import sys 
from scapy.all import IP, TCP, sr1 

target_ip = sys.argv[1]
target_port = int(sys.argv[2])

ip_layer = IP(dst=target_ip)

# Creating the SYN packet 
syn_packet = ip_layer / TCP(dport=target_port, flags='S')

# Send the SYN packet and wait for a response
print('Sending SYN packet...')
response_packet = sr1(syn_packet)
print(f'Response: {response_packet}')
print('----------------------------------')

# If SYN/ACK packet is received, send the ACK packet 
if (response_packet.haslayer(TCP) and
    response_packet[TCP].flags == 'SA'):
  tcp_layer = TCP(dport=target_port, flags='A',
                  ack=response_packet.seq + 1,
                  seq=response_packet.ack)
  ack_packet = ip_layer / tcp_layer 
  print('Sending ACK packet...')
  response_after_handshake = sr1(ack_packet, timeout=3)
  print(f'Response: {response_after_handshake}')
  print('----------------------------------')
  print(f'TCP port {target_port} is open :0')

  # To end the connection, send a FIN packet
  print('Sending FIN packet...')
  fin_tcp_layer = TCP(dport=target_port, flags='FA',
                      ack=response_packet.seq + 1,
                      seq=response_packet.ack)
  fin_packet = ip_layer / fin_tcp_layer
  response_fin_packet = sr1(fin_packet, timeout=3)
  print(f'Response: {response_fin_packet}')
  print('----------------------------------')

  # and finally, if FIN packet is received, send ACK packet
  if (response_fin_packet,haslayer(TCP) and response_fin_packet[TCP].flags == 'FA'):
    print('Sending final ACK packet to close connection...')
    ack_after_fin_tcp_layer = TCP(
      dport=target_port, flags='A',
      ack=response_fin_packet.seq + 1,
      seq=response_fin_packet.ack
    )
    ack_packet_after_fin = ip_layer / ack_after_fin_tcp_layer
    sr1(ack_packet_after_fin, timeout=3)
    print('Connection closed')
  else:
    print('Failed to close connection')

# The port is closed if we receive a RST packet
else:
  print(f'TCP port {target_port} is closed :(')

