from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP
from collections import Counter
import matplotlib.pyplot as plt

#Counter to store protocol statistics
protocol_count = Counter()

#Function to analyze each packet
def analyze_packet(packet):
    if IP in packet:
        src = packet[IP].src
        dst = packet[IP].dst
        print(f"Source: {src}  -->  Destination: {dst}")
        
        if TCP in packet:
            protocol_count["TCP"] += 1
            print("Protocol: TCP")
        elif UDP in packet:
            protocol_count["UDP"] += 1
            print("Protocol: UDP")
        else:
            protocol_count["Other"] += 1
            print("Protocol: Other")
        
        print("-" * 50)

print("Capturing 50 packets... Please browse the internet to generate traffic.\n")

#Capture 50 packets
sniff(prn=analyze_packet, count=50)

print("\nPacket Capture Complete!\n")
print("Protocol Distribution:")
print(protocol_count)

#Visualization
labels = list(protocol_count.keys())
values = list(protocol_count.values())
plt.bar(labels, values)
plt.xlabel("Protocol")
plt.ylabel("Packet Count")
plt.title("Network Protocol Distribution")
plt.show()