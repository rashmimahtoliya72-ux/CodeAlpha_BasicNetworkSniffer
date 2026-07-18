# ==========================================================
# Project    : Basic Network Sniffer
# Internship : CodeAlpha Cyber Security Internship
# Author     : Rashmi Mahtoliya
# Language   : Python
# Library    : Scapy
#
# Description:
# This program captures the first five network packets
# and displays the Timestamp, Source IP Address,
# Destination IP Address, Protocol,
# Source Port and Destination Port.
# ==========================================================

# Import the packet sniffing function
from scapy.all import sniff

# Import networking protocol layers
from scapy.layers.inet import IP, TCP, UDP, ICMP

# Import datetime module for timestamp
from datetime import datetime

# Variable to count captured packets
packet_count = 0


# Function to process each captured packet
def process_packet(packet):

    # Access the global packet counter
    global packet_count

    # Increase packet count by one
    packet_count += 1

    # Display packet number
    print("\n" + "=" * 60)
    print(f"Packet #{packet_count}")
    print("=" * 60)

    # Display current date and time
    print("Timestamp        :", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    # Check whether the packet contains an IP layer
    if IP in packet:

        # Display Source IP Address
        print("Source IP        :", packet[IP].src)

        # Display Destination IP Address
        print("Destination IP   :", packet[IP].dst)

        # Check if the packet uses TCP protocol
        if TCP in packet:

            print("Protocol         : TCP")
            print("Source Port      :", packet[TCP].sport)
            print("Destination Port :", packet[TCP].dport)

        # Check if the packet uses UDP protocol
        elif UDP in packet:

            print("Protocol         : UDP")
            print("Source Port      :", packet[UDP].sport)
            print("Destination Port :", packet[UDP].dport)

        # Check if the packet uses ICMP protocol
        elif ICMP in packet:

            print("Protocol         : ICMP")

        # Display any other protocol
        else:

            print("Protocol         : Other")

    # Display message if no IP layer is found
    else:

        print("No IP Layer Found")

    # Print separator
    print("-" * 60)


# Display project heading
print("=" * 60)
print("               BASIC NETWORK SNIFFER")
print("=" * 60)
print("Capturing the first five network packets. Please wait...\n")

# Capture and process only the first five packets
sniff(prn=process_packet, count=5)

# Display completion message
print("\n" + "=" * 60)
print("Successfully captured and analyzed the first five network packets.")
print("=" * 60)