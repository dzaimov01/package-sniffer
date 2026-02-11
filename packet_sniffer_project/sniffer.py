import socket
import struct
import sys
import argparse

# Helper function to format MAC addresses
def mac_addr_format(bytes_addr):
    return ":".join(map("{:02x}".format, bytes_addr)).upper()

# Helper function to format IPv4 addresses
def ipv4_addr_format(bytes_addr):
    return ".".join(map(str, bytes_addr))

# Function to parse Ethernet frame
def parse_ethernet_frame(data):
    # Ethernet header is 14 bytes: 6 (dest MAC) + 6 (src MAC) + 2 (EtherType)
    # The '!' indicates network byte order, '6s' for 6 bytes as string, 'H' for unsigned short
    dest_mac, src_mac, proto = struct.unpack("!6s6sH", data[:14])
    return mac_addr_format(dest_mac), mac_addr_format(src_mac), socket.ntohs(proto), data[14:]

# Function to parse IPv4 packet
def parse_ipv4_packet(data):
    # IPv4 header has a minimum length of 20 bytes.
    # The first byte contains Version and IHL (Internet Header Length)
    # The second byte contains DSCP and ECN
    # The ninth byte is TTL
    # The tenth byte is Protocol
    # The 13th to 16th bytes are Source IP
    # The 17th to 20th bytes are Destination IP
    version_ihl = data[0]
    version = version_ihl >> 4
    ihl = (version_ihl & 0xF) * 4 # Internet Header Length in bytes
    
    # '!8xBB2x4s4s' unpacks: 8 bytes ignored, B (TTL), B (Protocol), 2 bytes ignored, 4s (Source IP), 4s (Destination IP)
    ttl, proto, src_ip, dest_ip = struct.unpack("!8xBB2x4s4s", data[:20])
    
    return version, ihl, ttl, proto, ipv4_addr_format(src_ip), ipv4_addr_format(dest_ip), data[ihl:]

# Function to parse TCP segment
def parse_tcp_segment(data):
    # TCP header starts with Source Port (H), Dest Port (H), Sequence Number (L), Acknowledgement Number (L),
    # then Data Offset/Reserved/Flags (H). We only need first 14 bytes for these critical fields.
    (src_port, dest_port, sequence, acknowledgment, offset_reserved_flags) = struct.unpack("!HHLLH", data[:14])
    
    offset = (offset_reserved_flags >> 12) * 4 # Data Offset is 4 bits, multiplied by 4 to get bytes
    
    # Extract flags
    flag_urg = (offset_reserved_flags & 0x20) >> 5
    flag_ack = (offset_reserved_flags & 0x10) >> 4
    flag_psh = (offset_reserved_flags & 0x08) >> 3
    flag_rst = (offset_reserved_flags & 0x04) >> 2
    flag_syn = (offset_reserved_flags & 0x02) >> 1
    flag_fin = (offset_reserved_flags & 0x01)
    
    return src_port, dest_port, sequence, acknowledgment, flag_urg, flag_ack, flag_psh, flag_rst, flag_syn, flag_fin, data[offset:]

# Function to parse UDP segment
def parse_udp_segment(data):
    # UDP header is 8 bytes: Source Port (H), Destination Port (H), Length (H), Checksum (H)
    src_port, dest_port, size, checksum = struct.unpack("!HHHH", data[:8])
    return src_port, dest_port, size, checksum, data[8:] # Now returns 5 values

# Function to create a raw socket
def create_raw_socket(interface=None):
    try:
        # AF_PACKET is specific to Linux and captures entire Ethernet frames.
        # ETH_P_ALL (0x0003) captures all protocols.
        # socket.ntohs converts the protocol number to network byte order.
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        
        # Bind to a specific interface if provided (Linux only)
        # This helps in filtering traffic specific to an interface and can be seen as a form of "stealth"
        # as the sniffer is not indiscriminately capturing from all interfaces.
        if interface and sys.platform.startswith("linux"):
            s.bind((interface, 0))
            print(f"Bound raw socket to interface: {interface}")

        print("Raw socket created successfully.")
        return s
    except socket.error as e:
        print(f"Error creating socket: {e}")
        # On Linux, creating a raw socket requires root privileges.
        if "Operation not permitted" in str(e):
            print("Please run this script with root/administrator privileges.")
        print("Exiting.")
        sys.exit(1)

def main():
    parser = argparse.ArgumentParser(description="A simple Python packet sniffer.")
    parser.add_argument("-p", "--protocol", help="Filter by IP protocol (e.g., tcp, udp, icmp)", type=str)
    parser.add_argument("--src-ip", help="Filter by source IP address", type=str)
    parser.add_argument("--dest-ip", help="Filter by destination IP address", type=str)
    parser.add_argument("--src-port", help="Filter by source port", type=int)
    parser.add_argument("--dest-port", help="Filter by destination port", type=int)
    parser.add_argument("-i", "--interface", help="Specify network interface to sniff on (e.g., eth0, en0). Linux only.", type=str)
    args = parser.parse_args()

    sniffer_socket = create_raw_socket(interface=args.interface)
    if sniffer_socket:
        print("Sniffer is ready. Waiting for packets...")
        
        while True:
            raw_data, addr = sniffer_socket.recvfrom(65565)
            
            dest_mac, src_mac, eth_proto, ip_header_data = parse_ethernet_frame(raw_data)

            # --- Python-level Filtering Logic ---
            packet_passes_filter = True

            # Filter by IPv4 protocol
            if eth_proto == 2048: # 0x0800 in decimal, indicates IPv4
                version, ihl, ttl, proto, src_ip, dest_ip, transport_data = parse_ipv4_packet(ip_header_data)
                
                # Protocol filter (e.g., TCP, UDP, ICMP)
                if args.protocol:
                    if args.protocol.lower() == "tcp" and proto != 6:
                        packet_passes_filter = False
                    elif args.protocol.lower() == "udp" and proto != 17:
                        packet_passes_filter = False
                    elif args.protocol.lower() == "icmp" and proto != 1:
                        packet_passes_filter = False
                    elif args.protocol.lower() not in ["tcp", "udp", "icmp"]:
                        # If an unknown protocol is specified, filter it out
                        packet_passes_filter = False
                
                # Source IP filter
                if args.src_ip and args.src_ip != src_ip:
                    packet_passes_filter = False
                # Destination IP filter
                if args.dest_ip and args.dest_ip != dest_ip:
                    packet_passes_filter = False

                if packet_passes_filter: # If IP-level filters pass, proceed to check transport layer
                    print("\n--- Ethernet Frame ---")
                    print(f"Destination MAC: {dest_mac}")
                    print(f"Source MAC: {src_mac}")
                    print(f"Protocol (EtherType): {eth_proto} (IPv4)")
                    print("--- IPv4 Packet ---")
                    print(f"Version: {version}")
                    print(f"Header Length: {ihl} bytes")
                    print(f"TTL: {ttl}")
                    print(f"Protocol: {proto}")
                    print(f"Source IP: {src_ip}")
                    print(f"Destination IP: {dest_ip}")

                    # TCP Protocol (6)
                    if proto == 6:
                        (src_port, dest_port, sequence, acknowledgment, flag_urg, flag_ack, flag_psh, flag_rst, flag_syn, flag_fin, app_data) = parse_tcp_segment(transport_data)
                        
                        # Port filters
                        if args.src_port and args.src_port != src_port:
                            packet_passes_filter = False
                        if args.dest_port and args.dest_port != dest_port:
                            packet_passes_filter = False

                        if packet_passes_filter:
                            print("--- TCP Segment ---")
                            print(f"Source Port: {src_port}")
                            print(f"Destination Port: {dest_port}")
                            print(f"Sequence: {sequence}")
                            print(f"Acknowledgment: {acknowledgment}")
                            print(f"Flags: URG:{flag_urg} ACK:{flag_ack} PSH:{flag_psh} RST:{flag_rst} SYN:{flag_syn} FIN:{flag_fin}")
                            print(f"Data: {app_data[:50] if len(app_data) > 0 else 'No Application Data'}") # Print first 50 bytes of application data
                    elif proto == 17: # UDP
                        src_port, dest_port, size, checksum_val, app_data = parse_udp_segment(transport_data)
                        
                        # Port filters
                        if args.src_port and args.src_port != src_port:
                            packet_passes_filter = False
                        if args.dest_port and args.dest_port != dest_port:
                            packet_passes_filter = False
                        
                        if packet_passes_filter:
                            print("--- UDP Segment ---")
                            print(f"Source Port: {src_port}")
                            print(f"Destination Port: {dest_port}")
                            print(f"Length: {size}")
                            print(f"Checksum: {checksum_val}") # Added checksum print
                            print(f"Data: {app_data[:50] if len(app_data) > 0 else 'No Application Data'}") # Print first 50 bytes of application data
                    elif proto == 1: # ICMP
                        # ICMP does not have ports, so port filters don't apply.
                        if args.src_port or args.dest_port: # If port filters are set for ICMP, it won't pass
                            packet_passes_filter = False
                        
                        if packet_passes_filter:
                            print("--- ICMP Packet ---")
                            print("ICMP parsing not yet implemented. Displaying basic info.")
                            # Future: add ICMP parsing here
                    else:
                        if args.protocol: # If a protocol filter was specified, and this is an "other" IP protocol, it won't pass
                            packet_passes_filter = False
                        if args.src_port or args.dest_port: # If port filters are set for a non-TCP/UDP protocol, it won't pass
                            packet_passes_filter = False
                        
                        if packet_passes_filter:
                            print(f"--- Other IP Protocol ({proto}) ---")
            else: # Not IPv4
                if args.protocol or args.src_ip or args.dest_ip or args.src_port or args.dest_port:
                    packet_passes_filter = False
                
                if packet_passes_filter:
                    print("\n--- Ethernet Frame ---")
                    print(f"Destination MAC: {dest_mac}")
                    print(f"Source MAC: {src_mac}")
                    print(f"Protocol (EtherType): {eth_proto} (Non-IPv4 Packet)")


if __name__ == "__main__":
    main()
