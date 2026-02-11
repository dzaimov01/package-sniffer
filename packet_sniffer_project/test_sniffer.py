import unittest
import struct
import socket
from sniffer import parse_ethernet_frame, parse_ipv4_packet, parse_tcp_segment, parse_udp_segment, mac_addr_format, ipv4_addr_format

class TestPacketParsing(unittest.TestCase):

    def test_mac_addr_format(self):
        # Test with a known MAC address byte string
        mac_bytes = b'\x00\x1a\x2b\x3c\x4d\x5e'
        expected_mac = "00:1A:2B:3C:4D:5E"
        self.assertEqual(mac_addr_format(mac_bytes), expected_mac)

    def test_ipv4_addr_format(self):
        # Test with a known IPv4 address byte string
        ipv4_bytes = b'\xc0\xa8\x01\x01' # 192.168.1.1
        expected_ipv4 = "192.168.1.1"
        self.assertEqual(ipv4_addr_format(ipv4_bytes), expected_ipv4)

    def test_parse_ethernet_frame(self):
        # Example Ethernet header for testing
        # Destination MAC: 00:11:22:33:44:55
        # Source MAC:      AA:BB:CC:DD:EE:FF
        # EtherType (IPv4): 0x0800
        
        dest_mac_bytes = b'\x00\x11\x22\x33\x44\x55'
        src_mac_bytes = b'\xaa\xbb\xcc\xdd\xee\xff'
        eth_type = 0x0800 # IPv4
        
        # Pack the Ethernet header components
        ethernet_header = struct.pack("!6s6sH", dest_mac_bytes, src_mac_bytes, eth_type)
        
        # Simulate some IP data following the Ethernet header
        ip_data = b'\x45\x00\x00\x34\x00\x01\x00\x00\x40\x06\x7c\xb0\xc0\xa8\x01\x01\xc0\xa8\x01\xc8' + b'rest of ip packet'
        raw_packet_data = ethernet_header + ip_data

        dest_mac, src_mac, proto, remaining_data = parse_ethernet_frame(raw_packet_data)

        self.assertEqual(dest_mac, "00:11:22:33:44:55")
        self.assertEqual(src_mac, "AA:BB:CC:DD:EE:FF")
        self.assertEqual(proto, socket.ntohs(0x0800)) # EtherType for IPv4 in host byte order
        self.assertEqual(remaining_data, ip_data)

    def test_parse_ipv4_packet(self):
        # Example IPv4 header for testing (20 bytes)
        # Version: 4, IHL: 5 (20 bytes)
        # TTL: 64
        # Protocol: 6 (TCP)
        # Source IP: 192.168.1.1
        # Destination IP: 192.168.1.200
        
        # Version (4) and IHL (5 words = 20 bytes) -> 0x45
        version_ihl = 0x45
        ttl = 64
        proto = 6 # TCP
        src_ip_bytes = socket.inet_aton("192.168.1.1")
        dest_ip_bytes = socket.inet_aton("192.168.1.200")
        
        # Pack the IPv4 header (first 20 bytes for version, ihl, ttl, proto, src_ip, dest_ip)
        # 8x (skip 8 bytes after version_ihl), B (ttl), B (proto), 2x (skip 2 bytes), 4s (src_ip), 4s (dest_ip)
        ipv4_header = struct.pack("!BBHHHBBH4s4s", version_ihl, 0, 0, 0, 0, ttl, proto, 0, src_ip_bytes, dest_ip_bytes)
        
        # This ipv4_header is 20 bytes long. For the struct.unpack in parse_ipv4_packet,
        # we only provide the relevant bytes (first 20).
        # We need to construct the full 20 bytes in order to test the parsing.
        # The struct.unpack in the `parse_ipv4_packet` uses '!8xBB2x4s4s' which expects exactly 20 bytes.
        
        # Re-construct IPv4 header to match the struct.unpack pattern in parse_ipv4_packet
        # Version IHL (1 byte), TOS (1 byte), Total Length (2 bytes), ID (2 bytes), Flags + Fragment Offset (2 bytes)
        # TTL (1 byte), Protocol (1 byte), Header Checksum (2 bytes), Source IP (4 bytes), Destination IP (4 bytes)
        ipv4_header_full = struct.pack("!BBHHHBBH4s4s", 
                                       version_ihl, # Version and IHL
                                       0,           # Type of Service (TOS)
                                       52,          # Total Length (example)
                                       12345,       # Identification
                                       0,           # Flags and Fragment Offset
                                       ttl,         # TTL
                                       proto,       # Protocol (TCP)
                                       0,           # Header Checksum (ignored for this test)
                                       src_ip_bytes, # Source IP
                                       dest_ip_bytes # Destination IP
                                      )
        
        # Simulate some TCP data following the IPv4 header
        tcp_data = b'\xc0\x12\x00\x50\x00\x00\x00\x00\x00\x00\x00\x00\x50\x02\x20\x00\xeb\x0e\x00\x00' + b'rest of tcp segment'
        raw_ipv4_packet_data = ipv4_header_full + tcp_data

        version, ihl, parsed_ttl, parsed_proto, parsed_src_ip, parsed_dest_ip, remaining_data = parse_ipv4_packet(raw_ipv4_packet_data)

        self.assertEqual(version, 4)
        self.assertEqual(ihl, 20)
        self.assertEqual(parsed_ttl, ttl)
        self.assertEqual(parsed_proto, proto)
        self.assertEqual(parsed_src_ip, "192.168.1.1")
        self.assertEqual(parsed_dest_ip, "192.168.1.200")
        self.assertEqual(remaining_data, tcp_data)

    def test_parse_tcp_segment(self):
        # Example TCP header for testing (20 bytes minimum)
        # Source Port: 12345
        # Destination Port: 80 (HTTP)
        # Sequence Number: 1
        # Acknowledgment Number: 2
        # Data Offset: 5 (20 bytes)
        # Flags: SYN (0x02)
        
        src_port = 12345
        dest_port = 80
        sequence = 1
        acknowledgment = 2
        
        # Data Offset (4 bits) | Reserved (6 bits) | Flags (6 bits)
        # Data Offset is 5 (for 20 bytes) -> 0x5
        # Flags: SYN = 0x02
        offset_reserved_flags = (5 << 12) | 0x02 # (5 * 4 = 20 bytes offset)
        
        tcp_header_base = struct.pack("!HHLLH", src_port, dest_port, sequence, acknowledgment, offset_reserved_flags)
        tcp_header_padded = tcp_header_base + b'\x00' * (20 - len(tcp_header_base)) # Pad to 20 bytes
        
        # Simulate some application data
        app_data = b'GET / HTTP/1.1\r\nHost: example.com\r\n\r\n'
        raw_tcp_segment_data = tcp_header_padded + app_data

        parsed_src_port, parsed_dest_port, parsed_sequence, parsed_acknowledgment, \
        flag_urg, flag_ack, flag_psh, flag_rst, flag_syn, flag_fin, \
        remaining_data = parse_tcp_segment(raw_tcp_segment_data)

        self.assertEqual(parsed_src_port, src_port)
        self.assertEqual(parsed_dest_port, dest_port)
        self.assertEqual(parsed_sequence, sequence)
        self.assertEqual(parsed_acknowledgment, acknowledgment)
        self.assertEqual(flag_urg, 0)
        self.assertEqual(flag_ack, 0)
        self.assertEqual(flag_psh, 0)
        self.assertEqual(flag_rst, 0)
        self.assertEqual(flag_syn, 1) # SYN flag should be set
        self.assertEqual(flag_fin, 0)
        self.assertEqual(remaining_data, app_data)

    def test_parse_udp_segment(self):
        # Example UDP header for testing (8 bytes)
        # Source Port: 54321
        # Destination Port: 53 (DNS)
        # Length: 28 (8 bytes header + 20 bytes data)
        # Checksum: 0 (for simplicity)
        
        src_port = 54321
        dest_port = 53
        length = 28 # Header (8) + Data (20)
        checksum = 0
        
        udp_header = struct.pack("!HHHH", src_port, dest_port, length, checksum)
        
        # Simulate some application data (e.g., DNS query)
        app_data = b'some dns query data here' * 1 # 20 bytes
        raw_udp_segment_data = udp_header + app_data

        parsed_src_port, parsed_dest_port, parsed_size, parsed_checksum, remaining_data = parse_udp_segment(raw_udp_segment_data)

        self.assertEqual(parsed_src_port, src_port)
        self.assertEqual(parsed_dest_port, dest_port)
        self.assertEqual(parsed_size, length)
        self.assertEqual(parsed_checksum, checksum)
        self.assertEqual(remaining_data, app_data)

if __name__ == '__main__':
    unittest.main()

