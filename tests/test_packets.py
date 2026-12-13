import struct
import unittest

from src.packets import dns_packet, http_packet


class TestPackets(unittest.TestCase):

    def test_dns_packet_structure(self):
        pkt = dns_packet()
        self.assertIsInstance(pkt, bytes)
        # 12-byte header + QNAME (3+www + 7+example + 3+com + 0 = 17) + QTYPE(2) + QCLASS(2) = 33
        self.assertEqual(len(pkt), 33)
        _tx_id, flags, qdcount, ancount, nscount, arcount = struct.unpack(
            ">HHHHHH", pkt[:12]
        )
        self.assertEqual(flags, 0x0100)
        self.assertEqual(qdcount, 1)
        self.assertEqual(ancount, 0)
        self.assertEqual(nscount, 0)
        self.assertEqual(arcount, 0)
        self.assertIn(b"\x03www\x07example\x03com\x00", pkt[12:])

    def test_http_packet_valid_hosts(self):
        for host in ("127.0.0.1", "example.com", "[::1]", "sub.domain-1.test:8080"):
            with self.subTest(host=host):
                pkt = http_packet(host)
                self.assertIsInstance(pkt, bytes)
                self.assertIn(f"Host: {host}\r\n".encode("utf-8"), pkt)
                self.assertTrue(pkt.startswith(b"GET /index.html HTTP/1.1\r\n"))
                self.assertTrue(pkt.endswith(b"\r\n\r\n"))

    def test_http_packet_rejects_header_injection_and_control_chars(self):
        invalid_hosts = [
            "",
            None,
            123,
            "example.com\r\nX-Injected: 1",
            "example.com\nX-Injected: 1",
            "example.com\rX-Injected: 1",
            "example.com\x00evil",
            "example.com\x1f",
            "example.com\x7f",
            "example.com\x85",
            "example.com\u2028",
            "example.com\u2029",
            "exämple.com",
            "example.com evil",
            "example.com\tevil",
        ]
        for host in invalid_hosts:
            with self.subTest(host=host):
                with self.assertRaises(ValueError):
                    http_packet(host)


if __name__ == "__main__":
    unittest.main()
