import socket
import threading
import unittest
from unittest.mock import MagicMock, patch

from src.portdata import PortData, prep_message, tcp_message, tcp_scan, udp_scan

FAST_TEST_LIMITS = {
    "tcp": True,
    "tcp_msg": True,
    "tcp_sock_timeout": 0.5,
    "tcp_sock_msg_timeout": 0.5,
    "tcp_retries": 1,
    "tcp_retry_delay": 0.0,
    "udp": True,
    "udp_sock_timeout": 0.3,
    "udp_retries": 1,
    "udp_retry_delay": 0.0,
}


class TestPrepMessage(unittest.TestCase):

    def test_empty_bytes(self):
        self.assertEqual(prep_message(b""), "")

    def test_unreadable_bytes(self):
        self.assertEqual(prep_message(b"\xff\xfe\xfd"), "[Unreadable]")

    def test_truncates_to_128_chars_and_3_lines(self):
        long_msg = ("A" * 200).encode("utf-8")
        result = prep_message(long_msg)
        self.assertEqual(len(result), 128)
        self.assertEqual(result, "A" * 128)

        multi_line = b"line1\r\nline2\r\nline3\r\nline4\r\nline5"
        self.assertEqual(prep_message(multi_line), "line1\nline2\nline3")

    def test_strips_control_characters(self):
        raw = b"\x1b[31mSSH-2.0\x00-OpenSSH\x07\x7f\r\nOK\x08!"
        self.assertEqual(prep_message(raw), "[31mSSH-2.0-OpenSSH\nOK!")


class TestPortDataNetwork(unittest.TestCase):

    def _start_tcp_server(self, banner=None, reply_on_recv=None):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        port = srv.getsockname()[1]
        stop = threading.Event()

        def serve():
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with conn:
                    conn.settimeout(2.0)
                    if banner is not None:
                        try:
                            conn.sendall(banner)
                        except OSError:
                            pass
                    if reply_on_recv is not None:
                        try:
                            data = conn.recv(1024)
                            if data:
                                conn.sendall(reply_on_recv)
                        except OSError:
                            pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        return srv, port, stop, thread

    def test_tcp_scan_and_banner(self):
        srv, port, stop, thread = self._start_tcp_server(
            banner=b"SSH-2.0-TestServer\r\n"
        )
        try:
            self.assertTrue(tcp_scan("127.0.0.1", port, FAST_TEST_LIMITS))
            msg = tcp_message("127.0.0.1", port, FAST_TEST_LIMITS)
            self.assertIn("SSH-2.0-TestServer", msg)

            pd = PortData("127.0.0.1", port)
            limits = dict(FAST_TEST_LIMITS, udp=False)
            pd.scan(limits)
            self.assertEqual(pd.tcp_status(), "Open")
            self.assertIn("SSH", pd.tcp_info())
        finally:
            stop.set()
            srv.close()
            thread.join(timeout=2)

    def test_tcp_message_http_probe(self):
        srv, port, stop, thread = self._start_tcp_server(
            reply_on_recv=b"HTTP/1.1 200 OK\r\nServer: Test\r\n\r\n"
        )
        try:
            probe_limits = dict(FAST_TEST_LIMITS, tcp_sock_msg_timeout=0.15)
            msg = tcp_message("127.0.0.1", port, probe_limits)
            self.assertIn("HTTP/1.1 200 OK", msg)

            no_probe_limits = dict(
                FAST_TEST_LIMITS, tcp_msg=False, tcp_sock_msg_timeout=0.1
            )
            self.assertEqual(tcp_message("127.0.0.1", port, no_probe_limits), "")
        finally:
            stop.set()
            srv.close()
            thread.join(timeout=2)

    def test_tcp_scan_closed_port(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        closed_port = sock.getsockname()[1]
        sock.close()
        self.assertFalse(tcp_scan("127.0.0.1", closed_port, FAST_TEST_LIMITS))

    def test_udp_scan_open_and_timeout(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        stop = threading.Event()

        def serve():
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    _data, addr = srv.recvfrom(1024)
                    srv.sendto(b"UDP-OK", addr)
                except socket.timeout:
                    continue
                except OSError:
                    break

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            status, msg = udp_scan("127.0.0.1", port, FAST_TEST_LIMITS)
            self.assertEqual(status, 2)
            self.assertEqual(msg, "UDP-OK")
        finally:
            stop.set()
            srv.close()
            thread.join(timeout=2)

    def test_oserror_handled_and_no_ip_ttl_setsockopt(self):
        mock_sock = MagicMock()
        mock_sock.__enter__.return_value = mock_sock
        mock_sock.connect_ex.side_effect = OSError("network unreachable")
        mock_sock.sendto.side_effect = OSError("network unreachable")

        with patch("src.portdata.socket.socket", return_value=mock_sock):
            self.assertFalse(tcp_scan("127.0.0.1", 80, FAST_TEST_LIMITS))
            self.assertEqual(tcp_message("127.0.0.1", 80, FAST_TEST_LIMITS), "")
            self.assertEqual(udp_scan("127.0.0.1", 53, FAST_TEST_LIMITS), (3, ""))

        mock_sock.setsockopt.assert_not_called()
        self.assertEqual(mock_sock.__exit__.call_count, 3)

    def test_portdata_statuses_and_info(self):
        pd = PortData("127.0.0.1", 22)
        self.assertEqual(pd.tcp_status(), "")
        self.assertEqual(pd.udp_status(), "")
        pd.tcp = 2
        pd.tcp_msg = "SSH-2.0-OpenSSH"
        self.assertEqual(pd.tcp_status(), "Open")
        self.assertIn("SSH", pd.tcp_info())
        self.assertIsInstance(pd.udp_info(), str)


if __name__ == "__main__":
    unittest.main()
