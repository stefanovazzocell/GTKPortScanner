import queue
import socket
import threading
import unittest
from unittest.mock import patch

from src.scanner import (
    LIMITS,
    LIMITS_FASTSCAN,
    ScanSession,
    resolve_target,
    validate_port_range,
)


class TestScannerConfigAndValidation(unittest.TestCase):

    def test_no_ip_timeout_keys_in_limits(self):
        for cfg in (LIMITS, LIMITS_FASTSCAN):
            self.assertNotIn("tcp_ip_timeout", cfg)
            self.assertNotIn("udp_ip_timeout", cfg)

    def test_validate_port_range_valid(self):
        validate_port_range(1, 1)
        validate_port_range(20, 80)
        validate_port_range(1, 65535)
        validate_port_range(65535, 65535)

    def test_validate_port_range_invalid(self):
        for start, end in [
            (0, 80),
            (-1, 80),
            (1, 65536),
            (80, 20),
            (65536, 65536),
            (True, 80),
            (1, False),
            ("1", 80),
        ]:
            with self.subTest(start=start, end=end):
                with self.assertRaises(ValueError):
                    validate_port_range(start, end)

    def test_resolve_target(self):
        self.assertEqual(resolve_target("127.0.0.1"), "127.0.0.1")
        with self.assertRaises(ValueError):
            resolve_target("")
        with self.assertRaises(ValueError):
            resolve_target("   ")
        with patch(
            "src.scanner.socket.getaddrinfo", side_effect=socket.gaierror("fail")
        ):
            with self.assertRaises(socket.gaierror):
                resolve_target("nonexistent.invalid")

    def test_resolve_target_prefers_ipv4(self):
        fake_infos = [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 0, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
        ]
        with patch("src.scanner.socket.getaddrinfo", return_value=fake_infos):
            self.assertEqual(resolve_target("localhost"), "127.0.0.1")


class TestScanSession(unittest.TestCase):

    def test_scan_session_completes_and_detects_open_port(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        open_port = srv.getsockname()[1]
        stop = threading.Event()

        def accept_loop():
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                    conn.close()
                except socket.timeout:
                    continue
                except OSError:
                    break

        t = threading.Thread(target=accept_loop, daemon=True)
        t.start()

        limits = dict(LIMITS_FASTSCAN)
        limits.update(
            {
                "cpu_min": 2,
                "cpu_max": 4,
                "worker_delay": 0.0,
                "tcp_sock_timeout": 0.3,
                "tcp_sock_msg_timeout": 0.2,
                "tcp_retries": 1,
                "tcp_retry_delay": 0.0,
                "udp": False,
            }
        )

        try:
            session = ScanSession(
                "127.0.0.1", open_port, open_port, True, False, limits=limits
            )
            session.shutdown(wait=True)

            results = {}
            while True:
                try:
                    port, data = session.done_queue.get_nowait()
                    results[port] = data
                except queue.Empty:
                    break

            self.assertEqual(list(results.keys()), [open_port])
            self.assertEqual(results[open_port].tcp_status(), "Open")
            self.assertEqual(results[open_port].udp_status(), "")
        finally:
            stop.set()
            srv.close()
            t.join(timeout=2)

    def test_scan_session_cancel_returns_promptly(self):
        limits = dict(LIMITS)
        limits.update(
            {
                "cpu_min": 2,
                "cpu_max": 2,
                "worker_delay": 0.5,
                "tcp_sock_timeout": 0.2,
                "tcp_retries": 1,
                "udp": False,
            }
        )
        session = ScanSession("127.0.0.1", 1, 50, False, False, limits=limits)
        session.cancel()
        self.assertTrue(session.cancel_event.is_set())
        session.shutdown(wait=True)


if __name__ == "__main__":
    unittest.main()
