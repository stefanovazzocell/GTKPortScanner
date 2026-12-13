from concurrent.futures import ThreadPoolExecutor
import os
import queue
import random
import socket
import threading
from .portdata import PortData

##
# Constants
##

LIMITS = {
    "cpu_mult": 2,
    "cpu_min": 2,
    "cpu_max": 32,
    "worker_delay": 0.01,
    "tcp": True,
    "tcp_msg": True,
    "tcp_sock_timeout": 4,
    "tcp_sock_msg_timeout": 5,
    "tcp_retries": 2,
    "tcp_retry_delay": 0.05,
    "udp": True,
    "udp_sock_timeout": 2,
    "udp_retries": 3,
    "udp_retry_delay": 0.1,
}
LIMITS_FASTSCAN = {
    "cpu_mult": 64,
    "cpu_min": 128,
    "cpu_max": 420,
    "worker_delay": 0.001,
    "tcp": True,
    "tcp_msg": True,
    "tcp_sock_timeout": 0.5,
    "tcp_sock_msg_timeout": 0.6,
    "tcp_retries": 2,
    "tcp_retry_delay": 0.001,
    "udp": True,
    "udp_sock_timeout": 1,
    "udp_retries": 2,
    "udp_retry_delay": 0.001,
}


##
# Helpers
##


def validate_port_range(port_start, port_end):
    if (
        isinstance(port_start, bool)
        or isinstance(port_end, bool)
        or not isinstance(port_start, int)
        or not isinstance(port_end, int)
    ):
        raise ValueError("Ports must be integers")
    if port_start < 1 or port_start > 65535 or port_end < 1 or port_end > 65535:
        raise ValueError("Ports must be between 1 and 65535")
    if port_start > port_end:
        raise ValueError("The start port cannot be greater than the end port")


def resolve_target(target):
    if not isinstance(target, str) or not target.strip():
        raise ValueError("Target host cannot be empty")
    host = target.strip()
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    if not infos:
        raise socket.gaierror(f"Could not resolve {host}")
    for family, _, _, _, sockaddr in infos:
        if family == socket.AF_INET:
            return sockaddr[0]
    return infos[0][4][0]


##
# Main
##


class ScanSession:

    def __init__(
        self, target_ip, port_start, port_end, fast_scan, active_probing, limits=None
    ):
        validate_port_range(port_start, port_end)
        self.target_ip = target_ip
        self.port_start = port_start
        self.port_end = port_end
        if limits is not None:
            self.limits = dict(limits)
        elif fast_scan:
            self.limits = dict(LIMITS_FASTSCAN)
        else:
            self.limits = dict(LIMITS)
        if not active_probing:
            self.limits["udp"] = False
            self.limits["tcp_msg"] = False

        ports = list(range(port_start, port_end + 1))
        random.shuffle(ports)
        self.total_ports = len(ports)

        cpu_cnt = os.cpu_count() or 1
        self.workers_count = min(
            max(
                min(cpu_cnt * self.limits["cpu_mult"], self.limits["cpu_max"]),
                self.limits["cpu_min"],
            ),
            self.total_ports,
        )
        self.cancel_event = threading.Event()
        self.done_queue = queue.Queue()
        self._executor = ThreadPoolExecutor(
            max_workers=self.workers_count,
            thread_name_prefix="portscan",
        )
        print(f"Spawning {self.workers_count} workers")
        self._futures = [self._executor.submit(self._scan_port, port) for port in ports]

    def _scan_port(self, port):
        if self.cancel_event.is_set():
            return
        delay = self.limits["worker_delay"]
        if delay > 0 and self.cancel_event.wait(delay):
            return
        data = PortData(self.target_ip, port)
        try:
            data.scan(self.limits, cancel_event=self.cancel_event)
        except OSError:
            pass
        if not self.cancel_event.is_set():
            self.done_queue.put((port, data))

    def cancel(self):
        self.cancel_event.set()
        self.shutdown(wait=False, cancel_futures=True)

    def shutdown(self, wait=False, cancel_futures=False):
        self._executor.shutdown(wait=wait, cancel_futures=cancel_futures)


def scan_init(target_ip, port_start, port_end, fast_scan, active_probing):
    return ScanSession(target_ip, port_start, port_end, fast_scan, active_probing)
