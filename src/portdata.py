import socket
from time import sleep
from .ports import ports_tcp, ports_udp
from .packets import dns_packet, http_packet

##
# Helpers
##


def _socket_family(target_ip):
    if ":" in target_ip:
        return socket.AF_INET6
    return socket.AF_INET


def _wait_delay(delay, cancel_event=None):
    if delay <= 0:
        return False
    if cancel_event is not None:
        return cancel_event.wait(delay)
    sleep(delay)
    return False


def udp_scan(target_ip, next_port, limits, cancel_event=None):
    family = _socket_family(target_ip)
    retries = limits["udp_retries"]
    for i in range(retries):
        if cancel_event is not None and cancel_event.is_set():
            return 3, ""
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock_udp:
                sock_udp.settimeout(limits["udp_sock_timeout"])
                sock_udp.sendto(dns_packet(), (target_ip, next_port))
                data, _ = sock_udp.recvfrom(1024)
                return 2, prep_message(data)
        except socket.timeout:
            pass
        except OSError:
            return 3, ""
        if i + 1 < retries and _wait_delay(limits["udp_retry_delay"], cancel_event):
            return 3, ""
    return 3, ""


def tcp_scan(target_ip, next_port, limits, cancel_event=None):
    family = _socket_family(target_ip)
    retries = limits["tcp_retries"]
    for i in range(retries):
        if cancel_event is not None and cancel_event.is_set():
            return False
        try:
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.settimeout(limits["tcp_sock_timeout"])
                if sock.connect_ex((target_ip, next_port)) == 0:
                    return True
        except OSError:
            return False
        if i + 1 < retries and _wait_delay(limits["tcp_retry_delay"], cancel_event):
            return False
    return False


def tcp_message(target_ip, next_port, limits, cancel_event=None):
    if cancel_event is not None and cancel_event.is_set():
        return ""
    family = _socket_family(target_ip)
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(limits["tcp_sock_msg_timeout"])
            if sock.connect_ex((target_ip, next_port)) != 0:
                return ""
            try:
                message = sock.recv(1024)
                if len(message) > 0:
                    return prep_message(message)
            except OSError:
                pass
            if limits["tcp_msg"] and not (
                cancel_event is not None and cancel_event.is_set()
            ):
                try:
                    host = f"[{target_ip}]" if ":" in target_ip else target_ip
                    sock.sendall(http_packet(host))
                    message = sock.recv(1024)
                    if len(message) > 0:
                        return prep_message(message)
                except (OSError, ValueError):
                    pass
    except OSError:
        return ""
    return ""


def prep_message(msg):
    try:
        if isinstance(msg, bytes):
            msg = msg.decode("utf-8")
        if msg == "":
            return msg
        msg = msg.replace("\r\n", "\n").replace("\n\r", "\n").replace("\r", "\n")
        msg = "".join(
            c
            for c in msg
            if c == "\n"
            or (ord(c) >= 0x20 and ord(c) != 0x7F and not 0x80 <= ord(c) <= 0x9F)
        )
        parts = msg[:128].split("\n")[:3]
        return "\n".join(parts)
    except (UnicodeDecodeError, AttributeError):
        return "[Unreadable]"


##
# PortData Class
##


class PortData:

    def __init__(self, target, port):
        self.target = target
        self.port = int(port)
        self.tcp = 0
        self.tcp_msg = ""
        self.udp = 0
        self.udp_msg = ""

    def scan(self, limits, cancel_event=None):
        if limits["tcp"]:
            if cancel_event is not None and cancel_event.is_set():
                return
            tcp = tcp_scan(self.target, self.port, limits, cancel_event=cancel_event)
            if tcp:
                self.tcp = 2
                self.tcp_msg = tcp_message(
                    self.target, self.port, limits, cancel_event=cancel_event
                )
            else:
                self.tcp = 3
        if limits["udp"]:
            if cancel_event is not None and cancel_event.is_set():
                return
            self.udp, self.udp_msg = udp_scan(
                self.target, self.port, limits, cancel_event=cancel_event
            )

    def tcp_status(self):
        statuses = {
            0: "",
            1: "Testing...",
            2: "Open",
            3: "Closed",
        }
        return statuses[self.tcp]

    def udp_status(self):
        statuses = {
            0: "",
            1: "Testing...",
            2: "Open",  # Any response
            3: "Unknown",  # No response
            4: "Closed",  # ICMP port unreachable (type 3, code 3)
            5: "Filtered",  # Other ICMP unreachable (type 3, code not 3)
        }
        return statuses[self.udp]

    def tcp_info(self):
        detected = []
        if "SSH" in self.tcp_msg:
            detected.append("SSH")
        if "FTP" in self.tcp_msg:
            detected.append("FTP")
        if "HTTP" in self.tcp_msg:
            detected.append("HTTP")
        if self.port in ports_tcp:
            return ", ".join(ports_tcp[self.port] + detected)
        return ", ".join(detected)

    def udp_info(self):
        if self.port in ports_udp:
            return ", ".join(ports_udp[self.port])
        return ""
