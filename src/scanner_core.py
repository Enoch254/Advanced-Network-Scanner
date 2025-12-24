import socket
import time
from abc import ABC, abstractmethod
from .utils import console

class BaseScanner(ABC):
    def __init__(self, target, ports, timeout=1.0, threads=1):
        self.target = target
        self.ports = ports
        self.timeout = timeout
        self.threads = threads
        self.results = {"host": target, "open_ports": [], "os_guess": "Unknown"}

    @abstractmethod
    def scan(self):
        """Main scan logic to be implemented by subclasses."""
        pass

    def check_port_socket(self, ip, port, timeout=1.0):
        """
        Standard blocking socket connection check.
        Returns: (is_open, banner)
        """
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                result = s.connect_ex((ip, port))
                if result == 0:
                    # Attempt simple banner grab
                    try:
                        s.sendall(b'HEAD / HTTP/1.0\r\n\r\n')
                        banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
                        # Clean banner (take first line)
                        if banner:
                            banner = banner.split('\n')[0][:50]
                    except:
                        banner = None
                    return True, banner
                return False, None
        except Exception:
            return False, None

    def estimate_os_ttl(self, ip):
        """
        Simple OS guessing based on TTL using python-ping (simulated here via simple socket or ICMP if raw).
        Note: Python without root cannot easily read TTL from ICMP replies.
        Falling back to a simple port TTL check if feasible, or generic default.
        For non-root, this is very hard. We will use a placeholder methodology 
        or assume Windows/Linux based on banner if available.
        """
        # Placeholder for modular expansion
        pass
