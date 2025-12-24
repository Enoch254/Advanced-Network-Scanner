from ..scanner_core import BaseScanner
from ..utils import console
import socket
import time
import random

class StealthScanner(BaseScanner):
    def scan(self):
        console.print(f"[bold blue]Starting Stealth Scan on {self.target}...[/bold blue]")
        console.print("[dim]Note: This mode is deliberately slow and randomized.[/dim]")

        # 1. Randomize Port Order
        shuffled_ports = list(self.ports)
        random.shuffle(shuffled_ports)
        
        for port in shuffled_ports:
            # 2. Random Delay to evade simple rate checkers
            sleep_time = random.uniform(0.5, 2.0)
            time.sleep(sleep_time)
            
            # 3. Connection Method
            # Ideally we use RAW sockets for SYN scan, but on Windows without drivers that is hard.
            # We use a "Half-Open" simulation: Connect and immediately Close/Reset
            is_open = self.tcp_connect_stealth(port)
            
            if is_open:
                console.print(f"[green][+] Port {port} Detected (Stealth)[/green]")
                self.results["open_ports"].append({
                    "port": port,
                    "banner": "Stealth Mode - Verified"
                })
        
        return [self.results]

    def tcp_connect_stealth(self, port):
        """
        Attempts to connect but sends RST immediately (by closing socket instantly) 
        if successful, to minimize log footprint compared to full banner grab.
        """
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            result = s.connect_ex((self.target, port))
            s.close() # Immediate close
            return result == 0
        except:
            return False
