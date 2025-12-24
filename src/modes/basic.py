from ..scanner_core import BaseScanner
from ..utils import console
import socket

class BasicScanner(BaseScanner):
    def scan(self):
        console.print(f"[bold]Starting Basic Scan on {self.target}...[/bold]")
        
        # Simple loop
        for port in self.ports:
            # Update user on progress every 10 ports
            if port % 10 == 0:
                console.print(f"[dim]Scanning port {port}...[/dim]", end="\r")
                
            is_open, banner = self.check_port_socket(self.target, port, self.timeout)
            
            if is_open:
                console.print(f"[green][+] Port {port} OPEN[/green]")
                self.results["open_ports"].append({
                    "port": port,
                    "banner": banner
                })
        
        return [self.results]
