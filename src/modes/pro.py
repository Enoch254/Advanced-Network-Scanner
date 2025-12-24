from ..scanner_core import BaseScanner
from ..utils import console
import socket
import concurrent.futures

class ProScanner(BaseScanner):
    def scan(self):
        console.print(f"[bold cyan]Starting Pro Scan (threaded) on {self.target}...[/bold cyan]")
        
        # Use ThreadPoolExecutor for speed
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            future_to_port = {executor.submit(self.check_port_socket, self.target, port, self.timeout): port for port in self.ports}
            
            for future in concurrent.futures.as_completed(future_to_port):
                port = future_to_port[future]
                try:
                    is_open, banner = future.result()
                    if is_open:
                        # Advanced Pro Feature: Deep Banner / Fingerprinting
                        if port == 80 or port == 8080 or port == 443:
                            banner = self.grab_http_banner(port) or banner
                        
                        console.print(f"[green][+] Port {port} OPEN - {banner}[/green]")
                        self.results["open_ports"].append({
                            "port": port,
                            "banner": banner
                        })
                except Exception as exc:
                    console.print(f"[red]![/red] Port {port} generated an exception: {exc}")
                    
        return [self.results]

    def grab_http_banner(self, port):
        """Send specific HTTP request to get Server header."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)
                s.connect((self.target, port))
                s.sendall(b"HEAD / HTTP/1.1\r\nHost: " + self.target.encode() + b"\r\nUser-Agent: ProScanner/1.0\r\n\r\n")
                response = s.recv(4096).decode('utf-8', errors='ignore')
                for line in response.split('\r\n'):
                    if "Server:" in line:
                        return line.strip() # Return Server: Apache/2.4...
                return None
        except:
            return None
