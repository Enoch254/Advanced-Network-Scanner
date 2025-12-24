import ipaddress
import logging
import os
from datetime import datetime
from rich.console import Console

console = Console()

def setup_logger(mode):
    """Sets up a file logger for the specific scan session."""
    log_dir = "logs"
    if not os.path.exists(log_dir):
        os.makedirs(log_dir)
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_file = os.path.join(log_dir, f"scan_{mode}_{timestamp}.log")
    
    logging.basicConfig(
        filename=log_file,
        filemode='a',
        format='%(asctime)s - %(levelname)s - %(message)s',
        level=logging.INFO
    )
    print(f"[*] Logging to {log_file}")
    return logging.getLogger()

def parse_targets(target_str):
    """
    Parses a target string into a list of IPv4Address objects.
    Supports: Single IP, CIDR (192.168.1.0/24), or Dash Range (192.168.1.1-10)
    """
    targets = []
    try:
        # Check for CIDR
        if '/' in target_str:
            net = ipaddress.ip_network(target_str, strict=False)
            # Skip network and broadcast if sizable
            if net.num_addresses > 2:
                targets = list(net.hosts())
            else:
                targets = list(net)
        # Check for Dash Range (simple last octet range support)
        elif '-' in target_str:
            parts = target_str.split('-')
            start_ip_str = parts[0]
            end_octet = int(parts[1])
            
            start_ip = ipaddress.IPv4Address(start_ip_str)
            base = str(start_ip).rsplit('.', 1)[0]
            start_octet = int(str(start_ip).split('.')[-1])
            
            for i in range(start_octet, end_octet + 1):
                targets.append(ipaddress.IPv4Address(f"{base}.{i}"))
        else:
            # Single IP
            targets.append(ipaddress.IPv4Address(target_str))
            
        return [str(t) for t in targets]
        
    except ValueError as e:
        console.print(f"[bold red][!] Invalid Target Format: {e}[/bold red]")
        return []

def get_service_name(port, proto='tcp'):
    """Return common service name for a port."""
    try:
        import socket
        return socket.getservbyport(port, proto)
    except:
        return "unknown"
