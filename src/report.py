import json
import os
from datetime import datetime
from rich.table import Table
from .utils import console, get_service_name
from .vuln_db import get_port_risk

class ReportGenerator:
    def __init__(self, scan_results, mode):
        self.scan_results = scan_results # List of dicts
        self.mode = mode
        self.timestamp = datetime.now()
        self.risk_score = 0
        self.critical_ports = [21, 23, 445, 3389]

    def calculate_risk(self, result):
        """Calculate score for a single host result."""
        score = 0
        open_ports = result.get("open_ports", [])
        
        # Base exposure
        score += len(open_ports) * 10
        
        # Critical services
        for p in open_ports:
            port_num = p['port']
            risk_info = get_port_risk(port_num)
            
            if risk_info['risk_level'] == "Critical":
                score += 100
            elif risk_info['risk_level'] == "High":
                score += 50
            elif risk_info['risk_level'] == "Medium":
                score += 20
                 
        return score

    def print_console(self):
        """Print rich table to console."""
        console.print(f"\n[bold green]Scan Complete - Mode: {self.mode}[/bold green]")
        
        for host_data in self.scan_results:
            risk_score = self.calculate_risk(host_data)
            score_color = "green"
            if risk_score > 50: score_color = "yellow"
            if risk_score > 150: score_color = "red"
            
            title = f"Host: {host_data['host']} (Risk Score: [{score_color}]{risk_score}[/{score_color}])"
            table = Table(title=title)
            
            table.add_column("Port", style="cyan", width=8)
            table.add_column("Service", style="magenta", width=10)
            table.add_column("Analysis", style="white")
            table.add_column("Advice", style="yellow")
            
            ports = host_data.get('open_ports', [])
            if not ports:
                console.print(f"[yellow]No open ports found for {host_data['host']}[/yellow]")
            else:
                for p in ports:
                    port_num = p['port']
                    service = get_service_name(port_num)
                    risk_info = get_port_risk(port_num)
                    
                    # Risk Badge
                    risk_level = risk_info['risk_level']
                    badge_color = "green"
                    if risk_level == "High": badge_color = "orange3"
                    if risk_level == "Critical": badge_color = "red bold"
                    
                    analysis = f"[{badge_color}]{risk_level}[/{badge_color}]\n{risk_info['description']}"
                    
                    # Banner if available
                    banner = p.get('banner')
                    if banner:
                        analysis += f"\n[dim]Banner: {banner}[/dim]"
                        
                    table.add_row(
                        str(port_num), 
                        service, 
                        analysis, 
                        risk_info['advice']
                    )
                console.print(table)

    def save_json(self):
        """Save report to JSON file."""
        output_dir = "output"
        if not os.path.exists(output_dir):
            os.makedirs(output_dir)
            
        filename = os.path.join(output_dir, f"scan_report_{self.timestamp.strftime('%Y%m%d_%H%M%S')}.json")
        
        final_data = {
            "meta": {
                "scan_time": str(self.timestamp),
                "mode": self.mode
            },
            "hosts": []
        }
        
        for host in self.scan_results:
            host_copy = host.copy()
            host_copy['risk_score'] = self.calculate_risk(host)
            
            # Enrich ports with vulnerability data
            for p in host_copy['open_ports']:
                p['vulnerability_analysis'] = get_port_risk(p['port'])
                
            final_data["hosts"].append(host_copy)
            
        with open(filename, 'w') as f:
            json.dump(final_data, f, indent=4)
            
        console.print(f"[bold blue][*] Report saved to {filename}[/bold blue]")
