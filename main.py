import argparse
import sys
import os
from src.utils import setup_logger, parse_targets, console
from src.report import ReportGenerator
from src.modes import BasicScanner, ProScanner, StealthScanner
from colorama import init

# Initialize colorama for Windows
init()

def main():
    parser = argparse.ArgumentParser(description="Advanced Network Scanner - Portfolio Project")
    parser.add_argument("--mode", choices=["basic", "pro", "stealth"], required=True, help="Scanning mode")
    parser.add_argument("--target", required=True, help="Target IP, Range (192.168.1.1-10), or CIDR")
    parser.add_argument("--ports", default="1-1024", help="Port range (e.g. 80, 1-100, 80,443)")
    parser.add_argument("--threads", type=int, default=10, help="Number of threads (Pro mode only)")
    parser.add_argument("--timeout", type=float, default=1.0, help="Socket timeout in seconds")
    parser.add_argument("--output", action="store_true", help="Save JSON report")
    
    args = parser.parse_args()
    
    # Setup Logger
    logger = setup_logger(args.mode)
    logger.info(f"Scan started. Mode: {args.mode}, Target: {args.target}")
    
    # Parse Targets
    targets = parse_targets(args.target)
    if not targets:
        logger.error("No valid targets found.")
        sys.exit(1)
        
    console.print(f"[bold]Target Analysis:[/bold] Found {len(targets)} host(s) to scan.")
    
    # Parse Ports
    target_ports = []
    try:
        if "-" in args.ports:
            start, end = map(int, args.ports.split("-"))
            target_ports = list(range(start, end + 1))
        elif "," in args.ports:
            target_ports = [int(p) for p in args.ports.split(",")]
        else:
            target_ports = [int(args.ports)]
    except ValueError:
        console.print("[red]Invalid port format. Use 80, 1-100, or 80,443[/red]")
        sys.exit(1)

    # Execution Loop
    all_results = []
    
    for ip in targets:
        scanner = None
        if args.mode == "basic":
            scanner = BasicScanner(ip, target_ports, args.timeout)
        elif args.mode == "pro":
            scanner = ProScanner(ip, target_ports, args.timeout, args.threads)
        elif args.mode == "stealth":
            scanner = StealthScanner(ip, target_ports, args.timeout)
            
        try:
            results = scanner.scan()
            all_results.extend(results)
        except KeyboardInterrupt:
            console.print("\n[red]Scan aborted by user.[/red]")
            break
        except Exception as e:
            logger.error(f"Error scanning {ip}: {e}")
            console.print(f"[red]Error scanning {ip}: {e}[/red]")

    # Reporting
    report = ReportGenerator(all_results, args.mode)
    report.print_console()
    
    if args.output:
        report.save_json()
        
    logger.info("Scan completed.")

if __name__ == "__main__":
    main()
