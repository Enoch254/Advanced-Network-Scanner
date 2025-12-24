# Vulnerability Database
# Maps Port Number -> Risk Context

PORT_RISK_DB = {
    21: {
        "service": "FTP",
        "risk_level": "High",
        "description": "File Transfer Protocol (Unencrypted). Passwords sent in cleartext.",
        "advice": "Use SFTP (Port 22). Disable if not needed.",
        "exploitable": True
    },
    22: {
        "service": "SSH",
        "risk_level": "Medium",
        "description": "Secure Shell. Standard for management, but a target for brute force.",
        "advice": "Ensure strong passwords or key-based auth. Disable root login.",
        "exploitable": False
    },
    23: {
        "service": "Telnet",
        "risk_level": "Critical",
        "description": "Legacy remote administration. COMPLETELY INSECURE. Cleartext passwords.",
        "advice": "DISABLE IMMEDIATELY. Replace with SSH.",
        "exploitable": True
    },
    25: {
        "service": "SMTP",
        "risk_level": "Medium",
        "description": "Email Relay. Open relays can be abused for spam.",
        "advice": "Ensure strict relay controls. Use secure SMTP (587/465).",
        "exploitable": False
    },
    53: {
        "service": "DNS",
        "risk_level": "Low",
        "description": "Domain Name System. Exposed DNS can be used for amplification attacks.",
        "advice": "Restrict recursion to internal networks only.",
        "exploitable": False
    },
    80: {
        "service": "HTTP",
        "risk_level": "Low",
        "description": "Web Server (Unencrypted).",
        "advice": "Redirect to HTTPS (Port 443). Ensure software is patched.",
        "exploitable": False
    },
    443: {
        "service": "HTTPS",
        "risk_level": "Safe",
        "description": "Files served over SSL/TLS.",
        "advice": "Ensure TLS 1.2+ is enforced. Monitor for certificate expiry.",
        "exploitable": False
    },
    445: {
        "service": "SMB",
        "risk_level": "Critical",
        "description": "Windows File Sharing. MAJOR target for ransomware (WannaCry, EternalBlue).",
        "advice": "BLOCK from internet. Disable SMBv1. Require authentication.",
        "exploitable": True
    },
    3306: {
        "service": "MySQL",
        "risk_level": "High",
        "description": "Database Server. Should not be exposed to the internet.",
        "advice": "Bind to localhost/VPN only. Enforce strong auth.",
        "exploitable": True
    },
    3389: {
        "service": "RDP",
        "risk_level": "High",
        "description": "Remote Desktop. Frequent target for brute force and ransomware.",
        "advice": "Use VPN instead of exposing RDP directly. Enable NLA.",
        "exploitable": True
    },
    8080: {
        "service": "HTTP-Proxy",
        "risk_level": "Medium",
        "description": "Alt Web Server / Proxy. Often development servers left vulnerable.",
        "advice": "Identify the service. Ensure it has authentication.",
        "exploitable": False
    }
}

DEFAULT_RISK = {
    "service": "Unknown",
    "risk_level": "Unknown",
    "description": "Uncommon port.",
    "advice": "Investigate why this port is open.",
    "exploitable": False
}

def get_port_risk(port):
    """Returns the risk dictionary for a given port."""
    return PORT_RISK_DB.get(port, DEFAULT_RISK)
