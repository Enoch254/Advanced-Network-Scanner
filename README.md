# 🦅 Advanced Network Scanner

A modular, Python-based network scanner designed for cybersecurity professionals. Features three distinct scanning modes, risk assessment scoring, and detailed reporting.

## 🚀 Features

### Modes
1.  **Basic Mode**: Sequential TCP connect scan with simple banner grabbing. Good for a quick check.
2.  **Pro Mode**: Multithreaded, high-speed scanning with HTTP header analysis and service fingerprinting.
3.  **Stealth Mode**: Randomized delays, shuffled port order, and "Connect-Reset" logic to minimize footprint.

### Key Capabilities
*   **Target Parsing**: Supports Single IP (`192.168.1.1`), Ranges (`192.168.1.1-10`), and CIDR (`192.168.1.0/24`).
*   **Risk Scoring**: Auto-calculates a risk score based on open ports and critical services.
*   **Reporting**: Outputs rich console tables and JSON reports.
*   **Logging**: Full audit trails in `logs/`.

## 📦 Installation

```bash
pip install -r requirements.txt
```

## 🛠 Usage

```bash
python main.py --mode [basic|pro|stealth] --target [TARGET] [OPTIONS]
```

### Examples

**1. Quick Scan of Localhost**
```bash
python main.py --mode basic --target 127.0.0.1 --ports 1-1000
```

**2. Pro (Fast) Scan of a Range**
```bash
python main.py --mode pro --target 192.168.1.1-50 --ports 80,443,8080 --threads 20 --output
```

**3. Stealth Scan (Slow & Quiet)**
```bash
python main.py --mode stealth --target 192.168.1.5 --ports 21,22,23,80
```

## 📂 Project Structure
*   `src/modes/`: Individual scanner logic.
*   `src/utils.py`: Helper functions.
*   `logs/`: Execution logs.
*   `output/`: JSON scan reports.

---
**Disclaimer**: This tool is for educational and authorized testing purposes only.
