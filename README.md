# SecTool — Network Scanner & Security Log Analyzer

A lightweight Python command-line tool for cybersecurity professionals that combines network port scanning with authentication log analysis to identify potential threats.

## Features

### Network Scanner
- Scans target hosts for open TCP ports
- Identifies common services (SSH, HTTP, RDP, SMB, etc.)
- Flags high-risk ports commonly targeted by attackers
- Attempts basic banner grabbing on open ports
- Customizable port range and timeout settings

### Security Log Analyzer
- Parses syslog-format authentication logs (e.g., `/var/log/auth.log`)
- Detects brute-force login attempts by tracking failed logins per IP
- Identifies username enumeration attempts via invalid user patterns
- Flags off-hours login activity (midnight–5 AM)
- Tracks sudo command usage
- Generates security alerts with actionable findings

## Installation

```bash
git clone https://github.com/yourusername/sectool.git
cd sectool
```

No external dependencies required — built entirely with Python standard library.

## Usage

### Scan a host for open ports

```bash
# Scan default ports (1-1024)
python sectool.py scan 192.168.1.1

# Scan specific port range
python sectool.py scan 192.168.1.1 --ports 1-65535

# Scan with custom timeout
python sectool.py scan example.com --ports 20-443 --timeout 2
```

### Analyze authentication logs

```bash
# Analyze a log file
python sectool.py logs /var/log/auth.log

# Analyze the included sample log
python sectool.py logs sample_auth.log
```

## Sample Output

### Log Analysis

```
  FAILED LOGIN ATTEMPTS BY IP
  ----------------------------------------
    192.168.1.50         7 attempts ⚠ POSSIBLE BRUTE FORCE
    10.0.0.88            6 attempts ⚠ POSSIBLE BRUTE FORCE
    203.0.113.5          6 attempts ⚠ POSSIBLE BRUTE FORCE

  SECURITY ALERTS
  ============================================================
  [1] ⚠ Possible brute-force attack from 192.168.1.50 (7 failed attempts)
  [2] ⚠ Off-hours successful login by 'root' from 10.0.0.88 at 03:12:55
```

## Project Structure

```
sectool/
├── sectool.py          # Main tool (scanner + log analyzer)
├── sample_auth.log     # Sample log file for testing
└── README.md           # Documentation
```

## How It Works

1. **Network Scanner** uses Python's `socket` library to attempt TCP connections on each port in the specified range. Open ports are matched against a database of known services, and high-risk ports (Telnet, RDP, SMB, etc.) are flagged for review.

2. **Log Analyzer** uses regex patterns to parse syslog-format authentication logs. It tracks failed/successful logins, detects brute-force patterns (5+ failures from the same IP), identifies username enumeration, and flags off-hours activity.

## Built With

- Python 3 (standard library only — no external dependencies)
- `socket` — TCP port scanning
- `re` — Log pattern matching
- `argparse` — CLI interface
- `collections` — Data aggregation

## Author

**Ezekiel Audu** — Cybersecurity Professional  
[LinkedIn](https://linkedin.com/in/ezekiel-audu)

## License

This project is open source and available under the [MIT License](LICENSE).
