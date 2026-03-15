#!/usr/bin/env python3
"""
SecTool - Network Scanner & Security Log Analyzer
Author: Ezekiel Audu
Description: A lightweight command-line security tool that performs network port scanning
             and analyzes authentication logs to detect suspicious activity.
"""

import socket
import argparse
import re
import json
import sys
from datetime import datetime
from collections import Counter, defaultdict


# ============================================================
# NETWORK SCANNER
# ============================================================

# Common ports and their typical services
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "MS-RPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle DB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
}

# Ports commonly targeted by attackers
HIGH_RISK_PORTS = {23, 135, 139, 445, 1433, 3389, 5900, 6379, 27017}


def scan_port(target, port, timeout=1):
    """Attempt to connect to a single port on the target host."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((target, port))
        sock.close()
        return result == 0
    except socket.error:
        return False


def resolve_host(target):
    """Resolve hostname to IP address."""
    try:
        ip = socket.gethostbyname(target)
        return ip
    except socket.gaierror:
        return None


def grab_banner(target, port, timeout=2):
    """Attempt to grab the service banner from an open port."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((target, port))
        sock.send(b"HEAD / HTTP/1.1\r\nHost: target\r\n\r\n")
        banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
        sock.close()
        return banner[:100] if banner else None
    except Exception:
        return None


def run_scan(target, port_range="1-1024", timeout=1):
    """Scan a target host for open ports within the given range."""
    print(f"\n{'='*60}")
    print(f"  SecTool - Network Scanner")
    print(f"{'='*60}")

    # Resolve target
    ip = resolve_host(target)
    if not ip:
        print(f"\n  [ERROR] Could not resolve host: {target}")
        return []

    print(f"  Target : {target} ({ip})")
    print(f"  Ports  : {port_range}")
    print(f"  Timeout: {timeout}s")
    print(f"  Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*60}\n")

    # Parse port range
    if "-" in port_range:
        start, end = map(int, port_range.split("-"))
    else:
        start = end = int(port_range)

    open_ports = []
    total = end - start + 1

    for i, port in enumerate(range(start, end + 1), 1):
        # Progress indicator
        if total > 50 and i % 100 == 0:
            pct = (i / total) * 100
            print(f"  Scanning... {pct:.0f}% ({i}/{total} ports)", end="\r")

        if scan_port(ip, port, timeout):
            service = COMMON_PORTS.get(port, "Unknown")
            risk = "HIGH RISK" if port in HIGH_RISK_PORTS else "Standard"
            banner = grab_banner(ip, port)

            port_info = {
                "port": port,
                "service": service,
                "risk": risk,
                "banner": banner,
            }
            open_ports.append(port_info)

            risk_flag = " ⚠" if port in HIGH_RISK_PORTS else ""
            print(f"  [OPEN] Port {port:<6} | {service:<15} | {risk}{risk_flag}")
            if banner:
                print(f"         Banner: {banner[:80]}")

    # Summary
    print(f"\n{'='*60}")
    print(f"  SCAN SUMMARY")
    print(f"{'='*60}")
    print(f"  Ports scanned : {total}")
    print(f"  Open ports    : {len(open_ports)}")

    high_risk = [p for p in open_ports if p["risk"] == "HIGH RISK"]
    if high_risk:
        print(f"  High-risk ports: {len(high_risk)}")
        print(f"\n  ⚠ RECOMMENDATIONS:")
        for p in high_risk:
            print(f"    - Port {p['port']} ({p['service']}): Consider closing or restricting access")
    else:
        print(f"  High-risk ports: None detected")

    print(f"  Completed: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*60}\n")

    return open_ports


# ============================================================
# LOG PARSER & ANALYZER
# ============================================================

# Patterns for common log formats
LOG_PATTERNS = {
    "failed_ssh": re.compile(
        r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)"
    ),
    "accepted_ssh": re.compile(
        r"Accepted (?:password|publickey) for (\S+) from (\d+\.\d+\.\d+\.\d+)"
    ),
    "sudo_attempt": re.compile(
        r"sudo:\s+(\S+).*COMMAND=(.*)"
    ),
    "invalid_user": re.compile(
        r"Invalid user (\S+) from (\d+\.\d+\.\d+\.\d+)"
    ),
}

# Thresholds for alerting
BRUTE_FORCE_THRESHOLD = 5  # Failed attempts from same IP
UNUSUAL_HOUR_START = 0     # Midnight
UNUSUAL_HOUR_END = 5       # 5 AM


def parse_timestamp(line):
    """Extract timestamp from a syslog-format line."""
    match = re.match(r"(\w{3}\s+\d+\s+\d+:\d+:\d+)", line)
    if match:
        try:
            ts = datetime.strptime(match.group(1), "%b %d %H:%M:%S")
            ts = ts.replace(year=datetime.now().year)
            return ts
        except ValueError:
            pass
    return None


def analyze_logs(log_file):
    """Parse and analyze a security log file for suspicious activity."""
    print(f"\n{'='*60}")
    print(f"  SecTool - Security Log Analyzer")
    print(f"{'='*60}")
    print(f"  Log file: {log_file}")
    print(f"  Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*60}\n")

    # Counters
    failed_logins = Counter()       # IP -> count of failed logins
    failed_users = Counter()        # Username -> count of failures
    successful_logins = []          # List of (user, ip, timestamp)
    invalid_users = Counter()       # Invalid username -> count
    sudo_commands = []              # List of (user, command)
    total_lines = 0
    alerts = []

    try:
        with open(log_file, "r") as f:
            for line in f:
                total_lines += 1
                timestamp = parse_timestamp(line)

                # Check for failed SSH logins
                match = LOG_PATTERNS["failed_ssh"].search(line)
                if match:
                    user, ip = match.groups()
                    failed_logins[ip] += 1
                    failed_users[user] += 1

                    # Check for off-hours activity
                    if timestamp and UNUSUAL_HOUR_START <= timestamp.hour < UNUSUAL_HOUR_END:
                        alerts.append(
                            f"Off-hours failed login attempt for '{user}' from {ip} at {timestamp.strftime('%H:%M:%S')}"
                        )

                # Check for successful logins
                match = LOG_PATTERNS["accepted_ssh"].search(line)
                if match:
                    user, ip = match.groups()
                    successful_logins.append((user, ip, timestamp))

                    if timestamp and UNUSUAL_HOUR_START <= timestamp.hour < UNUSUAL_HOUR_END:
                        alerts.append(
                            f"Off-hours successful login by '{user}' from {ip} at {timestamp.strftime('%H:%M:%S')}"
                        )

                # Check for invalid users
                match = LOG_PATTERNS["invalid_user"].search(line)
                if match:
                    user, ip = match.groups()
                    invalid_users[user] += 1

                # Check for sudo usage
                match = LOG_PATTERNS["sudo_attempt"].search(line)
                if match:
                    user, command = match.groups()
                    sudo_commands.append((user, command.strip()))

    except FileNotFoundError:
        print(f"  [ERROR] Log file not found: {log_file}")
        return
    except PermissionError:
        print(f"  [ERROR] Permission denied: {log_file}")
        return

    # --- RESULTS ---

    # Failed logins by IP
    print(f"  FAILED LOGIN ATTEMPTS BY IP")
    print(f"  {'-'*40}")
    if failed_logins:
        for ip, count in failed_logins.most_common(10):
            flag = " ⚠ POSSIBLE BRUTE FORCE" if count >= BRUTE_FORCE_THRESHOLD else ""
            print(f"    {ip:<20} {count:>4} attempts{flag}")
            if count >= BRUTE_FORCE_THRESHOLD:
                alerts.append(
                    f"Possible brute-force attack from {ip} ({count} failed attempts)"
                )
    else:
        print(f"    No failed login attempts found.")
    print()

    # Most targeted usernames
    print(f"  MOST TARGETED USERNAMES")
    print(f"  {'-'*40}")
    if failed_users:
        for user, count in failed_users.most_common(10):
            print(f"    {user:<20} {count:>4} failures")
    else:
        print(f"    None found.")
    print()

    # Invalid usernames (enumeration attempts)
    if invalid_users:
        print(f"  INVALID USERNAME ATTEMPTS (Possible Enumeration)")
        print(f"  {'-'*40}")
        for user, count in invalid_users.most_common(10):
            print(f"    {user:<20} {count:>4} attempts")
        print()

    # Successful logins
    print(f"  SUCCESSFUL LOGINS")
    print(f"  {'-'*40}")
    if successful_logins:
        for user, ip, ts in successful_logins[-10:]:
            time_str = ts.strftime('%b %d %H:%M') if ts else "Unknown time"
            print(f"    {user:<15} from {ip:<20} at {time_str}")
    else:
        print(f"    No successful logins found.")
    print()

    # Sudo commands
    if sudo_commands:
        print(f"  SUDO COMMAND USAGE")
        print(f"  {'-'*40}")
        for user, cmd in sudo_commands[-10:]:
            print(f"    [{user}] {cmd[:60]}")
        print()

    # Alerts
    print(f"{'='*60}")
    print(f"  SECURITY ALERTS")
    print(f"{'='*60}")
    if alerts:
        for i, alert in enumerate(alerts, 1):
            print(f"  [{i}] ⚠ {alert}")
    else:
        print(f"  ✓ No critical alerts detected.")

    # Summary
    print(f"\n{'='*60}")
    print(f"  ANALYSIS SUMMARY")
    print(f"{'='*60}")
    print(f"  Total log lines parsed    : {total_lines}")
    print(f"  Unique source IPs (failed): {len(failed_logins)}")
    print(f"  Total failed attempts     : {sum(failed_logins.values())}")
    print(f"  Successful logins         : {len(successful_logins)}")
    print(f"  Sudo commands logged      : {len(sudo_commands)}")
    print(f"  Security alerts raised    : {len(alerts)}")
    print(f"  Completed: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*60}\n")


# ============================================================
# CLI INTERFACE
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description="SecTool - Network Scanner & Security Log Analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  Scan a host for open ports:
    python sectool.py scan 192.168.1.1
    python sectool.py scan example.com --ports 1-65535 --timeout 2

  Analyze a log file:
    python sectool.py logs /var/log/auth.log
    python sectool.py logs sample_auth.log
        """,
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Scan command
    scan_parser = subparsers.add_parser("scan", help="Scan a target for open ports")
    scan_parser.add_argument("target", help="Target IP address or hostname")
    scan_parser.add_argument(
        "--ports", "-p", default="1-1024", help="Port range to scan (default: 1-1024)"
    )
    scan_parser.add_argument(
        "--timeout", "-t", type=float, default=1, help="Timeout per port in seconds (default: 1)"
    )

    # Log analysis command
    log_parser = subparsers.add_parser("logs", help="Analyze a security log file")
    log_parser.add_argument("logfile", help="Path to the log file to analyze")

    args = parser.parse_args()

    if args.command == "scan":
        run_scan(args.target, args.ports, args.timeout)
    elif args.command == "logs":
        analyze_logs(args.logfile)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
