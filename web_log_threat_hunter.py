#!/usr/bin/env python3
"""
Mid-level cybersecurity project:
Inspect web access logs for suspicious requests and noisy clients.
"""

from __future__ import annotations

import argparse
import re
from collections import Counter
from pathlib import Path


LOG_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[[^\]]+\] "(?P<method>[A-Z]+) (?P<path>[^"]+?) (?P<protocol>[^"]+)" '
    r"(?P<status>\d{3}) (?P<size>\S+) \"(?P<referrer>[^\"]*)\" \"(?P<agent>[^\"]*)\"$"
)

SUSPICIOUS_PATH_KEYWORDS = [
    "/admin",
    "/wp-admin",
    "/wp-login",
    "/phpmyadmin",
    "/.env",
    "/config",
    "/backup",
    "/shell",
]
PAYLOAD_PATTERNS = [
    "../",
    "%2e%2e",
    "<script",
    "union select",
    "' or '1'='1",
    "cmd=",
    "powershell",
]
SCANNER_AGENTS = [
    "sqlmap",
    "nikto",
    "nmap",
    "masscan",
    "curl",
    "python-requests",
    "gobuster",
    "dirbuster",
]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Analyze web access logs for suspicious activity."
    )
    parser.add_argument("logfile", type=Path, help="Path to Apache or Nginx access log")
    parser.add_argument(
        "--ip-threshold",
        type=int,
        default=25,
        help="Minimum requests from one IP before it is listed as noisy. Default: 25",
    )
    return parser.parse_args()


def analyze_log(logfile: Path, ip_threshold: int) -> None:
    suspicious_requests: list[str] = []
    noisy_ips: Counter[str] = Counter()
    scanner_hits: Counter[str] = Counter()
    attack_types: Counter[str] = Counter()

    with logfile.open("r", encoding="utf-8", errors="replace") as handle:
        for line_number, raw_line in enumerate(handle, start=1):
            line = raw_line.rstrip("\n")
            match = LOG_RE.match(line)
            if not match:
                continue

            ip = match["ip"]
            path = match["path"].lower()
            agent = match["agent"].lower()
            noisy_ips[ip] += 1

            reasons: list[str] = []

            if any(keyword in path for keyword in SUSPICIOUS_PATH_KEYWORDS):
                reasons.append("sensitive-path-probing")
                attack_types["sensitive-path-probing"] += 1

            if any(payload in path for payload in PAYLOAD_PATTERNS):
                reasons.append("payload-pattern")
                attack_types["payload-pattern"] += 1

            matched_agents = [name for name in SCANNER_AGENTS if name in agent]
            if matched_agents:
                reasons.append("scanner-user-agent")
                for item in matched_agents:
                    scanner_hits[item] += 1
                attack_types["scanner-user-agent"] += 1

            if reasons:
                suspicious_requests.append(
                    f"- line {line_number} | ip={ip} | reasons={','.join(reasons)} | path={match['path']}"
                )

    print("\nWeb Log Threat Hunter")
    print("-" * 21)
    print(f"Log file: {logfile}")
    print(f"Noisy IP threshold: {ip_threshold}")

    print("\nSuspicious request samples:")
    if suspicious_requests:
        for entry in suspicious_requests[:15]:
            print(entry)
        if len(suspicious_requests) > 15:
            print(f"- ... and {len(suspicious_requests) - 15} more")
    else:
        print("- No suspicious requests detected.")

    print("\nAttack categories:")
    if attack_types:
        for category, count in attack_types.most_common():
            print(f"- {category}: {count}")
    else:
        print("- No attack categories were triggered.")

    print("\nScanner user agents:")
    if scanner_hits:
        for agent, count in scanner_hits.most_common():
            print(f"- {agent}: {count}")
    else:
        print("- No known scanner agents detected.")

    print("\nNoisy client IPs:")
    high_volume = [(ip, count) for ip, count in noisy_ips.most_common() if count >= ip_threshold]
    if high_volume:
        for ip, count in high_volume:
            print(f"- {ip}: {count} requests")
    else:
        print("- No IP exceeded the request threshold.")


def main() -> None:
    args = parse_args()
    if not args.logfile.exists():
        print(f"Error: file not found: {args.logfile}")
        return

    try:
        analyze_log(args.logfile, args.ip_threshold)
    except OSError as error:
        print(f"Error reading log file: {error}")


if __name__ == "__main__":
    main()
