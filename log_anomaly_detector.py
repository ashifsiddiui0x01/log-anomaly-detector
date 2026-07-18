#!/usr/bin/env python3
"""Simple log anomaly detector for web and auth logs."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

SUSPICIOUS_PATTERNS = (
    r"(\.\./|%2e%2e/)",
    r"(union\s+select|<script|/etc/passwd)",
    r"(wp-admin|phpmyadmin|\.env|/admin)",
)

AUTH_FAIL = re.compile(r"(failed|invalid|denied)", re.I)
IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def extract_ip(line: str) -> str | None:
    match = IP_PATTERN.search(line)
    return match.group(0) if match else None


def analyze_auth(lines: list[str]) -> list[dict]:
    failures = Counter()
    for line in lines:
        if AUTH_FAIL.search(line):
            ip = extract_ip(line) or "unknown"
            failures[ip] += 1
    alerts = []
    for ip, count in failures.items():
        if count >= 5:
            alerts.append({"type": "auth_bruteforce", "ip": ip, "failed_attempts": count})
    return alerts


def analyze_web(lines: list[str]) -> list[dict]:
    ip_hits: dict[str, int] = defaultdict(int)
    pattern_hits: list[dict] = []

    for line in lines:
        ip = extract_ip(line) or "unknown"
        for pattern in SUSPICIOUS_PATTERNS:
            if re.search(pattern, line, re.I):
                ip_hits[ip] += 1
                pattern_hits.append({"type": "suspicious_request", "ip": ip, "line": line[:200]})
                break

    alerts = list(pattern_hits)
    for ip, count in ip_hits.items():
        if count >= 10:
            alerts.append({"type": "scan_activity", "ip": ip, "hits": count})
    return alerts


def main() -> int:
    parser = argparse.ArgumentParser(description="Log anomaly detector")
    parser.add_argument("logfile", type=Path, help="Path to log file")
    parser.add_argument("--type", choices=("web", "auth"), default="web")
    parser.add_argument("--output", type=Path, help="Save alerts as JSON")
    args = parser.parse_args()

    lines = args.logfile.read_text(encoding="utf-8", errors="ignore").splitlines()
    alerts = analyze_auth(lines) if args.type == "auth" else analyze_web(lines)

    print(f"[+] Log: {args.logfile.name}")
    print(f"[+] Alerts: {len(alerts)}")
    for alert in alerts[:20]:
        print(f"    {alert}")

    if args.output:
        args.output.write_text(json.dumps(alerts, indent=2), encoding="utf-8")
        print(f"[+] Saved: {args.output}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
