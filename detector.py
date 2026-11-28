"""
SSH Brute-Force Detector
------------------------
Reads a Linux auth.log file and finds IP addresses with many failed SSH logins.

Usage:
    python detector.py sample_logs/auth.log
    python detector.py sample_logs/auth.log --threshold 3
"""

import argparse
import re
from collections import Counter, defaultdict

# Example line:
# Nov 20 10:15:01 server sshd[1234]: Failed password for root from 185.220.101.5 port 52311 ssh2
FAILED_PATTERN = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)
SUCCESS_PATTERN = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)


def parse_log(path):
    failed = Counter()
    users_tried = defaultdict(set)
    successful = []

    with open(path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            match = FAILED_PATTERN.search(line)
            if match:
                failed[match["ip"]] += 1
                users_tried[match["ip"]].add(match["user"])
                continue

            match = SUCCESS_PATTERN.search(line)
            if match:
                successful.append((match["ip"], match["user"]))

    return failed, users_tried, successful


def main():
    parser = argparse.ArgumentParser(description="Detect SSH brute-force attempts in auth.log")
    parser.add_argument("logfile", help="path to auth.log")
    parser.add_argument("--threshold", type=int, default=5,
                        help="failed attempts needed to raise an alert (default: 5)")
    args = parser.parse_args()

    failed, users_tried, successful = parse_log(args.logfile)

    print("=" * 50)
    print(" SSH Brute-Force Report")
    print("=" * 50)
    print(f"Total failed logins : {sum(failed.values())}")
    print(f"Unique source IPs   : {len(failed)}")
    print(f"Alert threshold     : {args.threshold}\n")

    suspicious = [(ip, count) for ip, count in failed.most_common() if count >= args.threshold]

    if not suspicious:
        print("No brute-force activity found.")
        return

    print(f"{'IP ADDRESS':<18}{'FAILED':<8}USERNAMES TRIED")
    print("-" * 50)
    for ip, count in suspicious:
        users = ", ".join(sorted(users_tried[ip]))
        print(f"{ip:<18}{count:<8}{users}")

    # The most important check: did an attacking IP log in successfully later?
    suspicious_ips = {ip for ip, _ in suspicious}
    compromised = [(ip, user) for ip, user in successful if ip in suspicious_ips]

    print()
    if compromised:
        print("[!] CRITICAL: successful login from a brute-forcing IP:")
        for ip, user in compromised:
            print(f"    {ip} logged in as '{user}' -> investigate this host now!")
    else:
        print("[+] No successful logins from suspicious IPs.")


if __name__ == "__main__":
    main()
