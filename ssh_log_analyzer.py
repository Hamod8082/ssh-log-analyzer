#!/usr/bin/env python3
"""Report failed SSH logins and flag likely brute-force sources.

The script reads an auth.log style file, counts failed password attempts per
source IP address and per username, and prints a short text report.

Example:
    python3 ssh_log_analyzer.py --file sample/auth.log
"""

import argparse
import re
import sys
from collections import Counter, defaultdict

# "Failed password for root from 203.0.113.45 port 40112 ssh2"
# "Failed password for invalid user admin from 203.0.113.45 port 40124 ssh2"
FAILED_PASSWORD = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)"
)

# "Invalid user test from 203.0.113.9 port 55010"
INVALID_USER = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)")

# The timestamp at the start of a syslog line: "Jan  5 10:01:05"
TIMESTAMP = re.compile(r"^(?P<time>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")


def parse_line(line):
    """Return (time, username, ip) for a failed login line, or None otherwise.

    Lines about successful logins, disconnects and sessions do not match
    either pattern, so they are skipped.
    """
    match = FAILED_PASSWORD.search(line) or INVALID_USER.search(line)
    if match is None:
        return None

    time_match = TIMESTAMP.match(line)
    when = time_match.group("time") if time_match else "unknown"
    return when, match.group("user"), match.group("ip")


def read_attempts(path):
    """Read the log file and return a list of (time, username, ip) attempts."""
    attempts = []
    with open(path, "r", errors="replace") as log_file:
        for line in log_file:
            parsed = parse_line(line)
            if parsed is not None:
                attempts.append(parsed)
    return attempts


def summarise(attempts, threshold):
    """Count attempts per IP and per user, and pick out the flagged IPs.

    Returns a dictionary with the counters, the usernames and times seen for
    each IP, and the list of IPs that reached the threshold.
    """
    per_ip = Counter()
    per_user = Counter()
    users_seen = defaultdict(list)
    times_seen = defaultdict(list)

    for when, user, ip in attempts:
        per_ip[ip] += 1
        per_user[user] += 1
        if user not in users_seen[ip]:
            users_seen[ip].append(user)
        times_seen[ip].append(when)

    flagged = [ip for ip in per_ip if per_ip[ip] >= threshold]
    flagged.sort(key=lambda ip: per_ip[ip], reverse=True)

    return {
        "per_ip": per_ip,
        "per_user": per_user,
        "users_seen": users_seen,
        "times_seen": times_seen,
        "flagged": flagged,
    }


def print_report(path, summary, threshold, top):
    """Print the report in a plain, readable text format."""
    per_ip = summary["per_ip"]

    title = "Failed SSH login report for " + path
    print(title)
    print("=" * len(title))
    print()
    print("Total failed attempts".ljust(22) + ": " + str(sum(per_ip.values())))
    print("Unique source IPs".ljust(22) + ": " + str(len(per_ip)))
    flagged_label = ("Flagged (>= " + str(threshold) + ")").ljust(22)
    print(flagged_label + ": " + str(len(summary["flagged"])))
    print()

    heading = "Suspected brute-force sources"
    print(heading)
    print("-" * len(heading))
    if not summary["flagged"]:
        print("None. No IP reached the threshold of " + str(threshold) + ".")
    for ip in summary["flagged"]:
        times = summary["times_seen"][ip]
        print()
        print(ip + "  -  " + str(per_ip[ip]) + " failed attempts")
        print("    usernames : " + ", ".join(summary["users_seen"][ip]))
        print("    first seen: " + times[0])
        print("    last seen : " + times[-1])
    print()

    heading = "Top " + str(top) + " source IPs by failed attempts"
    print(heading)
    print("-" * len(heading))
    rank = 1
    for ip, count in per_ip.most_common(top):
        print("  " + str(rank) + ". " + ip.ljust(16) + str(count))
        rank += 1
    print()


def main():
    """Read the arguments, analyse the log and print the report."""
    parser = argparse.ArgumentParser(
        description="Report failed SSH logins and flag brute-force sources."
    )
    parser.add_argument(
        "--file",
        default="/var/log/auth.log",
        help="log file to read (default: /var/log/auth.log)",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="failed attempts before an IP is flagged (default: 5)",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=5,
        help="how many IPs to show in the top list (default: 5)",
    )
    args = parser.parse_args()

    try:
        attempts = read_attempts(args.file)
    except OSError as error:
        print("Could not read " + args.file + ": " + str(error), file=sys.stderr)
        return 2

    if not attempts:
        print(
            "No failed login lines found in " + args.file + ".",
            file=sys.stderr,
        )
        return 2

    summary = summarise(attempts, args.threshold)
    print_report(args.file, summary, args.threshold, args.top)
    return 0


if __name__ == "__main__":
    sys.exit(main())
