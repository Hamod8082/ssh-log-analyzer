# ssh-log-analyzer

A small Python script that reads an SSH auth log and reports the failed login attempts in it. It counts them per source IP and per username, then flags every IP that keeps trying, so a brute-force attempt stands out from a couple of honest typos.

## Why this matters

Every SSH server that faces the internet gets password guessing. The attempts usually come from a small number of IPs that try common usernames like root, admin and test over and over. A raw auth.log is thousands of lines long and nobody can read that by hand, so counting attempts per source is the first step: it shows which addresses are worth blocking and which accounts are being targeted.

## How to run it

Python 3 only, standard library, nothing to install.

```
python3 ssh_log_analyzer.py --file sample/auth.log
```

Options:

- `--file` is the log to read. Defaults to `/var/log/auth.log`.
- `--threshold` is how many failed attempts an IP needs before it is flagged. Defaults to 5.
- `--top` is how many IPs the list at the end shows. Defaults to 5.

If the file is missing, or it has no lines the script can parse, it prints a message and exits with code 2 instead of pretending it worked.

## What the output looks like

This is the real output from the sample file with the default threshold:

```
Failed SSH login report for sample/auth.log
===========================================

Total failed attempts : 25
Unique source IPs     : 4
Flagged (>= 5)        : 1

Suspected brute-force sources
-----------------------------

203.0.113.45  -  15 failed attempts
    usernames : root, admin, test, oracle, ubuntu, postgres
    first seen: Jan  5 10:01:05
    last seen : Jan  5 10:02:25

Top 5 source IPs by failed attempts
-----------------------------------
  1. 203.0.113.45    15
  2. 198.51.100.7    4
  3. 203.0.113.9     4
  4. 192.0.2.77      2

```

The script reads the same sort of lines a Linux server writes:

```
Jan  5 10:01:05 web01 sshd[2231]: Failed password for root from 203.0.113.45 port 40112 ssh2
Jan  5 10:20:15 web01 sshd[2325]: Invalid user test from 203.0.113.9 port 55010
```

## What I learned

- How to parse real log lines with regular expressions, including the optional "invalid user" wording that sshd uses.
- Counting things with `collections.Counter`, and grouping values per key with `collections.defaultdict`.
- Reading an actual syslog format: the timestamp first, then host, process and message, and how much of that you can ignore.
- That a useful report is mostly about grouping and sorting, not about clever code.
- Writing a command line tool with `argparse`, and giving clear errors and exit codes when the input is bad.

## Ethics

Use this on logs from machines you own or are allowed to analyse.
