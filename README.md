# SSH Brute-Force Detector

A small Python tool that reads a Linux `auth.log` file and finds IP addresses that are trying to guess SSH passwords (brute-force attacks).

This is a common first task for a **SOC Analyst**: look at authentication logs, spot the attacker, and check whether the attack was successful.

## What it does

- Counts failed SSH logins per IP address
- Shows which usernames each IP tried
- Raises an alert when an IP passes the threshold (default: 5 failures)
- **Warns you if an attacking IP later logged in successfully** (possible compromise)

## Requirements

- Python 3.8+
- No extra libraries (standard library only)

## Usage

```bash
python detector.py sample_logs/auth.log
python detector.py sample_logs/auth.log --threshold 3
```

## Example output

```
==================================================
 SSH Brute-Force Report
==================================================
Total failed logins : 16
Unique source IPs   : 4
Alert threshold     : 5

IP ADDRESS        FAILED  USERNAMES TRIED
--------------------------------------------------
45.155.205.233    7       deploy, ftp, git, pi, ubuntu, user
185.220.101.5     6       admin, oracle, root, test

[!] CRITICAL: successful login from a brute-forcing IP:
    45.155.205.233 logged in as 'deploy' -> investigate this host now!
```

## What a SOC analyst would do next

1. Block the attacking IPs on the firewall
2. Check the IPs on [AbuseIPDB](https://www.abuseipdb.com/) or [VirusTotal](https://www.virustotal.com/)
3. If a login was successful: disable the account, reset the password, and investigate the host
4. Harden SSH: key-based login only, `PermitRootLogin no`, and tools like `fail2ban`

## What I learned

- How Linux SSH authentication logs look
- Using regular expressions to parse log lines
- The difference between a failed attack and a successful compromise

> The sample log in `sample_logs/` is fake data made for practice.
