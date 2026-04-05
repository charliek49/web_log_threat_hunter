# Web Log Threat Hunter

This intermediate cybersecurity project parses Apache or Nginx access logs and flags suspicious paths, likely attack payloads, scanner user agents, and aggressive client IPs.

## Why this is a cybersecurity project

Web access logs are one of the best places to detect recon, vulnerability scanning, and exploitation attempts. This kind of log triage is common in blue-team work.

## Project Structure

```text
cybersec/
└── mid/
    └── web_log_threat_hunter/
        ├── web_log_threat_hunter.py
        └── README.md
```

## How to run

Analyze a web server access log:

```bash
cd /home/whitedevil/cybersec/mid/web_log_threat_hunter
python3 web_log_threat_hunter.py /var/log/apache2/access.log
```

Tune the per-IP alert threshold:

```bash
python3 web_log_threat_hunter.py /var/log/apache2/access.log --ip-threshold 20
```

## What it detects

- requests for admin and sensitive files
- likely SQL injection, XSS, and traversal payloads
- scanner or automation user agents
- high-volume client IPs

## Skill level

Mid level
