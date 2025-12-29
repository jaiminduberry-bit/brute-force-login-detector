# Brute Force Login Detection (Python)

## Overview
This project implements a Python-based brute-force login detection system using
sliding time-window analysis. It processes authentication logs to identify IP
addresses that generate multiple failed login attempts within a short time period.

The goal is to simulate how intrusion detection and SIEM tools detect brute-force
attacks in real-world environments.

---

## Features
- Per-IP failed login aggregation
- Sliding time-window detection
- Alert deduplication to avoid false positives
- Severity classification (Medium / High)
- Easily configurable thresholds

---

## Log Format
Expected log format:

YYYY-MM-DD HH:MM:SS,username,ip_address,RESULT

makefile
Copy code

Example:

2025-06-01 12:00:01,user1,192.168.1.10,FAIL

yaml
Copy code

---

## Detection Logic
- Window size: 20 seconds
- Threshold: 3 failed logins
- Alerts trigger on clustered failures
- Overlapping windows collapse into a single alert

---

## How to Run

```bash
python brute_force_detector.py