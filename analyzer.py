from collections import defaultdict
from datetime import datetime


WINDOW_SECONDS = 20
THRESHOLD = 3


ip_timestamps = defaultdict(list)

# -------------------------
# Parse the log file
# Expected format:
# YYYY-MM-DD HH:MM:SS,user,ip,RESULT
# -------------------------
with open("auth.log", "r") as log:
    for line in log:
        timestamp_str, user, ip, result = line.strip().split(",")

        if result == "FAIL":
            timestamp = datetime.strptime(
                timestamp_str, "%Y-%m-%d %H:%M:%S"
            )
            ip_timestamps[ip].append(timestamp)


# Sliding window detection

alerts = []

for ip, times in ip_timestamps.items():
    times.sort()
    start_idx = 0

    while start_idx < len(times):
        start_time = times[start_idx]
        end_idx = start_idx

        # expand window
        while (
            end_idx < len(times)
            and (times[end_idx] - start_time).total_seconds() <= WINDOW_SECONDS
        ):
            end_idx += 1

        count = end_idx - start_idx

        if count >= THRESHOLD:
            # severity classification
            if count >= 5:
                severity = "High"
            else:
                severity = "Medium"

            alert = {
                "ip": ip,
                "start": start_time,
                "end": times[end_idx - 1],
                "count": count,
                "severity": severity
            }

            alerts.append(alert)

            # skip overlapping windows
            start_idx = end_idx
        else:
            start_idx += 1





# Output results
print("\nPotential Brute Force Alerts:\n")

if not alerts:
    print("No suspicious activity detected.")
else:
    for alert in alerts:
        print(
            f"IP: {alert['ip']} | "
            f"Start: {alert['start']} | "
            f"End: {alert['end']} | "
            f"Count: {alert['count']} | "
            f"Severity: {alert['severity']}"
        )
