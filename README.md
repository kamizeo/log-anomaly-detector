# Log & Failed-Login Anomaly Detector

A Python and SQLite security utility that parses server authentication logs, stores structured login events in a relational database, and detects potential brute-force login attempts using SQL aggregation queries.

## Features
- **Regex Log Parsing:** Extracts timestamps, source IP addresses, targeted usernames, and authentication statuses from raw log files.
- **SQLite Storage:** Normalizes and stores parsed log entries in a local SQLite database (`security_events.db`).
- **Brute-Force Detection:** Uses SQL `GROUP BY` and `HAVING` queries to flag IP addresses exceeding a failed-login threshold.

## How to Run
```bash
python3 detector.py


