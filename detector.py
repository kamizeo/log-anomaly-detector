import sqlite3
import re

DB_NAME = "security_events.db"
LOG_FILE = "auth.log"
THRESHOLD = 5


def init_db(conn):
    cursor = conn.cursor()
    cursor.execute("DROP TABLE IF EXISTS login_logs")
    cursor.execute("""
        CREATE TABLE login_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            username TEXT NOT NULL,
            status TEXT NOT NULL
        )
    """)
    conn.commit()


def parse_and_store_logs(conn, filepath):
    pattern = re.compile(
        r"^(?P<timestamp>[\d\-:\s]+)\s*\|\s*IP:\s*(?P<ip>[\d.]+)\s*\|\s*USER:\s*(?P<user>\w+)\s*\|\s*STATUS:\s*(?P<status>\w+)$"
    )
    cursor = conn.cursor()
    inserted = 0

    with open(filepath, "r", encoding="utf-8") as file:
        for line in file:
            match = pattern.match(line.strip())
            if match:
                cursor.execute(
                    "INSERT INTO login_logs (timestamp, ip_address, username, status) VALUES (?, ?, ?, ?)",
                    (match.group("timestamp").strip(), match.group("ip"), match.group("user"), match.group("status"))
                )
                inserted += 1

    conn.commit()
    print(f"[+] Parsed and stored {inserted} log entries into {DB_NAME}.\n")


def detect_brute_force(conn, threshold):
    cursor = conn.cursor()
    query = """
        SELECT ip_address, COUNT(*) AS failed_attempts, GROUP_CONCAT(DISTINCT username) AS targeted_users
        FROM login_logs
        WHERE status = 'FAILED'
        GROUP BY ip_address
        HAVING COUNT(*) >= ?
        ORDER BY failed_attempts DESC
    """
    cursor.execute(query, (threshold,))
    alerts = cursor.fetchall()

    print("=== SECURITY ALERT REPORT ===")
    if not alerts:
        print("No brute-force anomalies detected.")
    else:
        for ip, count, users in alerts:
            print(f"[ALERT] Potential Brute-Force Attack Detected!")
            print(f"        Source IP      : {ip}")
            print(f"        Failed Attempts: {count}")
            print(f"        Targeted Users : {users}\n")


def main():
    conn = sqlite3.connect(DB_NAME)
    init_db(conn)
    parse_and_store_logs(conn, LOG_FILE)
    detect_brute_force(conn, THRESHOLD)
    conn.close()


if __name__ == "__main__":
    main()
