import sqlite3

DB_NAME = "threatquill.db"


def connect_db():
    return sqlite3.connect(DB_NAME)


def create_table():
    conn = connect_db()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scanner TEXT,
            host TEXT,
            port TEXT,
            service TEXT,
            vulnerability TEXT,
            severity TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.commit()
    conn.close()


def insert_result(scanner, host, port, service, vulnerability, severity):
    conn = connect_db()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO scan_results (scanner, host, port, service, vulnerability, severity)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (scanner, host, port, service, vulnerability, severity))

    conn.commit()
    conn.close()


def fetch_all_results():
    conn = connect_db()
    cursor = conn.cursor()

    cursor.execute("SELECT scanner, host, port, service, vulnerability, severity, timestamp FROM scan_results")
    rows = cursor.fetchall()

    conn.close()
    return rows


def count_by_severity(level):
    conn = connect_db()
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM scan_results WHERE severity = ?", (level,))
    count = cursor.fetchone()[0]

    conn.close()
    return count


def count_all():
    conn = connect_db()
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM scan_results")
    count = cursor.fetchone()[0]

    conn.close()
    return count