import sqlite3

conn = sqlite3.connect("users.db")
cursor = conn.cursor()

print("\n===== USERS TABLE STRUCTURE =====")
cursor.execute("PRAGMA table_info(users)")
for row in cursor.fetchall():
    print(row)

print("\n===== SCAN_HISTORY TABLE STRUCTURE =====")
cursor.execute("PRAGMA table_info(scan_history)")
for row in cursor.fetchall():
    print(row)

print("\n===== USERS DATA =====")
cursor.execute("SELECT * FROM users")
for row in cursor.fetchall():
    print(row)

print("\n===== SCAN HISTORY SAMPLE =====")
cursor.execute("SELECT * FROM scan_history LIMIT 5")
for row in cursor.fetchall():
    print(row)

conn.close()