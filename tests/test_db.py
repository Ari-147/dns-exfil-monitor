import sqlite3

conn = sqlite3.connect("C:/Users/ali14/Downloads/Internship/Task/DNS_Exfiltration_Monitor/dns-exfil-monitor/data/dns_log.db")
cursor = conn.cursor()

cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
print(cursor.fetchall())

conn.close()