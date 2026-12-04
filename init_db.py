import sqlite3
from pathlib import Path
from werkzeug.security import generate_password_hash

DB_PATH = Path(__file__).resolve().parent / "clinic.db"

conn = sqlite3.connect(DB_PATH)
conn.execute("PRAGMA foreign_keys = ON")
cursor = conn.cursor()

cursor.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1
    );

    CREATE TABLE IF NOT EXISTS patients (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        blood_type TEXT NOT NULL,
        medical_notes TEXT NOT NULL,
        physician_id INTEGER NOT NULL,
        FOREIGN KEY (physician_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        action TEXT NOT NULL,
        record_id INTEGER,
        result TEXT NOT NULL,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id)
    );
""")

users = [
    ("doctor1", "physician"),
    ("doctor2", "physician"),
    ("admin", "administrator"),
    ("security", "security_analyst"),
    ("receptionist", "receptionist")
]

for username, role in users:
    cursor.execute("""
        INSERT OR IGNORE INTO users
        (username, password_hash, role)
        VALUES (?, ?, ?)
    """, (username, generate_password_hash("Demo123!"), role))

doctor1_id = cursor.execute(
    "SELECT id FROM users WHERE username = 'doctor1'"
).fetchone()[0]

doctor2_id = cursor.execute(
    "SELECT id FROM users WHERE username = 'doctor2'"
).fetchone()[0]

patients = [
    (1001, "John Doe", "O+", "Routine checkup", doctor1_id),
    (1002, "Jane Doe", "A+", "Follow-up appointment", doctor1_id),
    (1003, "Alex Miller", "B-", "Annual physical", doctor2_id),
    (1004, "Sarah Wilson", "AB+", "Blood pressure monitoring", doctor2_id),
    (1005, "Michael Brown", "O-", "Allergy consultation", doctor1_id)
]

cursor.executemany("""
    INSERT OR IGNORE INTO patients
    (id, name, blood_type, medical_notes, physician_id)
    VALUES (?, ?, ?, ?, ?)
""", patients)

conn.commit()
conn.close()

print("Azrael Patient Portal database initialized.")