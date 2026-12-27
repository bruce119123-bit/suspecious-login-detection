import sqlite3, os, json
from datetime import datetime
DB_PATH = os.path.join(os.path.dirname(__file__), "login_security.db")

def connect():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con

def init_db():
    with connect() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL DEFAULT 'User',
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )""")
        # Migrate the earlier uploaded schema safely.
        cols = {r["name"] for r in con.execute("PRAGMA table_info(users)")}
        if "name" not in cols:
            con.execute("ALTER TABLE users ADD COLUMN name TEXT NOT NULL DEFAULT 'User'")
        if "created_at" not in cols:
            con.execute("ALTER TABLE users ADD COLUMN created_at TEXT")
        con.execute("""CREATE TABLE IF NOT EXISTS login_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            ip_address TEXT, country TEXT, city TEXT, device TEXT, browser TEXT,
            operating_system TEXT, login_time TEXT NOT NULL, success INTEGER NOT NULL DEFAULT 1,
            risk_score INTEGER NOT NULL, risk_level TEXT NOT NULL, reasons TEXT,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        )""")
        cols = {r["name"] for r in con.execute("PRAGMA table_info(login_history)")}
        if "reasons" not in cols:
            con.execute("ALTER TABLE login_history ADD COLUMN reasons TEXT")
        con.execute("CREATE INDEX IF NOT EXISTS idx_history_user_time ON login_history(user_id, login_time DESC)")

def create_user(name,email,password_hash):
    with connect() as con:
        cur = con.execute("INSERT INTO users(name,email,password) VALUES(?,?,?)",(name,email,password_hash))
        return cur.lastrowid

def get_user_by_email(email):
    with connect() as con:
        return con.execute("SELECT * FROM users WHERE email=?",(email,)).fetchone()

def get_user_history(user_id):
    with connect() as con:
        return con.execute("SELECT * FROM login_history WHERE user_id=? ORDER BY id DESC",(user_id,)).fetchall()

def record_login(user_id, current, risk):
    with connect() as con:
        con.execute("""INSERT INTO login_history
        (user_id,ip_address,country,city,device,browser,operating_system,login_time,success,risk_score,risk_level,reasons)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
        (user_id,current["ip_address"],current["country"],current["city"],current["device"],current["browser"],
         current["operating_system"],datetime.now().strftime("%Y-%m-%d %H:%M:%S"),current["success"],
         risk["score"],risk["level"],json.dumps(risk["reasons"])))

def get_dashboard_data(user_id):
    with connect() as con:
        row = con.execute("""SELECT COUNT(*) total,
            SUM(CASE WHEN risk_level='HIGH' THEN 1 ELSE 0 END) high,
            SUM(CASE WHEN risk_level='MEDIUM' THEN 1 ELSE 0 END) medium,
            SUM(CASE WHEN success=0 THEN 1 ELSE 0 END) failed,
            AVG(risk_score) avg_risk FROM login_history WHERE user_id=?""",(user_id,)).fetchone()
        return {k:(row[k] or 0) for k in row.keys()}

def get_recent_logins(user_id, limit=10):
    with connect() as con:
        return con.execute("SELECT * FROM login_history WHERE user_id=? ORDER BY id DESC LIMIT ?",(user_id,limit)).fetchall()

def export_logins(user_id):
    return get_recent_logins(user_id, 10000)
