"""SQLite storage for TrustLayer Care. Demo data is fictional and labelled.

Every query is parameterized: user text is data, never SQL.
"""

import json
import os
import sqlite3

import logic

HERE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(HERE, "trustlayer.db")


def connect(path=DB_PATH):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(path=DB_PATH):
    conn = connect(path)
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY, username TEXT UNIQUE, role TEXT,
        password_hash TEXT, totp_secret TEXT, totp_on INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS backup_codes(
        id INTEGER PRIMARY KEY, user_id INTEGER, code_hash TEXT,
        used INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS plans(
        id INTEGER PRIMARY KEY, name TEXT, price INTEGER,
        promise TEXT, features TEXT);
    CREATE TABLE IF NOT EXISTS scope_items(
        id INTEGER PRIMARY KEY, title TEXT, included INTEGER);
    CREATE TABLE IF NOT EXISTS change_requests(
        id INTEGER PRIMARY KEY, client TEXT, text TEXT, kind TEXT,
        reply TEXT, status TEXT DEFAULT 'open');
    CREATE TABLE IF NOT EXISTS checks(
        id INTEGER PRIMARY KEY, label TEXT, done INTEGER, note TEXT);
    CREATE TABLE IF NOT EXISTS email_checks(
        id INTEGER PRIMARY KEY, domain TEXT, verdict TEXT, detail TEXT);
    """)
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        # Demo logins, printed in the README: owner / trustlayer,
        # client / clientdemo. Stored only as slow salted hashes.
        conn.execute(
            "INSERT INTO users(username, role, password_hash) VALUES(?,?,?)",
            ("owner", "owner", logic.hash_password("trustlayer")))
        conn.execute(
            "INSERT INTO users(username, role, password_hash) VALUES(?,?,?)",
            ("client", "client", logic.hash_password("clientdemo")))
        for name, price, promise, features in logic.DEFAULT_PLANS:
            conn.execute(
                "INSERT INTO plans(name, price, promise, features) "
                "VALUES(?,?,?,?)",
                (name, price, promise, json.dumps(features)))
        scope = [
            ("Home, services and contact pages", 1),
            ("Online booking form with email alerts", 1),
            ("Two rounds of text and photo revisions", 1),
            ("Copywriting and rewriting page text", 0),
            ("Online shop and payment setup", 0),
            ("Logo and brand identity design", 0),
        ]
        conn.executemany(
            "INSERT INTO scope_items(title, included) VALUES(?,?)", scope)
        checks = [
            ("Updates", 1, "all updates applied, forms re-tested after"),
            ("Backups", 1, "weekly off-site copy taken, restore tested"),
            ("Security scan", 1, "no malware or hacked pages found"),
            ("Uptime", 1, "site reachable every check this month"),
            ("Speed check", 0, "scheduled for next week"),
        ]
        conn.executemany(
            "INSERT INTO checks(label, done, note) VALUES(?,?,?)", checks)
    conn.commit()
    return conn


def get_user(conn, username):
    return conn.execute("SELECT * FROM users WHERE username=?",
                        (username,)).fetchone()


def set_totp(conn, user_id, secret, on):
    conn.execute("UPDATE users SET totp_secret=?, totp_on=? WHERE id=?",
                 (secret, 1 if on else 0, user_id))
    conn.commit()


def replace_backup_codes(conn, user_id, codes):
    conn.execute("DELETE FROM backup_codes WHERE user_id=?", (user_id,))
    conn.executemany(
        "INSERT INTO backup_codes(user_id, code_hash) VALUES(?,?)",
        [(user_id, logic.hash_backup_code(c)) for c in codes])
    conn.commit()


def use_backup_code(conn, user_id, code):
    """A backup code works once; the second try is refused."""
    row = conn.execute(
        "SELECT id FROM backup_codes WHERE user_id=? AND code_hash=? "
        "AND used=0", (user_id, logic.hash_backup_code(code))).fetchone()
    if not row:
        return False
    conn.execute("UPDATE backup_codes SET used=1 WHERE id=?", (row["id"],))
    conn.commit()
    return True


def plans(conn):
    rows = conn.execute("SELECT * FROM plans ORDER BY price").fetchall()
    return [(r["name"], r["price"], r["promise"], json.loads(r["features"]))
            for r in rows]


def set_plan_price(conn, name, price):
    conn.execute("UPDATE plans SET price=? WHERE name=?", (price, name))
    conn.commit()


def scope_items(conn):
    return [(r["title"], bool(r["included"])) for r in conn.execute(
        "SELECT * FROM scope_items ORDER BY included DESC, id")]


def goodwill_used(conn):
    return conn.execute(
        "SELECT COUNT(*) FROM change_requests WHERE kind='goodwill'"
    ).fetchone()[0]


def add_change_request(conn, client, text):
    kind, reply = logic.classify_request(
        text, scope_items(conn), goodwill_used(conn))
    conn.execute(
        "INSERT INTO change_requests(client, text, kind, reply) "
        "VALUES(?,?,?,?)", (client, text, kind, reply))
    conn.commit()
    return kind, reply


def change_requests(conn):
    return conn.execute(
        "SELECT * FROM change_requests ORDER BY id DESC").fetchall()


def checks(conn):
    return [(r["label"], bool(r["done"]), r["note"]) for r in conn.execute(
        "SELECT * FROM checks ORDER BY id")]


def save_email_check(conn, domain, verdict, detail):
    conn.execute(
        "INSERT INTO email_checks(domain, verdict, detail) VALUES(?,?,?)",
        (domain, verdict, detail))
    conn.commit()


def last_email_check(conn):
    return conn.execute(
        "SELECT * FROM email_checks ORDER BY id DESC LIMIT 1").fetchone()
