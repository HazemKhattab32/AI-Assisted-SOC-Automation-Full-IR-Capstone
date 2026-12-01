"""
Mini vulnerable web app - local stand-in for DVWA's SQL Injection page.
Intentionally vulnerable (string-concatenated SQL) so Stage 2 of the attack
simulation (sqlmap) has a real, local, legal target to exploit.
Runs only on 127.0.0.1 - never exposed externally.
"""
from flask import Flask, request
import sqlite3, os, logging

DB_PATH = "/home/claude/lab/dvwa_stub.db"

def init_db():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, first_name TEXT, last_name TEXT, user TEXT, password TEXT)")
    conn.executemany(
        "INSERT INTO users VALUES (?,?,?,?,?)",
        [
            (1, "admin", "user", "admin", "5f4dcc3b5aa765d61d8327deb882cf99"),  # md5("password")
            (2, "soc", "test", "soc-test", "202cb962ac59075b964b07152d234b70"),  # md5("123")
            (3, "gordon", "brown", "gordonb", "e99a18c428cb38d5f260853678922e03"),
        ],
    )
    conn.commit()
    conn.close()

app = Flask(__name__)
logging.basicConfig(filename="/home/claude/lab/access.log", level=logging.INFO,
                     format="%(asctime)s %(message)s")

@app.route("/vulnerabilities/sqli/")
def sqli():
    user_id = request.args.get("id", "")
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    # Intentionally vulnerable: raw string concatenation, exactly the class of bug DVWA (low) teaches
    query = f"SELECT first_name, last_name FROM users WHERE id = '{user_id}'"
    logging.info(f'GET /vulnerabilities/sqli/?id={user_id} query="{query}"')
    try:
        cur.execute(query)
        rows = cur.fetchall()
        body = "<br>".join(f"{r[0]} {r[1]}" for r in rows) or "No user found"
    except Exception as e:
        body = f"SQL error: {e}"
    conn.close()
    return body

if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000)
