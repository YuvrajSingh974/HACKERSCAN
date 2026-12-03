import sqlite3
from datetime import datetime, timezone
from flask import Flask, render_template, request, jsonify, abort
from scanner import scan_website

app = Flask(__name__)
app.config["SECRET_KEY"] = "change-this-before-deployment"
DB_PATH = "hackerscan.db"

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                score INTEGER NOT NULL,
                risk TEXT NOT NULL,
                findings TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/dashboard")
def dashboard():
    with db() as conn:
        rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 20").fetchall()
        total = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        avg = conn.execute("SELECT AVG(score) FROM scans").fetchone()[0] or 0
    scans = [dict(r) for r in rows]
    return render_template("dashboard.html", scans=scans, total=total, avg=round(avg))

@app.route("/results/<int:scan_id>")
def results(scan_id):
    with db() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row:
        abort(404)
    import json
    item = dict(row)
    item["findings"] = json.loads(item["findings"])
    return render_template("results.html", scan=item)

@app.post("/api/scan")
def api_scan():
    data = request.get_json(silent=True) or {}
    target = (data.get("url") or "").strip()
    if data.get("authorized") is not True:
        return jsonify({"error": "Confirm that you own this website or have written permission to test it."}), 400
    try:
        report = scan_website(target)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception:
        return jsonify({"error": "The scan could not be completed. Check the URL and try again."}), 502

    import json
    created = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    with db() as conn:
        cur = conn.execute(
            "INSERT INTO scans(target, score, risk, findings, created_at) VALUES(?,?,?,?,?)",
            (report["target"], report["score"], report["risk"], json.dumps(report["findings"]), created)
        )
        scan_id = cur.lastrowid
    return jsonify({"scan_id": scan_id, "score": report["score"], "risk": report["risk"],
                    "target": report["target"], "findings_count": len(report["findings"])})

@app.route("/health")
def health():
    return jsonify({"status": "ok", "app": "HackerScan"})

if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)
