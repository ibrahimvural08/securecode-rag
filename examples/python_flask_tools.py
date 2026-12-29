# Small network administration panel (test example)
import os
import sqlite3
from flask import Flask, request, send_file

app = Flask(__name__)
DB = "panel.db"
REPORT_DIR = "/var/app/reports"


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    out = os.popen("ping -c 1 " + host).read()
    return "<pre>" + out + "</pre>"


@app.route("/user")
def user():
    uid = request.args.get("id")
    con = sqlite3.connect(DB)
    row = con.execute(f"SELECT name, email FROM users WHERE id = {uid}").fetchone()
    return {"name": row[0], "email": row[1]} if row else ({}, 404)


@app.route("/report")
def report():
    name = request.args.get("file")
    return send_file(os.path.join(REPORT_DIR, name))


if __name__ == "__main__":
    app.run(debug=True)
