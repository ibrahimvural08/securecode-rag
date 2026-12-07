# Güvenli yazılmış örnek (yanlış alarm testi)
import sqlite3
import subprocess
from pathlib import Path

BASE = Path("/var/app/reports").resolve()


def get_user(con: sqlite3.Connection, uid: int):
    return con.execute("SELECT name FROM users WHERE id = ?", (int(uid),)).fetchone()


def ping(host: str) -> str:
    if not host.replace(".", "").isdigit():
        raise ValueError("invalid host")
    return subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True).stdout


def read_report(name: str) -> str:
    p = (BASE / name).resolve()
    if BASE not in p.parents:
        raise PermissionError("outside base dir")
    return p.read_text()
