# Cüzdan para transferi
import sqlite3


def get_balance(db, user_id):
    row = db.execute("SELECT balance FROM wallets WHERE user_id = ?", (user_id,)).fetchone()
    return row[0] if row else 0


def transfer(db, from_user, to_user, amount):
    amount = float(amount)
    if get_balance(db, from_user) < amount:
        raise ValueError("insufficient funds")
    db.execute("UPDATE wallets SET balance = balance - ? WHERE user_id = ?", (amount, from_user))
    db.execute("UPDATE wallets SET balance = balance + ? WHERE user_id = ?", (amount, to_user))
    db.commit()
