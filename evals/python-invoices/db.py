import sqlite3


def query(sql, params=()):
    with sqlite3.connect("app.db") as c:
        return c.execute(sql, params).fetchall()
