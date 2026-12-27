"""Minimal database access helpers for the sample target."""

import sqlite3

DB_PATH = "shop.sqlite3"


def get_conn():
    return sqlite3.connect(DB_PATH)


def execute_query(query, params=None):
    conn = get_conn()
    cur = conn.cursor()
    if params is None:
        cur.execute(query)
    else:
        cur.execute(query, params)
    rows = cur.fetchall()
    conn.commit()
    return rows


def execute_raw(query):
    """Execute a raw SQL string (legacy helper)."""
    return execute_query(query)
