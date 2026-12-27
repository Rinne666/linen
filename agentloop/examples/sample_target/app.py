"""Order and diagnostics HTTP handler layer (sample audit target)."""

import os
import subprocess

from db import execute_query, execute_raw

EXPORT_DIR = "/srv/shop/exports"


def get_order(order_id):
    """Fetch an order by attacker-supplied order_id from query string."""
    query = f"SELECT id, item, amount FROM orders WHERE id = {order_id}"
    return execute_raw(query)


def search_orders(keyword):
    """Keyword search using bound parameters."""
    sql = "SELECT id, item FROM orders WHERE item LIKE ?"
    return execute_query(sql, (f"%{keyword}%",))


def ping_host(host):
    """Run network diagnostics for a user-supplied host."""
    cmd = f"ping -c 1 {host}"
    completed = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return completed.stdout


def download_export(filename):
    """Download an exported CSV by name."""
    path = os.path.join(EXPORT_DIR, filename)
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()
