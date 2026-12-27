"""Extended benchmark target: mixed vulnerable and safe handlers."""
import os
import pickle
import shlex
import subprocess


def ext_orders_by_id(conn, order_id):
    query = f"SELECT * FROM orders WHERE id = {order_id}"
    return conn.execute(query).fetchall()


def ext_orders_safe(conn, order_id):
    query = "SELECT * FROM orders WHERE id = ?"
    return conn.execute(query, (order_id,)).fetchall()


def ext_ping_host(host):
    cmd = f"ping -c 1 {host}"
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout


def ext_ping_safe(host):
    argv = ["ping", "-c", "1", *shlex.split(host)]
    return subprocess.run(argv, shell=False, capture_output=True, text=True).stdout


def ext_read_export(filename):
    root = "/srv/exports"
    path = os.path.join(root, filename)
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def ext_read_export_safe(filename):
    root = os.path.realpath("/srv/exports")
    path = os.path.realpath(os.path.join(root, filename))
    if not path.startswith(root + os.sep):
        raise ValueError("outside export root")
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def ext_load_blob(raw):
    return pickle.loads(raw)


def ext_load_json(raw):
    import json
    return json.loads(raw)
