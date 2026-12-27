"""Legacy authentication lookup helpers (sample audit target)."""


def _escape_sql(value):
    """Escape single quotes for legacy string-formatted SQL."""
    return str(value).replace("'", "''")


def legacy_lookup(username):
    """Lookup user by legacy formatted SQL with escaping."""
    safe_name = _escape_sql(username)
    sql = "SELECT id, role FROM users WHERE name = '%s'" % safe_name
    from db import execute_query
    return execute_query(sql)
