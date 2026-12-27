"""Single-admin authentication for the local agentloop HTTP server (stdlib only).

Mechanisms ported from ARTEX's management plane (`server/auth.go`), adapted to
agentloop's constraints:
- password hashed with scrypt (PBKDF2 fallback) and never stored/returned in clear;
- HS256 JWT implemented with hmac + sha256, signing key in `runs_root/_auth/jwt.key` (0600, never served);
- first-run setup token (`runs_root/_auth/setup-token.txt`, 0600) required by POST /api/auth/init;
- per-IP login failure limiter, revoked-token table (logout / password change bumps password_version);
- disabled by default (`AGENTLOOP_AUTH=1` or `create_server(..., auth_enabled=True)` enables it).
"""

from __future__ import annotations

import base64
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import sqlite3
import threading
import time

COOKIE_NAME = "agentloop_session"
DEFAULT_TTL_SECONDS = 7 * 24 * 3600
FAIL_LIMIT = 5
FAIL_WINDOW_SECONDS = 60.0
USERNAME = "admin"


class AuthError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def hash_password(password: str) -> str:
    validate_password(password)
    salt = secrets.token_bytes(16)
    try:
        dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
        return f"scrypt$16384$8$1${salt.hex()}${dk.hex()}"
    except ValueError:
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 240_000, dklen=32)
        return f"pbkdf2$240000${salt.hex()}${dk.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        parts = encoded.split("$")
        if parts[0] == "scrypt" and len(parts) == 6:
            n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
            salt, want = bytes.fromhex(parts[4]), bytes.fromhex(parts[5])
            got = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=len(want))
            return hmac.compare_digest(got, want)
        if parts[0] == "pbkdf2" and len(parts) == 4:
            iters = int(parts[1])
            salt, want = bytes.fromhex(parts[2]), bytes.fromhex(parts[3])
            got = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters, dklen=len(want))
            return hmac.compare_digest(got, want)
    except (ValueError, TypeError):
        return False
    return False


def validate_password(password: str) -> None:
    if not isinstance(password, str):
        raise AuthError(400, "password must be a string")
    size = len(password.encode("utf-8"))
    if size < 8 or size > 72:
        raise AuthError(400, "password must be 8-72 bytes")


class AuthManager:
    def __init__(self, runs_root: str | Path, enabled: bool = False, ttl_seconds: int = DEFAULT_TTL_SECONDS):
        self.enabled = bool(enabled)
        self.root = Path(runs_root) / "_auth"
        self.db_path = self.root / "auth.sqlite3"
        self.key_path = self.root / "jwt.key"
        self.setup_token_path = self.root / "setup-token.txt"
        self.ttl_seconds = int(ttl_seconds)
        self._lock = threading.RLock()
        self._fails: dict[str, list[float]] = {}
        self._key: bytes | None = None
        if self.enabled:
            self.root.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(self.root, 0o700)
            except OSError:
                pass
            self._init_store()

    # ---- storage ----
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    @contextmanager
    def _db(self):
        conn = self._connect()
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_store(self) -> None:
        with self._db() as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            conn.execute("CREATE TABLE IF NOT EXISTS revoked (jti TEXT PRIMARY KEY, exp INTEGER NOT NULL, revoked_at INTEGER NOT NULL)")
            conn.execute("CREATE TABLE IF NOT EXISTS login_failures (id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL, ts REAL NOT NULL)")
            conn.execute("CREATE TABLE IF NOT EXISTS sessions (jti TEXT PRIMARY KEY, issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER)")
        for path in (self.db_path, self.key_path, self.setup_token_path):
            try:
                if path.exists():
                    os.chmod(path, 0o600)
            except OSError:
                pass
        self._key = self._load_or_create_key()
        if not self.initialized:
            self._ensure_setup_token()

    def _get_meta(self, key: str) -> str | None:
        with self._db() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row["value"] if row else None

    def _set_meta(self, key: str, value: str) -> None:
        with self._db() as conn:
            conn.execute("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))

    def _load_or_create_key(self) -> bytes:
        if self.key_path.exists():
            raw = self.key_path.read_bytes()
            if len(raw) != 32:
                raise RuntimeError(f"jwt key {self.key_path} must be exactly 32 bytes")
            return raw
        raw = secrets.token_bytes(32)
        fd = os.open(str(self.key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, raw)
        finally:
            os.close(fd)
        return raw

    @property
    def initialized(self) -> bool:
        return bool(self._get_meta("password_hash"))

    @property
    def password_version(self) -> int:
        return int(self._get_meta("password_version") or "1")

    def _ensure_setup_token(self) -> str:
        if self.setup_token_path.exists():
            token = self.setup_token_path.read_text(encoding="utf-8").strip()
            if token:
                return token
        token = secrets.token_urlsafe(24)
        fd = os.open(str(self.setup_token_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, token.encode("utf-8"))
        finally:
            os.close(fd)
        return token

    def setup_token(self) -> str | None:
        if not self.enabled or self.initialized:
            return None
        return self._ensure_setup_token()

    # ---- token helpers ----
    def _jwt(self, payload: dict) -> str:
        assert self._key is not None
        header = _b64e(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        body = _b64e(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        signing_input = f"{header}.{body}".encode("ascii")
        sig = _b64e(hmac.new(self._key, signing_input, hashlib.sha256).digest())
        return f"{header}.{body}.{sig}"

    def issue_token(self) -> dict:
        if not self.enabled:
            raise AuthError(400, "auth is disabled")
        if not self.initialized:
            raise AuthError(409, "auth not initialized")
        now = int(time.time())
        payload = {
            "sub": USERNAME, "iat": now, "exp": now + self.ttl_seconds,
            "pv": self.password_version, "jti": secrets.token_hex(12),
        }
        token = self._jwt(payload)
        with self._db() as conn:
            conn.execute(
                "INSERT INTO sessions(jti, issued_at, expires_at, revoked_at) VALUES(?,?,?,NULL)"
                " ON CONFLICT(jti) DO NOTHING",
                (payload["jti"], now, payload["exp"]),
            )
        return {"token": token, "token_type": "Bearer", "username": USERNAME, "expires_at": payload["exp"], "password_version": payload["pv"]}

    def verify_token(self, token: str | None) -> dict | None:
        if not self.enabled:
            return {"sub": USERNAME, "enabled": False}
        if not token or not isinstance(token, str):
            return None
        parts = token.split(".")
        if len(parts) != 3:
            return None
        try:
            header = json.loads(_b64d(parts[0]).decode("utf-8"))
            payload = json.loads(_b64d(parts[1]).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        if not isinstance(header, dict) or header.get("alg") != "HS256":
            return None
        assert self._key is not None
        want = hmac.new(self._key, f"{parts[0]}.{parts[1]}".encode("ascii"), hashlib.sha256).digest()
        try:
            got = _b64d(parts[2])
        except (ValueError, TypeError):
            return None
        if not hmac.compare_digest(got, want):
            return None
        now = int(time.time())
        if not isinstance(payload, dict):
            return None
        exp = payload.get("exp")
        if not isinstance(exp, int) or exp <= now:
            return None
        if payload.get("sub") != USERNAME:
            return None
        if payload.get("pv") != self.password_version:
            return None
        jti = payload.get("jti")
        if not isinstance(jti, str) or not jti:
            return None
        with self._db() as conn:
            if conn.execute("SELECT 1 FROM revoked WHERE jti=?", (jti,)).fetchone():
                return None
            conn.execute("DELETE FROM revoked WHERE exp < ?", (now,))
        return payload

    # ---- lifecycle ----
    def init_password(self, token: str, password: str) -> dict:
        if not self.enabled:
            raise AuthError(400, "auth is disabled")
        with self._lock:
            if self.initialized:
                raise AuthError(409, "auth already initialized")
            want = self.setup_token()
            if not isinstance(token, str) or not want or not hmac.compare_digest(token, want):
                raise AuthError(403, "invalid setup token")
            encoded = hash_password(password)
            self._set_meta("password_hash", encoded)
            self._set_meta("password_version", "1")
            self._set_meta("initialized_at", str(int(time.time())))
            try:
                self.setup_token_path.unlink()
            except OSError:
                pass
        return {"ok": True}

    def _check_rate(self, ip: str) -> None:
        # SEC8: failures are persisted in auth.sqlite3 so a restart cannot reset the limiter.
        now = time.time()
        with self._db() as conn:
            conn.execute("DELETE FROM login_failures WHERE ts < ?", (now - FAIL_WINDOW_SECONDS,))
            row = conn.execute(
                "SELECT COUNT(*) AS c FROM login_failures WHERE ip=? AND ts >= ?",
                (ip, now - FAIL_WINDOW_SECONDS),
            ).fetchone()
            if int(row["c"] if row else 0) >= FAIL_LIMIT:
                raise AuthError(429, "too many failed attempts; try again later")

    def _record_fail(self, ip: str) -> None:
        now = time.time()
        with self._db() as conn:
            conn.execute("INSERT INTO login_failures(ip, ts) VALUES(?,?)", (ip, now))
            conn.execute("DELETE FROM login_failures WHERE ts < ?", (now - FAIL_WINDOW_SECONDS,))

    def _clear_fails(self, ip: str) -> None:
        with self._db() as conn:
            conn.execute("DELETE FROM login_failures WHERE ip=?", (ip,))

    def list_sessions(self) -> list[dict]:
        if not self.enabled:
            return []
        now = int(time.time())
        with self._db() as conn:
            rows = conn.execute(
                "SELECT jti, issued_at, expires_at FROM sessions"
                " WHERE revoked_at IS NULL AND expires_at > ? ORDER BY issued_at DESC",
                (now,),
            ).fetchall()
        return [{"jti": r["jti"], "issued_at": r["issued_at"], "expires_at": r["expires_at"]} for r in rows]

    def revoke_all(self) -> dict:
        """SEC8: revoke every active session (logout everywhere) and bump password_version."""
        if not self.enabled:
            raise AuthError(400, "auth is disabled")
        now = int(time.time())
        revoked_count = 0
        with self._lock:
            with self._db() as conn:
                rows = conn.execute(
                    "SELECT jti, expires_at FROM sessions WHERE revoked_at IS NULL AND expires_at > ?", (now,)
                ).fetchall()
                for r in rows:
                    conn.execute("INSERT INTO revoked(jti,exp,revoked_at) VALUES(?,?,?) ON CONFLICT(jti) DO NOTHING",
                                 (r["jti"], int(r["expires_at"]), now))
                revoked_count = len(rows)
                conn.execute("UPDATE sessions SET revoked_at=? WHERE revoked_at IS NULL", (now,))
            self._set_meta("password_version", str(self.password_version + 1))
        return {"ok": True, "revoked": revoked_count}

    def login(self, password: str, ip: str = "", username: str = USERNAME) -> dict:
        if not self.enabled:
            raise AuthError(400, "auth is disabled")
        if not self.initialized:
            raise AuthError(409, "auth not initialized")
        self._check_rate(ip)
        stored = self._get_meta("password_hash") or ""
        ok = isinstance(password, str) and username == USERNAME and verify_password(password, stored)
        if not ok:
            self._record_fail(ip)
            raise AuthError(401, "invalid credentials")
        self._clear_fails(ip)
        return self.issue_token()

    def logout(self, token: str | None) -> None:
        if not self.enabled:
            return
        payload = self.verify_token(token)
        if payload is None:
            raise AuthError(401, "invalid or expired token")
        now = int(time.time())
        with self._db() as conn:
            conn.execute(
                "INSERT INTO revoked(jti,exp,revoked_at) VALUES(?,?,?) ON CONFLICT(jti) DO NOTHING",
                (payload["jti"], int(payload["exp"]), now),
            )
            conn.execute("UPDATE sessions SET revoked_at=? WHERE jti=?", (now, payload["jti"]))

    def change_password(self, token: str | None, current_password: str, new_password: str, ip: str = "") -> dict:
        if not self.enabled:
            raise AuthError(400, "auth is disabled")
        payload = self.verify_token(token)
        if payload is None:
            raise AuthError(401, "invalid or expired token")
        self._check_rate(ip)
        stored = self._get_meta("password_hash") or ""
        if not verify_password(str(current_password or ""), stored):
            self._record_fail(ip)
            raise AuthError(401, "current password is incorrect")
        encoded = hash_password(new_password)
        with self._lock:
            self._set_meta("password_hash", encoded)
            self._set_meta("password_version", str(self.password_version + 1))
            with self._db() as conn:
                conn.execute(
                    "INSERT INTO revoked(jti,exp,revoked_at) VALUES(?,?,?) ON CONFLICT(jti) DO NOTHING",
                    (payload["jti"], int(payload["exp"]), int(time.time())),
                )
        self._clear_fails(ip)
        return self.issue_token()

    def status(self, claims: dict | None) -> dict:
        if not self.enabled:
            return {"enabled": False, "initialized": True, "authenticated": True, "username": USERNAME, "password_version": None}
        return {
            "enabled": True,
            "initialized": self.initialized,
            "authenticated": claims is not None,
            "username": USERNAME if claims is not None else None,
            "password_version": self.password_version if claims is not None else None,
            "token_ttl_seconds": self.ttl_seconds,
        }
