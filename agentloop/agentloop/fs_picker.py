"""Directory listing and native macOS folder picker helpers (stdlib only)."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys


class FsPickerError(Exception):
    """Expected filesystem / native-picker failure with an HTTP status code."""

    def __init__(self, message: str, status: int = 400, fallback: bool = False):
        super().__init__(message)
        self.message = message
        self.status = status
        self.fallback = fallback


APPLESCRIPT_CHOOSE_FOLDER = """
on run argv
  set defaultPath to item 1 of argv
  set chosen to missing value
  try
    if defaultPath is not "" then
      set loc to (POSIX file defaultPath) as alias
      set chosen to choose folder with prompt "选择要审计的源码目录" default location loc
    else
      set chosen to choose folder with prompt "选择要审计的源码目录"
    end if
  on error errMsg number errNum
    if errNum is -128 then return "__AGENTLOOP_CANCELLED__"
    try
      set chosen to choose folder with prompt "选择要审计的源码目录"
    on error errMsg2 number errNum2
      if errNum2 is -128 then return "__AGENTLOOP_CANCELLED__"
      return "__AGENTLOOP_ERROR__" & errMsg2
    end try
  end try
  if chosen is missing value then return "__AGENTLOOP_CANCELLED__"
  return POSIX path of chosen
end run
""".strip()

_CANCEL_TOKEN = "__AGENTLOOP_CANCELLED__"
_ERROR_PREFIX = "__AGENTLOOP_ERROR__"
_MAX_DIRS = 800


def _normalize_dir(raw: str) -> Path:
    text = (raw or "").strip()
    if not text:
        raise FsPickerError("目录路径不能为空", status=400)
    if text.startswith("~"):
        text = os.path.expanduser(text)
    p = Path(text)
    if not p.is_absolute():
        p = Path.cwd() / p
    try:
        resolved = p.resolve()
    except OSError as exc:
        raise FsPickerError(f"无法解析目录：{exc}", status=400)
    if not resolved.exists():
        raise FsPickerError(f"目录不存在：{resolved}", status=404)
    if not resolved.is_dir():
        raise FsPickerError(f"不是目录：{resolved}", status=400)
    return resolved


def list_directories(raw_path: str | None, default_dir: str | Path, show_hidden: bool = False) -> dict:
    """List immediate subdirectories of raw_path (or default_dir when empty)."""
    target_str = (raw_path or "").strip() or str(default_dir)
    target = _normalize_dir(target_str)
    dirs: list[dict] = []
    skipped_error = False
    try:
        with os.scandir(target) as it:
            for entry in it:
                name = entry.name
                if not show_hidden and name.startswith("."):
                    continue
                try:
                    if not entry.is_dir():
                        continue
                except OSError:
                    skipped_error = True
                    continue
                dirs.append({"name": name, "path": str(Path(target, name))})
                if len(dirs) >= _MAX_DIRS:
                    break
    except PermissionError as exc:
        raise FsPickerError(f"没有权限读取目录：{target}（{exc.strerror or 'Permission denied'}）", status=403)
    except OSError as exc:
        raise FsPickerError(f"读取目录失败：{exc}", status=400)

    dirs.sort(key=lambda d: (d["name"].lower(), d["name"]))
    parent = str(target.parent) if target.parent != target else None
    home = str(Path.home())
    desktop = str(Path.home() / "Desktop")
    return {
        "path": str(target),
        "parent": parent,
        "dirs": dirs,
        "truncated": len(dirs) >= _MAX_DIRS,
        "skipped_error": skipped_error,
        "home": home,
        "desktop": desktop if Path(desktop).is_dir() else home,
    }


def pick_directory_native(
    default_path: str | None = None,
    *,
    platform_name: str | None = None,
    runner=None,
    timeout: float = 180.0,
) -> dict:
    """Open native folder chooser via osascript on macOS.

    Returns {"path": str, "cancelled": False} or {"path": None, "cancelled": True}.
    Raises FsPickerError(status=503, fallback=True) when native chooser is unavailable.
    """
    plat = platform_name or sys.platform
    if plat != "darwin":
        raise FsPickerError("当前系统非 macOS，使用内置目录浏览", status=503, fallback=True)

    clean_default = (default_path or "").strip()
    if clean_default.startswith("~"):
        clean_default = os.path.expanduser(clean_default)
    if clean_default:
        p = Path(clean_default)
        if not p.is_absolute():
            p = Path.cwd() / p
        clean_default = str(p) if p.is_dir() else ""

    osascript_bin = "/usr/bin/osascript" if Path("/usr/bin/osascript").exists() else "osascript"
    run = runner or subprocess.run
    try:
        proc = run(
            [osascript_bin, "-e", APPLESCRIPT_CHOOSE_FOLDER, clean_default],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError:
        raise FsPickerError("未找到 osascript，使用内置目录浏览", status=503, fallback=True)
    except subprocess.TimeoutExpired:
        raise FsPickerError("原生目录选择等待超时，已切换内置目录浏览", status=503, fallback=True)
    except OSError as exc:
        raise FsPickerError(f"无法启动原生目录选择器：{exc}", status=503, fallback=True)

    stderr = (getattr(proc, "stderr", "") or "").strip()
    if proc.returncode != 0:
        if "-128" in stderr or "User canceled" in stderr:
            return {"path": None, "cancelled": True}
        raise FsPickerError(
            f"原生目录选择器调用失败（{stderr[:160] or '未知错误'}），已切换内置目录浏览",
            status=503,
            fallback=True,
        )

    out = (getattr(proc, "stdout", "") or "").strip()
    if not out or out == _CANCEL_TOKEN:
        return {"path": None, "cancelled": True}
    if out.startswith(_ERROR_PREFIX):
        raise FsPickerError(
            f"原生目录选择器运行失败（{out[len(_ERROR_PREFIX):][:160]}），已切换内置目录浏览",
            status=503,
            fallback=True,
        )
    # osascript prints POSIX path with a trailing slash (unless root "/").
    cleaned = out.rstrip("/") or "/"
    return {"path": cleaned, "cancelled": False}
