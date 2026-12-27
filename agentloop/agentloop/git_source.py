"""Shallow GitHub repository clone helper for audit projects (stdlib only)."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import urllib.parse
import uuid

_GH_PART = re.compile(r"^[A-Za-z0-9_.-]+$")


class GitSourceError(ValueError):
    """Expected clone / URL validation failure with an HTTP status."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message = message
        self.status = status


def validate_github_url(raw_url: str) -> tuple[str, str, str]:
    """Validate a GitHub repo URL and return (canonical_url, owner, repo)."""
    text = (raw_url or "").strip()
    if not text:
        raise GitSourceError("请填写 GitHub 仓库地址")
    if text.startswith("git@github.com:") and text.endswith(".git"):
        # Convenience: scp-style git@github.com:owner/repo.git without userinfo leak (we canonicalize to https)
        text = "https://github.com/" + text[len("git@github.com:"):]
    parsed = urllib.parse.urlparse(text)
    if parsed.scheme not in ("http", "https") or (parsed.hostname or "").lower() not in ("github.com", "www.github.com"):
        raise GitSourceError("只支持 GitHub 仓库地址（如 https://github.com/owner/repo）")
    if parsed.username or parsed.password:
        raise GitSourceError("仓库地址请勿携带账号或密码凭据")
    parts = [p for p in parsed.path.strip("/").split("/") if p]
    if len(parts) != 2:
        raise GitSourceError("GitHub 地址格式应为 https://github.com/owner/repo")
    owner, repo = parts[0], parts[1]
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not owner or not repo or owner in (".", "..") or repo in (".", ".."):
        raise GitSourceError("GitHub 仓库地址缺少有效的 owner 或 repo 名称")
    if not _GH_PART.match(owner) or not _GH_PART.match(repo):
        raise GitSourceError("GitHub owner / repo 名称包含非法字符")
    canonical = f"https://github.com/{owner}/{repo}"
    return canonical, owner, repo


def _clean_stderr(raw: str) -> str:
    lines = [ln.strip() for ln in (raw or "").splitlines() if ln.strip()]
    tail = lines[-1] if lines else "未知错误"
    return re.sub(r"https?://\S+", "<repo-url>", tail)[:200]


def clone_github_repo(
    raw_url: str,
    repos_root: str | Path,
    *,
    runner=None,
    timeout: float = 120.0,
) -> dict:
    canonical, owner, repo = validate_github_url(raw_url)
    git_bin = shutil.which("git") or "git"
    root = Path(repos_root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    dest = root / f"{owner}-{repo}-{uuid.uuid4().hex[:6]}"

    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    run = runner or subprocess.run
    try:
        proc = run(
            [git_bin, "clone", "--depth", "1", "--single-branch", canonical + ".git", str(dest)],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
    except subprocess.TimeoutExpired:
        shutil.rmtree(dest, ignore_errors=True)
        raise GitSourceError("克隆仓库超时，请检查网络或仓库体积", status=504)
    except OSError as exc:
        shutil.rmtree(dest, ignore_errors=True)
        raise GitSourceError(f"无法执行 git clone：{exc}", status=503)

    if proc.returncode != 0:
        shutil.rmtree(dest, ignore_errors=True)
        raise GitSourceError(f"仓库克隆失败：{_clean_stderr(proc.stderr)}", status=400)
    if not dest.is_dir():
        raise GitSourceError("仓库克隆失败：未生成目标目录", status=500)

    return {
        "target_dir": str(dest),
        "repo_url": canonical,
        "owner": owner,
        "repo": repo,
        "title": f"{owner}/{repo}",
    }
