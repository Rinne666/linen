"""Non-self-proving differential runtime verification.

A candidate only earns ``runtime_validated=True`` when ALL code-enforced gates hold:
1. Container attestation verified before start, cleanup ok, no timeout/OOM, output not truncated.
2. Vulnerable snapshot satisfies expected exit code and stdout marker.
3. In-container execution trace proves EVERY Python (.py) candidate citation range had
   lines executed on the target snapshot (a script that merely prints a marker fails here).
   Non-.py citations (README / contract docs) are still verbatim-verified when the fact was
   recorded and must exist inside the snapshot, but they do not participate in line tracing
   and never block a valid Python target. At least one .py citation is required.
4. A non-empty ``fixed_files`` negative-control overlay (AST-parseable .py files in the
   snapshot, content changed) runs the EXACT same PoC bundle:
   - vulnerable behavior is NOT reproduced;
   - no uncaught-exception traceback, signal exit, timeout or OOM;
   - target citation neighborhoods (±15 lines) are STILL executed on the fixed snapshot
     (breaking imports or skipping the target function fails here).
5. Evidence (bundle, patch, stdout/stderr, receipts, traces, result) is content-addressed.

Residual boundary (documented honestly): line tracing runs in-process inside the PoC
interpreter and ``fixed_files`` is an author/reviewer-supplied overlay; receipts bind the
exact patch sha256 and executed line intervals so a reviewer can audit the differential.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
from typing import Any

from ._compat import digest_json, new_id
from .artifacts import ArtifactStore
from .docker import DockerSandboxRunner
from .policy import (
    BundleError,
    SandboxAttestationError,
    SandboxError,
    SandboxPolicy,
    SandboxUnavailable,
    stage_bundle,
    validate_relative_path,
)
from .receipt import SandboxReceipt, evaluate_reproduction
from .trace import TRACE_PREFIX, TRACE_WRAPPER_NAME, TRACE_WRAPPER_SOURCE

SCHEMA_VERIFY_RESULT = "agentloop.runtime-verification.v1"
MAX_FIXED_FILES = 5
MAX_FIXED_BYTES = 200_000
FIXED_WINDOW_PAD = 15


class VerificationInputError(ValueError):
    """Invalid request caught before any container or budget is spent."""


def _intervals_overlap(intervals: Any, lo: int, hi: int) -> list[list[int]]:
    out: list[list[int]] = []
    if not isinstance(intervals, list):
        return out
    for item in intervals:
        if (
            isinstance(item, list) and len(item) == 2
            and all(isinstance(x, int) and not isinstance(x, bool) for x in item)
            and item[0] <= item[1]
        ):
            s, e = max(int(item[0]), lo), min(int(item[1]), hi)
            if s <= e:
                out.append([s, e])
    return out[:8]


def evaluate_trace(trace_obj: dict | None, citations: list[dict], *, window_pad: int = 0) -> dict:
    files = (trace_obj or {}).get("files") if isinstance(trace_obj, dict) else None
    files = files if isinstance(files, dict) else {}
    entries = []
    for c in citations:
        rel = str(c.get("file") or "")
        ls = int(c.get("line_start") or 0)
        le = int(c.get("line_end") or ls)
        lo, hi = max(1, ls - window_pad), le + window_pad
        matched = _intervals_overlap(files.get(rel), lo, hi)
        entries.append({
            "file": rel, "line_start": ls, "line_end": le,
            "window": [lo, hi], "hit": bool(matched), "matched_ranges": matched,
        })
    return {
        "all_citation_ranges_hit": bool(entries) and all(e["hit"] for e in entries),
        "executed_file_count": len(files),
        "executed_files_sample": sorted(files.keys())[:30],
        "citations": entries,
    }


def extract_trace(receipt: SandboxReceipt) -> tuple[dict | None, str]:
    raw = receipt.stderr_payload().decode("utf-8", errors="replace")
    lines = raw.splitlines()
    found: dict | None = None
    clean_lines = []
    for line in lines:
        if line.startswith(TRACE_PREFIX):
            # Only the wrapper's final emission (last matching line) counts.
            try:
                obj = json.loads(line[len(TRACE_PREFIX):])
                if isinstance(obj, dict) and isinstance(obj.get("files"), dict):
                    found = obj
            except json.JSONDecodeError:
                pass
        else:
            clean_lines.append(line)
    return found, "\n".join(clean_lines)


def _validate_fixed_files(snapshot_dir: Path, fixed_files: Any) -> list[dict[str, str]]:
    if not isinstance(fixed_files, list) or not fixed_files:
        raise VerificationInputError(
            "fixed_files 必须是非空数组：runtime_validated=true 强制要求负对照修复，禁止只跑漏洞版自证 marker。"
        )
    if len(fixed_files) > MAX_FIXED_FILES:
        raise VerificationInputError(f"fixed_files 最多 {MAX_FIXED_FILES} 个文件")
    out = []
    seen = set()
    total = 0
    for i, item in enumerate(fixed_files):
        if not isinstance(item, dict) or set(item) != {"path", "content"}:
            raise VerificationInputError(f"fixed_files[{i}] 必须且只能包含 path 与 content 字段")
        try:
            rel = validate_relative_path(item["path"])
        except BundleError as exc:
            raise VerificationInputError(f"fixed_files[{i}] 路径非法: {exc}") from exc
        if rel in seen:
            raise VerificationInputError(f"fixed_files 存在重复路径: {rel}")
        seen.add(rel)
        if not rel.lower().endswith(".py"):
            raise VerificationInputError(f"fixed_files[{i}]={rel} 非 .py 文件；v1 trace 差分仅支持 Python 目标文件")
        content = item["content"]
        if not isinstance(content, str) or not content:
            raise VerificationInputError(f"fixed_files[{i}] content 不能为空")
        total += len(content.encode("utf-8"))
        if total > MAX_FIXED_BYTES:
            raise VerificationInputError(f"fixed_files 总大小超过 {MAX_FIXED_BYTES} 字节")
        try:
            ast.parse(content, filename=rel)
        except SyntaxError as exc:
            raise VerificationInputError(f"fixed_files[{i}] ({rel}) 存在语法错误，拒绝作为负对照: {exc.msg} line {exc.lineno}") from exc
        src_file = (snapshot_dir / rel).resolve()
        if snapshot_dir not in src_file.parents or not src_file.is_file() or src_file.is_symlink():
            raise VerificationInputError(f"fixed_files[{i}] 目标不在冻结快照内: {rel}")
        orig_bytes = src_file.read_bytes()
        if orig_bytes == content.encode("utf-8"):
            raise VerificationInputError(f"fixed_files[{i}] ({rel}) 与原文件完全相同，未构成任何修复改动")
        out.append({"path": rel, "content": content})
    return out


def _materialize_fixed_snapshot(snapshot_dir: Path, fixed_root: Path, fixed_files: list[dict]) -> list[dict]:
    fixed_root = Path(fixed_root).resolve()
    shutil.copytree(snapshot_dir, fixed_root, symlinks=True)
    changes = []
    for item in fixed_files:
        rel = item["path"]
        target = (fixed_root / rel).resolve()
        if fixed_root not in target.parents:
            raise VerificationInputError(f"fixed file escapes snapshot: {rel}")
        before = target.read_bytes()
        after = item["content"].encode("utf-8")
        target.write_bytes(after)
        os.chmod(target, 0o644)
        changes.append({
            "path": rel,
            "before_sha256": hashlib.sha256(before).hexdigest(),
            "after_sha256": hashlib.sha256(after).hexdigest(),
        })
    return changes


def _partition_citations(candidate: dict, snapshot_dir: Path) -> tuple[list[dict], list[dict]]:
    """Split candidate citations into Python code citations (trace targets) and doc citations.

    At least one .py citation is required: the differential gate proves the PoC actually
    executed the cited code. Non-.py citations (README, contracts, config docs) are still
    validated for path safety / snapshot existence / line sanity, but line tracing only
    applies to Python files, so they neither participate in trace matching nor block a
    valid Python target.
    """
    raw = candidate.get("citations") or []
    if not isinstance(raw, list) or not raw:
        raise VerificationInputError("候选缺少引用区间，无法校验 PoC 是否真正执行到引用代码")
    code_out: list[dict] = []
    doc_out: list[dict] = []
    for c in raw[:8]:
        rel = str((c or {}).get("file") or "")
        try:
            rel_n = validate_relative_path(rel)
        except BundleError as exc:
            raise VerificationInputError(f"引用路径非法 {rel!r}: {exc}") from exc
        p = (snapshot_dir / rel_n).resolve()
        if snapshot_dir not in p.parents or not p.is_file():
            raise VerificationInputError(f"引用文件不在快照内: {rel_n}")
        ls, le = int(c.get("line_start") or 0), int(c.get("line_end") or 0)
        if ls < 1 or le < ls:
            raise VerificationInputError(f"引用行号区间非法: {rel_n}:{ls}-{le}")
        entry = {"file": rel_n, "line_start": ls, "line_end": le}
        if rel_n.lower().endswith(".py"):
            code_out.append(entry)
        else:
            doc_out.append(entry)
    if not code_out:
        raise VerificationInputError(
            "候选没有任何 Python (.py) 代码引用，无法对引用区间做执行 trace；v1 trace 差分仅支持 Python 代码目标"
        )
    return code_out, doc_out


def _wrap_command(command: Any, policy: SandboxPolicy, bundle_paths: set[str], snapshot_dir: Path) -> tuple[list[str], list[str]]:
    if not isinstance(command, list) or len(command) < 2:
        raise VerificationInputError("command 形如 ['python3', 'poc.py']，必须给出脚本文件（不支持 -c / -m）")
    try:
        validated = policy.validate_command(command)
    except SandboxError as exc:
        raise VerificationInputError(f"command 违反沙箱策略: {exc}") from exc
    script = validated[1]
    if script.startswith("-"):
        raise VerificationInputError("command[1] 必须是脚本文件路径，不能是解释器选项")
    if script.startswith("/repo/"):
        rel = script[len("/repo/"):]
        try:
            rel = validate_relative_path(rel)
        except BundleError as exc:
            raise VerificationInputError(f"脚本路径非法: {exc}") from exc
        if not (snapshot_dir / rel).is_file():
            raise VerificationInputError(f"/repo 下不存在脚本: {rel}")
    elif script.startswith("/work/"):
        rel = validate_relative_path(script[len("/work/"):])
        if rel not in bundle_paths:
            raise VerificationInputError(f"command 脚本 {rel} 不在 test_files 中")
    else:
        rel = validate_relative_path(script)
        if rel not in bundle_paths:
            raise VerificationInputError(f"command 脚本 {rel} 不在 test_files 中（test_files 仅允许运行自己声明的脚本或 /repo 内目标脚本）")
    wrapped = ["python3", f"/work/{TRACE_WRAPPER_NAME}"] + list(validated[1:])
    try:
        policy.validate_command(wrapped)
    except SandboxError as exc:
        raise VerificationInputError(f"包装后命令违反沙箱策略: {exc}") from exc
    return validated, wrapped


def _error_record(exc: Exception) -> dict[str, str]:
    if isinstance(exc, SandboxUnavailable):
        kind = "unavailable"
    elif isinstance(exc, SandboxAttestationError):
        kind = "attestation"
    elif isinstance(exc, SandboxError):
        kind = "policy_or_docker"
    else:
        kind = "unexpected"
    return {"kind": kind, "type": type(exc).__name__, "message": str(exc)[:800]}


def _receipt_guard(receipt: SandboxReceipt) -> dict[str, Any]:
    return {
        "attestation_verified": bool(receipt.attestation_verified),
        "cleanup_ok": not bool(receipt.cleanup_failed),
        "timed_out": bool(receipt.timed_out),
        "oom_killed": bool(receipt.oom_killed),
        "output_truncated": bool(receipt.truncated),
        "base_ok": bool(
            receipt.attestation_verified and not receipt.cleanup_failed
            and not receipt.timed_out and not receipt.oom_killed and not receipt.truncated
        ),
    }


def run_differential_verification(
    *,
    candidate: dict,
    test_files: Any,
    command: Any,
    expected_exit_code: Any,
    expected_stdout_contains: Any,
    fixed_files: Any,
    snapshot_dir: str | Path,
    artifact_dir: str | Path,
    policy: SandboxPolicy | None = None,
    runner: Any | None = None,
    timeout_seconds: int = 45,
) -> dict[str, Any]:
    """Preflight input, run vulnerable+fixed in isolated containers, persist evidence.

    Raises VerificationInputError BEFORE touching Docker or budget for malformed requests.
    Execution errors after a run starts are captured into the result verdict.
    """
    snap = Path(snapshot_dir).resolve()
    if not snap.is_dir():
        raise VerificationInputError(f"冻结快照目录不存在: {snap}")
    citations, doc_citations = _partition_citations(candidate, snap)
    fixed_validated = _validate_fixed_files(snap, fixed_files)
    if isinstance(expected_exit_code, bool) or not isinstance(expected_exit_code, int) or not (0 <= expected_exit_code <= 255):
        raise VerificationInputError("expected_exit_code 必须是 0..255 的整数")
    if not isinstance(expected_stdout_contains, str) or not expected_stdout_contains.strip() or len(expected_stdout_contains) > 500:
        raise VerificationInputError("expected_stdout_contains 必须是非空字符串（<=500 字符），作为正样本触发标记")

    base_policy = policy or SandboxPolicy()
    policy = SandboxPolicy(**{**base_policy.to_dict(), "timeout_seconds": int(timeout_seconds)})
    try:
        validated_bundle = policy.validate_bundle(test_files)
    except BundleError as exc:
        raise VerificationInputError(f"test_files 非法: {exc}") from exc
    bundle_paths = {b["path"] for b in validated_bundle}
    if TRACE_WRAPPER_NAME in bundle_paths:
        raise VerificationInputError(f"test_files 禁止使用保留文件名 {TRACE_WRAPPER_NAME}")
    original_argv, wrapped_argv = _wrap_command(command, policy, bundle_paths, snap)

    runner = runner or DockerSandboxRunner(policy=policy)
    store = ArtifactStore(artifact_dir)
    execution_id = new_id("rtv")
    work_root = Path(tempfile.mkdtemp(prefix="agentloop-sbx-"))

    job_payload = {
        "schema_version": SCHEMA_VERIFY_RESULT,
        "candidate_fact_id": candidate.get("id"),
        "test_files": validated_bundle,  # includes full content for reviewer audit
        "original_command": original_argv,
        "wrapped_command": wrapped_argv,
        "expected_exit_code": expected_exit_code,
        "expected_stdout_contains": expected_stdout_contains,
        "fixed_files": fixed_validated,  # exact patch content persisted
        "trace_citations": citations,  # .py citation ranges the trace must hit
        "doc_citations": doc_citations,  # non-.py citations: verified verbatim, not traced
        "policy": policy.to_dict(),
    }
    job_sha = store.put_json(job_payload)
    fixed_changes = []
    variants = [("vulnerable", snap)]
    runs: list[dict[str, Any]] = []
    bundle_manifest_rows: list[dict] = []

    try:
        fixed_root = work_root / "fixed_snapshot"
        try:
            fixed_changes = _materialize_fixed_snapshot(snap, fixed_root, fixed_validated)
        except OSError as exc:
            raise VerificationInputError(f"无法物化负对照快照: {exc}") from exc
        variants.append(("fixed", fixed_root.resolve()))

        for variant, snap_dir in variants:
            workspace = work_root / variant / "workspace"
            record: dict[str, Any] = {
                "variant": variant,
                "snapshot_tree_digest": _tree_digest_safe(snap_dir),
                "error": None,
                "check": None,
                "guard": None,
                "trace": None,
                "trace_coverage": None,
                "negative_control": None,
                "passed_reproduction": False,
                "receipt": None,
                "artifacts": {},
            }
            try:
                manifest_entries = stage_bundle(workspace, validated_bundle)
                bundle_manifest_rows = manifest_entries
                wrapper_path = workspace / TRACE_WRAPPER_NAME
                wrapper_path.write_text(TRACE_WRAPPER_SOURCE, encoding="utf-8")
                os.chmod(wrapper_path, 0o644)
                receipt = runner.run(
                    snapshot_dir=snap_dir, workspace_dir=workspace,
                    argv=list(wrapped_argv), policy=policy,
                )
                if not isinstance(receipt, SandboxReceipt):
                    raise SandboxError("sandbox runner returned an invalid receipt object")
                guard = _receipt_guard(receipt)
                check = evaluate_reproduction(
                    receipt, expected_exit_code=expected_exit_code,
                    expected_stdout_contains=expected_stdout_contains, require_marker=True,
                )
                trace_obj, clean_stderr = extract_trace(receipt)
                pad = FIXED_WINDOW_PAD if variant == "fixed" else 0
                cov = evaluate_trace(trace_obj, citations, window_pad=pad) if trace_obj is not None else None

                out_sha = store.put_bytes(receipt.stdout_payload())
                err_sha = store.put_bytes(receipt.stderr_payload())
                rcpt_sha = store.put_json(receipt.to_dict())
                trace_sha = store.put_json(trace_obj) if trace_obj is not None else None

                extra: dict[str, Any] = {}
                if variant == "fixed":
                    exit_code = receipt.exit_code
                    normal_exit = (
                        isinstance(exit_code, int) and not isinstance(exit_code, bool)
                        and 0 <= exit_code <= 125 and not receipt.timed_out and not receipt.oom_killed
                    )
                    no_tb = "Traceback (most recent call last)" not in clean_stderr
                    target_hit = bool(cov and cov["all_citation_ranges_hit"])
                    neg_valid = bool(guard["base_ok"] and normal_exit and no_tb and target_hit)
                    extra["negative_control"] = {
                        "normal_exit": normal_exit, "no_traceback": no_tb,
                        "target_neighborhood_executed": target_hit,
                        "window_pad_lines": FIXED_WINDOW_PAD, "valid": neg_valid,
                    }
                record.update({
                    "receipt": receipt.to_dict(),
                    "guard": guard,
                    "check": check,
                    "trace": trace_obj,
                    "trace_coverage": cov,
                    "passed_reproduction": bool(guard["base_ok"] and check["passed"]),
                    "artifacts": {
                        "stdout": out_sha, "stderr": err_sha, "receipt": rcpt_sha, "trace": trace_sha,
                        "job": job_sha,
                    },
                    **extra,
                })
            except Exception as exc:  # sandbox/attestation/docker failures become evidence, never pass
                record["error"] = _error_record(exc)
            runs.append(record)
            if record["error"] and record["error"]["kind"] == "unavailable":
                # Daemon/image unavailable: running the second variant cannot succeed either.
                break
    finally:
        shutil.rmtree(work_root, ignore_errors=True)

    vuln = next((r for r in runs if r["variant"] == "vulnerable"), None)
    fixed = next((r for r in runs if r["variant"] == "fixed"), None)
    reasons: list[str] = []

    if fixed is None or (vuln and vuln["error"]) or (fixed and fixed["error"]):
        errs = [r["error"] for r in (vuln, fixed) if r and r["error"]]
        if any(e["kind"] == "unavailable" for e in errs):
            verdict = "sandbox_unavailable"
            reasons.append("Docker daemon、本地镜像或 runtime 不可用；fail-closed，绝不回退宿主执行")
        elif any(e["kind"] == "attestation" for e in errs):
            verdict = "attestation_failed"
            reasons.append("容器启动前 inspect 证明未通过，已拒绝启动并清理")
        else:
            verdict = "error"
            reasons.append("沙箱执行错误：" + "; ".join(f"{e['kind']}: {e['message']}" for e in errs[:2]))
    else:
        assert vuln is not None and fixed is not None
        v_trace_ok = vuln["trace_coverage"] is not None and vuln["trace_coverage"]["all_citation_ranges_hit"]
        v_pass = bool(vuln["passed_reproduction"] and v_trace_ok)
        f_neg = fixed["negative_control"] or {}
        f_pass = bool(fixed["passed_reproduction"])

        if not v_pass:
            verdict = "not_reproduced"
            if not vuln["guard"]["base_ok"]:
                reasons.append("漏洞版容器证明/清理/超时/输出截断基础门未通过")
            if not vuln["check"]["passed"]:
                reasons.append("漏洞版未满足预期：" + str(vuln["check"].get("failure_reason")))
            if not v_trace_ok:
                reasons.append("漏洞版未用执行 trace 命中全部引用代码区间（脚本可能只打印了 marker 而没有触发目标代码）")
        elif f_pass:
            verdict = "not_discriminative"
            reasons.append("同一 PoC 在漏洞版与修复版上都触发了成功预期，补丁没有区分力")
        elif not f_neg.get("valid"):
            verdict = "invalid_negative_control"
            reasons.append(
                "负对照无效（未触发成功预期但伴随未捕获异常/信号退出/超时/证明或清理失败/未执行到引用邻域代码），拒绝据此确认"
            )
        else:
            verdict = "validated"
            reasons.append(
                "漏洞版命中全部引用区间并触发预期；同一 PoC 在修复版负对照中不触发预期、无异常栈、正常退出且仍执行到引用邻域"
            )

    result = {
        "schema_version": SCHEMA_VERIFY_RESULT,
        "execution_id": execution_id,
        "candidate_fact_id": candidate.get("id"),
        "verdict": verdict,
        "runtime_validated": verdict == "validated",
        "reasons": reasons,
        "policy": {
            "digest": policy.digest(), "image": policy.image, "runtime": policy.runtime,
            "isolation_class": policy.isolation_class, "network": policy.network,
            "timeout_seconds": policy.timeout_seconds,
        },
        "original_command": original_argv,
        "wrapped_command": wrapped_argv,
        "expectation": {
            "expected_exit_code": expected_exit_code,
            "expected_stdout_contains": expected_stdout_contains,
            "require_marker": True,
        },
        "trace_citations": citations,
        "doc_citations": doc_citations,
        "test_bundle": bundle_manifest_rows,
        "test_bundle_sha256": digest_json(bundle_manifest_rows) if bundle_manifest_rows else None,
        "fixed_patch_files": fixed_changes,
        "fixed_files_sha256": digest_json(fixed_changes) if fixed_changes else None,
        "snapshot_digest": _tree_digest_safe(snap),
        "job_artifact": job_sha,
        "runs": runs,
    }
    result["result_artifact"] = store.put_json(result)
    return result


def _tree_digest_safe(path: Path) -> str:
    try:
        from .policy import snapshot_tree_digest
        return snapshot_tree_digest(path)
    except Exception:
        return ""
