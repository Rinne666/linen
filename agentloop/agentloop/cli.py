"""CLI entry: python3 -m agentloop run|serve|sandbox-doctor|verify-sandbox"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import time
import uuid

from .runtime import AgentLoopRunner


def _cmd_sandbox_doctor(args: argparse.Namespace) -> int:
    from .sandbox import SandboxPolicy, doctor
    from .sandbox.probe import run_isolation_probe

    policy = SandboxPolicy(image=args.image, runtime=args.runtime, timeout_seconds=20)
    report = doctor(policy)
    if args.probe:
        report["active_probe"] = run_isolation_probe(policy=policy, docker_bin=args.docker_bin)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    ok = bool(report.get("checks", {}).get("daemon") and report.get("checks", {}).get("image_present") and report.get("checks", {}).get("runtime_available"))
    if args.probe:
        probe = report["active_probe"]
        ok = ok and bool(probe.get("ok"))
    return 0 if ok else 1


def _cmd_verify_sandbox(args: argparse.Namespace) -> int:
    from .sandbox.verify import VerificationInputError, run_differential_verification

    job_path = Path(args.job).resolve()
    try:
        raw = json.loads(job_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"ok": False, "error": f"cannot read job JSON: {exc}"}, ensure_ascii=False), file=sys.stderr)
        return 2
    base = job_path.parent
    snap_raw = Path(str(raw.get("snapshot") or ""))
    snap = snap_raw.resolve() if snap_raw.is_absolute() else (base / snap_raw).resolve()
    candidate = dict(raw.get("candidate") or {"title": job_path.stem})
    candidate.setdefault("id", f"job_{job_path.stem}")
    artifacts_dir = Path(args.artifacts_dir).resolve() if args.artifacts_dir else (Path.cwd() / ".sandbox-artifacts")
    try:
        res = run_differential_verification(
            candidate=candidate,
            test_files=raw.get("test_files"),
            command=raw.get("command"),
            expected_exit_code=raw.get("expected_exit_code", 0),
            expected_stdout_contains=raw.get("expected_stdout_contains"),
            fixed_files=raw.get("fixed_files"),
            snapshot_dir=snap,
            artifact_dir=artifacts_dir,
            timeout_seconds=int(raw.get("timeout_seconds") or 30),
        )
    except VerificationInputError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2))
        return 2
    if args.output:
        Path(args.output).write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    compact = {k: v for k, v in res.items() if k != "runs"}
    compact["runs"] = [
        {
            "variant": r["variant"], "error": r["error"], "passed_reproduction": r["passed_reproduction"],
            "exit_code": (r.get("receipt") or {}).get("exit_code"),
            "trace_coverage": r.get("trace_coverage"), "negative_control": r.get("negative_control"),
        }
        for r in res["runs"]
    ]
    print(json.dumps(compact, ensure_ascii=False, indent=2))
    return 0 if res.get("runtime_validated") else 1


def _cmd_coverage_ledger(args: argparse.Namespace) -> int:
    from .coverage_ledger import build_coverage_ledger, ledger_brief, validate_coverage_ledger, validate_ledger_against_run
    from .graph import GraphStore

    def _emit(payload: dict) -> None:
        print(json.dumps(payload, ensure_ascii=False, indent=2))

    if args.ledger:
        try:
            data = json.loads(Path(args.ledger).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            _emit({"ok": False, "error": f"cannot read ledger JSON: {exc}"})
            return 2
        if args.run_id:
            runs_root = Path(args.runs_root).resolve()
            db = runs_root / args.run_id / "graph.sqlite3"
            if not db.is_file():
                _emit({"ok": False, "error": f"run not found: {args.run_id}"})
                return 2
            store = GraphStore(db)
            try:
                if store.get_run(args.run_id) is None:
                    _emit({"ok": False, "error": f"run not found: {args.run_id}"})
                    return 2
                val = validate_ledger_against_run(data, store, args.run_id)
            finally:
                store.close()
        else:
            val = validate_coverage_ledger(data)
        ok = bool(val.get("valid"))
        if args.json:
            _emit({"ok": ok, "mode": "validate-file", "validation": val})
        else:
            errs = val.get("errors") or []
            _emit({
                "ok": ok, "mode": "validate-file", "valid": ok,
                "checked_units": val.get("checked_units", 0),
                "checked_claims": val.get("checked_claims", 0),
                "checked_candidates": val.get("checked_candidates", 0),
                "error_count": len(errs), "errors": errs[:10],
                "warning_count": len(val.get("warnings") or []),
            })
        return 0 if ok else 1

    if not args.run_id:
        _emit({"ok": False, "error": "--run-id is required (or pass --ledger <coverage_ledger.json>)"})
        return 2
    runs_root = Path(args.runs_root).resolve()
    db = runs_root / args.run_id / "graph.sqlite3"
    if not db.is_file():
        _emit({"ok": False, "error": f"run not found: {args.run_id}"})
        return 2
    store = GraphStore(db)
    try:
        if store.get_run(args.run_id) is None:
            _emit({"ok": False, "error": f"run not found: {args.run_id}"})
            return 2
        ledger = build_coverage_ledger(store, args.run_id)
    finally:
        store.close()
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(ledger, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.json:
        _emit(ledger)
    else:
        _emit({"ok": bool(ledger["validation"]["valid"]), "mode": "build", **ledger_brief(ledger, max_errors=10, max_gaps=20)})
    return 0 if ledger["validation"]["valid"] else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agentloop", description="Graph Agent: recursive subagent-loop audit runtime over an evidence graph")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_serve = sub.add_parser("serve", help="Start HTTP server and graph workbench UI")
    p_serve.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    p_serve.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8790")))
    p_serve.add_argument("--runs-root", default=None)
    p_serve.add_argument("--target", default=None)
    p_serve.add_argument("--auth", action="store_true", help="enable single-admin login (also AGENTLOOP_AUTH=1)")
    p_serve.add_argument("--allow-insecure-bind", action="store_true", help="explicitly allow binding non-loopback without auth (dangerous)")
    p_serve.add_argument("--plugins-root", default=None, help="Plugin bundles directory (default agentloop/plugins or AGENTLOOP_PLUGINS_DIR)")
    p_serve.add_argument("--mcp-config", default=None, help="MCP servers JSON (default agentloop/mcp_servers.json or AGENTLOOP_MCP_CONFIG)")

    p_plug = sub.add_parser("plugins", help="Inspect and trust plugin bundles (plugin.json + optional skills/ + mcp.json)")
    p_plug.add_argument("action", choices=["list", "trust", "untrust"])
    p_plug.add_argument("name", nargs="?", default=None, help="Plugin name (required for trust/untrust)")
    p_plug.add_argument("--runs-root", default=str(Path(__file__).resolve().parent.parent / ".runs"))
    p_plug.add_argument("--plugins-root", default=None)

    p_mcp = sub.add_parser("mcp-probe", help="Connect configured MCP servers, print exposed tool status, and exit")
    p_mcp.add_argument("--runs-root", default=str(Path(__file__).resolve().parent.parent / ".runs"))
    p_mcp.add_argument("--plugins-root", default=None)
    p_mcp.add_argument("--config", default=None, help="MCP config JSON path (default agentloop/mcp_servers.json or AGENTLOOP_MCP_CONFIG)")

    p_run = sub.add_parser("run", help="Run one audit in the foreground and print the report")
    p_run.add_argument("--target", required=True, help="Target repository directory to audit")
    p_run.add_argument("--goal", default="对目标源码执行多子代理安全审计并输出可核验结论。")
    p_run.add_argument("--backend", default="openai", choices=["openai", "anthropic"])
    p_run.add_argument("--model", default=None, help="模型名（openai 后端默认 kimi/k3.2-flash，可用 OPENAI_MODEL 覆盖）")
    p_run.add_argument("--base-url", default=None, help="OpenAI 兼容 Base URL（默认 http://127.0.0.1:3425/v1）")
    p_run.add_argument("--api-key", default=None, help="API Key（仅内存，绝不落盘；默认取环境变量或本机网关 magpie）")
    p_run.add_argument("--runs-root", default=None)
    p_run.add_argument("--format", default="json", choices=["json", "markdown"])
    p_run.add_argument("--config", default=None, help="RunConfig overrides as JSON string, e.g. '{\"max_agents\":20}'")

    p_doc = sub.add_parser("sandbox-doctor", help="Read-only Docker sandbox doctor (+ optional active container isolation probe)")
    p_doc.add_argument("--image", default="python:3.12-slim-bookworm")
    p_doc.add_argument("--runtime", default="runc")
    p_doc.add_argument("--docker-bin", default="docker")
    p_doc.add_argument("--probe", action="store_true", help="Also run active in-container isolation probe (creates one throwaway container)")

    p_vs = sub.add_parser("verify-sandbox", help="Run a standalone non-self-proving differential sandbox job JSON")
    p_vs.add_argument("--job", required=True, help="Path to agentloop.sandbox-job.v2 JSON")
    p_vs.add_argument("--artifacts-dir", default=None, help="Content-addressed artifact output dir (default ./.sandbox-artifacts)")
    p_vs.add_argument("--output", default=None, help="Optional path to also write full result.json")

    p_score = sub.add_parser("score", help="Evaluate one audit report JSON against a truth.json label file")
    p_score.add_argument("--report", required=True, help="Path to report.json produced by an audit run")
    p_score.add_argument("--truth", required=True, help="Path to evaluator/truth.json (labels need line_ranges)")
    p_score.add_argument("--out", default=None, help="Optional path to write the full evaluation JSON")

    p_bdiff = sub.add_parser("bench-diff", help="Compare two benchmark summary.json files (metric deltas + regression flag)")
    p_bdiff.add_argument("--prev", required=True)
    p_bdiff.add_argument("--cur", required=True)

    p_resume = sub.add_parser("resume", help="Resume an interrupted run from its latest Lead checkpoint artifact")
    p_resume.add_argument("--run-id", required=True)
    p_resume.add_argument("--runs-root", required=True)
    p_resume.add_argument("--api-key", default=None)
    p_resume.add_argument("--base-url", default=None)

    p_prune = sub.add_parser("prune", help="Retention pruning for run ledgers: dry-run by default, moves eligible runs to _trash (never deletes)")
    p_prune.add_argument("--runs-root", default=str(Path(".runs")))
    p_prune.add_argument("--older-than-days", type=float, default=30.0)
    p_prune.add_argument("--apply", action="store_true", help="Actually move eligible run dirs into <runs_root>/_trash/ (default: dry run)")

    p_cov = sub.add_parser("coverage-ledger", help="Build and validate a run coverage ledger, or validate an existing coverage_ledger.json")
    p_cov.add_argument("--run-id", default=None, help="Run ID under --runs-root")
    p_cov.add_argument("--runs-root", default=str(Path(".runs")), help="Runs root directory (default ./.runs)")
    p_cov.add_argument("--ledger", default=None, help="Validate an existing coverage_ledger.json instead of building from the run")
    p_cov.add_argument("--out", default=None, help="When building, also write the ledger JSON to this path")
    p_cov.add_argument("--json", action="store_true", help="Print the full ledger/validation JSON")

    p_bench = sub.add_parser("benchmark", help="Run a benchmark suite with the real runner, evaluate, and persist artifacts")
    p_bench.add_argument("--suite", default=None, help="Suite JSON (default agentloop/benchmarks/micro.json)")
    p_bench.add_argument("--out", default=None, help="Output directory (default evaluations/<date>)")
    p_bench.add_argument("--runs-root", default=None, help="Where run ledgers are written (default /tmp/agentloop-bench-runs)")
    p_bench.add_argument("--model", default=None)
    p_bench.add_argument("--base-url", default=None)
    p_bench.add_argument("--api-key", default=None)
    p_bench.add_argument("--targets", default=None, help="Comma-separated suite labels to run")
    p_bench.add_argument("--config", default=None, help="JSON object merged into every target RunConfig")

    args = parser.parse_args(argv)
    here = Path(__file__).resolve().parent.parent
    repo_root = Path(__file__).resolve().parents[2]

    if args.cmd == "coverage-ledger":
        return _cmd_coverage_ledger(args)
    if args.cmd == "sandbox-doctor":
        return _cmd_sandbox_doctor(args)
    if args.cmd == "verify-sandbox":
        return _cmd_verify_sandbox(args)
    if args.cmd == "bench-diff":
        from .evaluation import diff_summary
        prev = json.loads(Path(args.prev).read_text(encoding="utf-8"))
        cur = json.loads(Path(args.cur).read_text(encoding="utf-8"))
        print(json.dumps(diff_summary(prev, cur), ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "resume":
        from .runtime import AgentLoopRunner as _ResumeRunner
        runner = _ResumeRunner.resume_run(
            args.run_id, runs_root=args.runs_root, api_key=args.api_key, base_url=args.base_url,
        )
        report = runner.resume()
        print(json.dumps({
            "run_id": report.get("run_id"), "status": report.get("status"),
            "stop_reason": report.get("stop_reason"),
            "candidate_counts": report.get("metrics", {}).get("candidate_counts"),
        }, ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "prune":
        from .maintenance import prune_runs
        res = prune_runs(args.runs_root, args.older_than_days, apply=bool(args.apply))
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "score":
        from .evaluation import evaluate_report, load_truth, print_summary
        report = json.loads(Path(args.report).read_text(encoding="utf-8"))
        truth = load_truth(args.truth)
        ev = evaluate_report(report, truth)
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(json.dumps(ev, ensure_ascii=False, indent=2), encoding="utf-8")
        print(print_summary(ev))
        print(json.dumps(ev["summary"], ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "benchmark":
        from .evaluation import run_suite
        suite = args.suite or str(repo_root / "agentloop" / "benchmarks" / "micro.json")
        out = args.out or str(repo_root / "evaluations" / time.strftime("%Y-%m-%d"))
        overrides = json.loads(args.config) if args.config else None
        only = [x.strip() for x in args.targets.split(",") if x.strip()] if args.targets else None
        summary = run_suite(
            suite, out, runs_root=args.runs_root, model=args.model,
            base_url=args.base_url, api_key=args.api_key,
            config_overrides=overrides, only=only,
        )
        print(json.dumps(summary["totals"], ensure_ascii=False))
        return 0 if summary["totals"]["errors"] == 0 else 2

    if args.cmd == "plugins":
        from .capabilities import CapabilityStore
        from .plugins import PluginManager
        pm = PluginManager(args.plugins_root, runs_root=args.runs_root)
        if args.action == "list":
            scan = pm.scan()
            print(json.dumps({
                "plugins": scan["plugins"],
                "trust_store": str(pm.trust_path),
            }, ensure_ascii=False, indent=2))
            return 0
        if not args.name:
            print("error: plugin name is required for trust/untrust", file=sys.stderr)
            return 2
        if args.action == "trust":
            try:
                res = pm.trust(args.name)
            except (ValueError, FileNotFoundError) as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            CapabilityStore(args.runs_root).record_audit("plugin", args.name, "trust", res.get("sha256", ""), actor="cli")
            print(json.dumps(res, ensure_ascii=False))
            return 0
        existed = pm.untrust(args.name)
        if existed:
            CapabilityStore(args.runs_root).record_audit("plugin", args.name, "untrust", "", actor="cli")
        print(json.dumps({"name": args.name, "removed": bool(existed)}, ensure_ascii=False))
        return 0
    if args.cmd == "mcp-probe":
        from .extensions import ExtensionRuntime
        ext = ExtensionRuntime(args.runs_root, plugins_root=args.plugins_root, mcp_config=args.config).connect()
        try:
            print(json.dumps(ext.status(), ensure_ascii=False, indent=2))
        finally:
            ext.close()
        return 0
    if args.cmd == "serve":
        from .server import create_server
        try:
            httpd = create_server(
                args.host, args.port, runs_root=args.runs_root, default_target=args.target,
                auth_enabled=True if getattr(args, "auth", False) else None,
                allow_insecure_bind=bool(getattr(args, "allow_insecure_bind", False)),
                plugins_root=args.plugins_root, mcp_config=args.mcp_config,
            )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"agentloop serving on http://{args.host}:{args.port}/ (runs: {args.runs_root or here / '.runs'})", flush=True)
        try:
            httpd.serve_forever(poll_interval=0.2)
        except KeyboardInterrupt:
            pass
        finally:
            httpd.shutdown()
            httpd.server_close()
        return 0

    run_id = f"run_{time.strftime('%H%M%S')}_{uuid.uuid4().hex[:6]}"
    runs_root = Path(args.runs_root or here / ".runs")
    cfg = {}
    if args.config:
        cfg.update(json.loads(args.config))
    runner = AgentLoopRunner(
        run_id, args.goal, args.target, runs_root / run_id,
        backend_name=args.backend, model=args.model,
        base_url=args.base_url, api_key=args.api_key,
        config=cfg,
    )
    report = runner.run()
    if args.format == "markdown":
        print(report["markdown"])
    else:
        out = {k: v for k, v in report.items() if k != "markdown"}
        print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if report["status"] in ("completed", "completed_with_residuals") else 1
