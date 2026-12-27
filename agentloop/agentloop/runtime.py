"""Recursive Agent Loop runtime: Lead loop spawns subagent loops directly.

There is NO Dispatcher process and NO intent/claim queue. The only coordination
primitives are:
- tools called by the parent agent loop (spawn_subagent / spawn_subagents)
- a shared SQLite event-sourced graph written through narrow validated functions
- code-enforced tool policies (citation gate, role-scoped verdict permission,
  budget reservation, spawn depth caps, independent-verification finish guard).
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, asdict, field
import hashlib
import json
from pathlib import Path
import threading
import time

from .backends import BackendError, build_backend
from .capabilities import apply_tool_overrides, load_tool_overrides
from .context import build_context_pack, estimate_tokens, trim_messages_for_budget
from .gates import (
    candidate_review_pair, convergence_assessment, evaluate_candidate, obligations_brief,
    review_obligations, verdict_conflicts, latest_questions, open_plan_items, open_questions,
)
from .statemachine import advance as phase_advance
from .graph import GraphStore, new_id
from .harness import capture_once, make_nonce, nonce_instruction, scrub_untrusted_text, wrap_untrusted_output
from .memory import MemoryStore
from .context_builder import build_agent_messages
from .redact import redact_text
from .sandbox import SandboxError, SandboxPolicy
from .sandbox.artifacts import ArtifactStore
from .sandbox.verify import VerificationInputError, run_differential_verification
from .source import CitationError, FrozenSource, SourceAccessError

CODE_EXTS = {
    ".py", ".pyi", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".go", ".java", ".kt",
    ".rb", ".php", ".c", ".h", ".cc", ".cpp", ".rs", ".cs", ".swift", ".sh", ".sql",
}

SPAWNABLE_ROLES = ("recon", "hunter", "trace", "verifier", "record_verifier", "critic", "reproducer")

# LH1: default per-role share of max_tokens_total (95% assigned; 5% unallocated reserve).
DEFAULT_ROLE_TOKEN_QUOTA = {
    "lead": 0.10, "recon": 0.05, "hunter": 0.40, "trace": 0.05,
    "verifier": 0.10, "record_verifier": 0.10, "critic": 0.10, "reproducer": 0.05,
}
# MA3: mission marker that identifies independent tiebreak re-reviews.
TIEBREAK_MARKER = "TIEBREAK_GATE"

# LP3: same-turn read-only tools may execute concurrently (order preserved on return).
PARALLEL_READ_ONLY_TOOLS = frozenset({
    "list_files", "grep_source", "read_code_slice", "query_graph",
    "query_subgraph", "get_fact", "coverage_status", "read_artifact", "query_memory",
})

ROLE_DESCRIPTIONS = {
    "lead": "主控编排循环：通过 spawn_subagent / spawn_subagents 发放子 agent，读取共享图，决定补查与收敛。",
    "recon": "侦察子代理（轻量定位，禁止通读全文）：先用 list_files 和 grep_source 定位入口、路由/Handler、危险 sink 与已有防护分布，再对少量关键片段用 read_code_slice 抽查（每段 20–60 行，单轮不超过 3 段）；用 report_fact(fact_type='observation', citations 非空且逐字) 记录关键攻击面观察，不下漏洞结论；全程控制在 6 个工具轮以内完成并立即 finish_subagent。",
    "hunter": "猎查子代理（边查边报，禁止攒到最后）：围绕指定漏洞方向先用 grep_source 定位 sink/数据源与行号，再用 read_code_slice 精读小片段（每段 20–60 行，单轮最多 3 段）；每核实 1–2 条候选立即调用 report_fact(fact_type='candidate', severity, cwe, citations 非空且逐字) 落库（附具体触发链说明，citations 每条 1–6 行核心代码），不要等所有文件读完再提交；聚焦 3–6 条证据最充分、互不重复的高置信候选，不要凑数；全程控制在 10 个工具轮以内完成并 finish_subagent。你没有签发 verdict 的权限。",
    "trace": "追踪子代理：跨文件用 grep_source / read_code_slice 追踪符号定义、调用点与数据流，用 report_fact(fact_type='observation', citations 非空且逐字) 产出事实供上级汇总。",
    "verifier": "候选复核门子代理（candidate_review）：全新上下文。先用 query_graph(only_unverified=true) 或使命附带的上下文定位待复核 candidate，再用 read_code_slice 独立重读其引用代码与周边防护，然后对每个 candidate 调用 report_fact(fact_type='verdict', target_fact_id=候选fact_id, decision='supported'|'rejected'|'unresolved', citations=[你从read_code_slice复制的逐字代码行])。",
    "record_verifier": "记录复核门子代理（record_review，第二道独立复核门，你有权签发终审 verdict）。先用 query_graph(needs_record_review=true) 或使命附带的上下文定位已过初核(pending_record)的 candidate，用 read_code_slice 核对候选引用原文与初核裁决证据链是否一致充分，然后对每个候选调用 report_fact(fact_type='verdict', target_fact_id=候选fact_id, decision='supported'|'rejected'|'unresolved', citations=[你从read_code_slice复制的逐字代码行])。只有你的 supported 才使其成为 confirmed；rejected 判误报归档；证据不足判 unresolved。",
    "critic": "覆盖批判子代理：最多调用一次 coverage_status 加一次 query_graph(fact_type='candidate') 即可看清覆盖与候选分布，立即 report_fact(fact_type='coverage', title=..., detail=..., citations=[]) 提交 1 条覆盖评估结论并调用 finish_subagent（附可选 suggested_followups）。严禁逐个 get_fact 或逐文件通读，全程控制在 4 个工具轮以内。",
    "reproducer": "运行时复现子代理（只验证、不签静态 verdict）：围绕使命给定的 candidate_fact_id 编写最小 Python PoC 脚本（通过 read_code_slice 先确认真实接口），调用 verify_runtime 在 Docker 沙箱中做漏洞版/修复版差分验证。verify_runtime 强制要求 fixed_files 非空负对照补丁（.py 目标文件且 AST 可解析）；只有 PoC 在漏洞版执行 trace 命中全部候选引用区间并触发预期、且在修复版不触发预期、无未捕获异常栈且仍执行到引用邻域时，代码才会写入 runtime_validated=true 的 runtime_verification 事实。你不能自行报告 runtime_validated=true，不能签发 verdict。",
}

SYSTEM_BASE = """你是 agentloop 中的 {role_name}（ROLE: {role}）。{role_desc}

工作规则：
1. 你没有预置结论，必须调用工具检查冻结快照中的真实代码后再下判断。
2. 引用铁律：report_fact 的 citations 是必填非空数组（coverage 类型除外），每一项带 file、line_start、line_end、code；code 必须逐字等于 read_code_slice 返回的对应行 lines[].code（从工具结果原样复制，禁止凭记忆编造行号、空格或代码；单行代码也必须逐字一致）。每条引用只贴 1–6 行核心代码即可（不要整段贴 20–40 行，防止参数 JSON 过长被截断）。不匹配会被门禁拒绝，收到 code_mismatch 后重新 read_code_slice 修正再提交。
3. 裁决权限与双门：verdict 只能由 role='verifier'（初核门 candidate_review）或 role='record_verifier'（终核门 record_review）通过 report_fact(fact_type='verdict', decision=..., target_fact_id=..., citations=...) 签发。supported 表示静态源码证据支持；rejected 表示存在具体防护或反证使其不成立；unresolved 表示证据不足（写明缺失观察）。candidate 只有先获初核 supported 再获终核 supported 才成为 confirmed。
4. 工具节奏与上下文纪律：read_code_slice 单次最多返回 100 行、单轮最多执行 4 个片段（超出的请求会被 read_batch_too_large 拒绝）；必须先 grep_source 拿准确行号再读 20–60 行窄片段，单轮 read_code_slice 建议 2–3 段，禁止一轮读上千行原文导致上下文膨胀。边核实边用 report_fact 落库（每 2–3 轮提交一批已核实发现或裁决，可同轮并行多条），不要等全部文件读完再一次性提交。严禁只写「接下来我将提交/现在签发…」之类的预告文字而不调用工具——必须在本轮真正发起工具调用。完成使命后调用 finish_subagent 返回简洁结构化交接（summary + 可选 suggested_followups）。父代理只拿到你的 summary 与图上 Fact，因此结论必须尽量通过 report_fact 落库到共享图，summary 准确概括 fact_ids 与关键结论。
5. 图语义与分工纪律：图上的事实与语义边（supports/refutes/derived_from/traces_to/covers）是共享记忆；需要理解某候选的证据链时用 query_subgraph(root_fact_ids=[...], depth=2) 拉取邻域子图，不要反复全量拉取。report_fact 可用 links=[{{"target_fact_id": ..., "relation": ...}}] 显式声明当前事实与已有事实的语义关系。除 hunter 可少量发放 trace/hunter 外，其余子代理一律亲手执行、禁止转包。复核门（verifier/record_verifier）与运行时复现（reproducer）只能由 Lead 发放，hunter 严禁自行发放或替代复核。reproducer 也不能签发 verdict 或自行声称 runtime_validated=true。
"""

LEAD_PLAYBOOK = """
Graph Agent 主控编排指引（共享证据图 + 双门复核义务 + 可选非自证沙箱差分）：
1. 侦察与猎查同批并行（严禁 Lead 亲自通读全库）：用 list_files 看文件清单后，立即用 spawn_subagents 并行发放 1 个轻量 role='recon'（只定位入口/路由/危险 sink/防护分布，grep 为主、小片段抽查，6 轮内 finish_subagent）与 2–3 个按代码漏洞方向分工的 role='hunter'（按鉴权/越权、注入/命令执行、路径/文件/反序列化/SSRF/并发等业务实际分配）。Lead 主要用 query_subgraph 查看候选邻域与证据关系，主动 read_code_slice 全程控制在 4 次以内。
2. 复核义务由代码保证（用 spawn_reviewers，不要手工拼大批 verifier）：hunter 一落候选，图上就产生确定性的 candidate_review / record_review 复核义务（每次工具返回里的 open_review_obligations 会如实显示剩余数量）。调用 spawn_reviewers(gate='auto') 即可由代码自动优先派发初核（初核清零后自动派发终核）、自动补齐 context_fact_ids、按默认每个复核员 1 个候选的小批量并行发放。同步波次结束后检查 open_review_obligations，若仍有 unverified_count 或 pending_record_count > 0 就继续调用 spawn_reviewers，直到两者都为 0。严禁把 critic 与复核员混在同一批。
3. 覆盖复盘与图补查：复核义务清零后发放 1 个 role='critic' 检查真实读码账本与覆盖缺口；若确需补查，发放定向 hunter 后对其新产生的候选再次调用 spawn_reviewers 直到清零。可用 query_subgraph 核对关键候选是否已有 supports/refutes 证据与双门裁决。
4. 可选动态运行时验证（Docker 沙箱差分，非自证）：对静态 confirmed 中的高价值 Python 候选，可发放 role='reproducer' 子代理（一次 1 个候选，用 context_fact_ids 传入候选 fact_id），让它编写 PoC 和真正的修复补丁负对照并调用 verify_runtime。代码会在加固容器（断网、只读快照、attestation）里验证 PoC trace 真实命中引用代码区间，并在修复版负对照上不触发、无异常栈；只有全过才由代码写入 runtime_validated=true 的 runtime_verification 事实。沙箱不可用会 fail-closed 记录原因，绝不回退宿主执行，也不改变静态 confirmed 口径。
5. 收口：确认 open_review_obligations 的 unverified_count 与 pending_record_count 均为 0 后调用 finish(summary=中文总结)。needs_validation 残余或动态未验证项会被报告如实披露；若 finish 因未完成双门拒绝而你决定保留未复核残余，必须显式传 residual_risk=true 披露风险。
"""


def _fn(name: str, description: str, props: dict, required: list[str]) -> dict:
    return {
        "name": name, "description": description,
        "parameters": {"type": "object", "properties": props, "required": required},
    }


def build_tool_schemas(role: str, depth: int, is_root: bool, max_depth: int, allow_nested: bool) -> list[dict]:
    schemas = [
        _fn("list_files", "List files in the frozen snapshot matching a glob pattern. Supports cursor pagination via next_cursor.", {"pattern": {"type": "string"}, "cursor": {"type": "integer", "description": "Offset for pagination (from previous next_cursor)."}}, []),
        _fn("query_subgraph", "Traverse the semantic evidence graph around root_fact_ids (or latest facts of fact_type). Follows derived_from/supports/refutes/traces_to/covers/assesses/references edges with bounded depth and node count; returns candidate derived statuses and compact edges (detail omitted by default; set include_detail=true or call get_fact for full text).", {
            "root_fact_ids": {"type": "array", "maxItems": 20, "items": {"type": "string"}},
            "fact_type": {"type": "string", "enum": ["observation", "candidate", "verdict", "coverage", "coverage_unit", "runtime_verification"]},
            "depth": {"type": "integer", "minimum": 1, "maximum": 3},
            "max_nodes": {"type": "integer", "minimum": 1, "maximum": 80},
            "include_detail": {"type": "boolean", "description": "Include full fact detail/citations for each node (default false; costs more tokens)."},
            "edge_types": {"type": "array", "maxItems": 9, "items": {"type": "string", "enum": ["derived_from", "supports", "refutes", "traces_to", "covers", "assesses", "references", "arbitrates"]}},
        }, []),
        _fn("read_code_slice", "Read a line range from a snapshot file (returns at most 100 lines per call; max 4 slice calls per turn). Returns exact line numbers and verbatim code. Use grep_source to locate lines first, then read narrow 20-60 line windows.", {
            "file": {"type": "string"}, "start_line": {"type": "integer"}, "end_line": {"type": "integer"},
        }, ["file"]),
        _fn("grep_source", "Regex search across frozen snapshot files. Returns file, line and code preview. Supports cursor pagination via next_cursor.", {
            "pattern": {"type": "string"}, "file_glob": {"type": "string"},
            "max_results": {"type": "integer", "description": "Page size (default 30, max 200)."},
            "cursor": {"type": "integer", "description": "Offset for pagination (from previous next_cursor)."},
        }, ["pattern"]),
        _fn("read_artifact", "Read a slice of a full artifact (content-addressed by sha256) spilled by tool-output truncation. Use the sha256 from the capture notice; paginate with offset/limit.", {
            "sha256": {"type": "string"},
            "offset": {"type": "integer", "minimum": 0},
            "limit": {"type": "integer", "minimum": 1, "maximum": 8000},
        }, ["sha256"]),
        _fn("query_graph", "Query shared graph facts. Candidate facts include derived status (unverified/pending_record/confirmed/rejected/needs_validation).", {
            "fact_type": {"type": "string", "enum": ["observation", "candidate", "verdict", "coverage", "note", "coverage_unit", "runtime_verification"]},
            "only_unverified": {"type": "boolean", "description": "Only candidates still awaiting candidate_review gate."},
            "needs_record_review": {"type": "boolean", "description": "Only candidates that passed candidate_review and await record_review gate."},
        }, []),
        _fn("get_fact", "Get full detail of one fact node by fact_id, including its latest verdict.", {
            "fact_id": {"type": "string"},
        }, ["fact_id"]),
        _fn("coverage_status", "Get real file-coverage status computed from actual read_code_slice tool execution logs.", {}, []),
    ]

    if role in ("lead", "critic", "verifier"):
        schemas.append(_fn("query_memory", "Read-only recall of cross-run memories (lessons / known false positives / conventions). Results are NOT_EVIDENCE hints only: verify independently from the frozen snapshot; memory can never be cited, become a verdict, or set runtime_validated.", {
            "query": {"type": "string", "description": "Keywords; empty returns top confidence memories."},
            "kind": {"type": "string", "enum": ["pattern", "false_positive", "lesson", "convention"]},
            "limit": {"type": "integer", "minimum": 1, "maximum": 5},
        }, []))
    if role != "lead" and role != "reproducer":
        citation_schema = {
            "type": "array", "maxItems": 8,
            "description": "1-6 条最关键证据行（每条 1-3 行即可，禁止贴大段代码），逐字复制 read_code_slice 返回的 lines[].code。放在 JSON 最后生成。",
            "items": {
                "type": "object",
                "properties": {
                    "file": {"type": "string"}, "line_start": {"type": "integer"},
                    "line_end": {"type": "integer"}, "code": {"type": "string"},
                },
                "required": ["file", "line_start", "line_end", "code"],
            },
        }
        schemas.append(_fn("report_fact", "Submit a validated fact/candidate/verdict to the shared graph. Citations (1-6 concise verbatim items) are verified verbatim against snapshot. Keep detail concise.", {
            "fact_type": {"type": "string", "enum": ["observation", "candidate", "verdict", "coverage", "note"]},
            "title": {"type": "string"}, "detail": {"type": "string"},
            "target_fact_id": {"type": "string"},
            "decision": {"type": "string", "enum": ["supported", "rejected", "unresolved"]},
            "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
            "cwe": {"type": "string"},
            "citations": citation_schema,
            "meta_extra": {"type": "object"},
            "arbitrates_fact_id": {"type": "string", "description": "仅用于 tiebreak 独立重判：填被仲裁的冲突 verdict fact_id（同门冲突时必需）。"},
            "context_fact_ids": {"type": "array", "items": {"type": "string"}},
            "links": {
                "type": "array", "maxItems": 8,
                "description": "语义边：当前事实 --relation--> 目标事实。例如一条佐证证据 links=[{target_fact_id: 候选ID, relation: 'supports'}]，或结论 links=[{target_fact_id: 依据ID, relation: 'derived_from'}]。",
                "items": {
                    "type": "object",
                    "properties": {
                        "target_fact_id": {"type": "string"},
                        "relation": {"type": "string", "enum": ["supports", "refutes", "derived_from", "traces_to", "covers", "arbitrates"]},
                    },
                    "required": ["target_fact_id", "relation"],
                },
            },
        }, ["fact_type", "title", "detail", "citations"]))
    if role != "lead":
        schemas.append(_fn("finish_subagent", "Conclude this subagent mission and return a structured handoff to the parent loop.", {
            "summary": {"type": "string"},
            "suggested_followups": {"type": "array", "items": {"type": "string"}},
        }, ["summary"]))
    if role == "reproducer":
        fixed_item = {
            "type": "object",
            "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
            "required": ["path", "content"],
        }
        schemas.append(_fn("verify_runtime", "Run an attested, offline Docker sandbox differential PoC verification on a candidate that passed initial static review. Writes a code-authored runtime_verification Fact. runtime_validated=true requires BOTH: (a) vulnerable run triggers expected exit/marker AND execution trace hits EVERY candidate citation range; (b) fixed_files negative-control patch (non-empty .py overlay, AST-valid) does NOT trigger it, exits cleanly without Traceback, and still executes the cited neighborhoods.", {
            "candidate_fact_id": {"type": "string"},
            "test_files": {"type": "array", "minItems": 1, "maxItems": 8, "items": fixed_item},
            "command": {"type": "array", "minItems": 2, "maxItems": 16, "items": {"type": "string"}, "description": "例如 ['python3', 'poc.py']（不支持 -c/-m）"},
            "expected_exit_code": {"type": "integer", "minimum": 0, "maximum": 255},
            "expected_stdout_contains": {"type": "string", "minLength": 1, "maxLength": 500},
            "fixed_files": {"type": "array", "minItems": 1, "maxItems": 5, "items": fixed_item, "description": "必填非空负对照：要覆盖快照中对应 .py 文件的修复后完整内容（参数化查询、shlex/白名单、realpath 边界校验等）"},
            "summary": {"type": "string", "description": "PoC 与修复负对照的简要说明"},
        }, ["candidate_fact_id", "test_files", "command", "expected_stdout_contains", "fixed_files", "summary"]))

    can_spawn = (depth < max_depth) and (is_root or (allow_nested and role == "hunter")) and max_depth >= 1
    if can_spawn:
        role_enum = list(SPAWNABLE_ROLES) if is_root else ["trace", "hunter"]
        task_schema = {
            "type": "object",
            "properties": {
                "role": {"type": "string", "enum": role_enum},
                "mission": {"type": "string", "description": "Self-contained bounded mission for one fresh subagent."},
                "context_fact_ids": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["role", "mission"],
        }
        schemas.append(_fn("spawn_subagent", "Spawn one fresh subagent loop and wait for its structured report.", {
            "role": task_schema["properties"]["role"],
            "mission": task_schema["properties"]["mission"],
            "context_fact_ids": task_schema["properties"]["context_fact_ids"],
        }, ["role", "mission"]))
        schemas.append(_fn("spawn_subagents", "Spawn a parallel batch of fresh subagent loops. By default (sync=true) waits for all reports in order; with sync=false returns immediately with running handles and you collect results via wait_subagents (non-blocking dispatch).", {
            "tasks": {"type": "array", "items": task_schema, "minItems": 1, "maxItems": 8},
            "sync": {"type": "boolean", "description": "true (default) wait for all results; false return immediately with {agent_id,state:'running'} handles and use wait_subagents."},
        }, ["tasks"]))

    if is_root:
        schemas.append(_fn("wait_subagents", "Wait for background subagents started with spawn_subagents(sync=false). Returns completed reports in requested order and pending agent_ids; safe to poll until pending is empty.", {
            "agent_ids": {"type": "array", "items": {"type": "string"}, "description": "Handles to wait for; omit to wait for all background subagents."},
            "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 120},
        }, []))
    if is_root and can_spawn:
        schemas.append(_fn("spawn_reviewers", "Graph-obligation review dispatch: code reads open review obligations from the graph, picks one gate per wave (candidate_review before record_review before tiebreak when gate='auto'), auto-attaches exact context_fact_ids, and dispatches small independent reviewer batches (default 1 candidate per reviewer, hard cap 2). tiebreak dispatches a fresh independent verifier that must not inherit prior verdict reasoning. Returns fresh open_review_obligations after the wave finishes. Call again until all counts reach zero.", {
            "gate": {"type": "string", "enum": ["auto", "candidate_review", "record_review", "tiebreak"]},
            "max_tasks": {"type": "integer", "minimum": 1, "maximum": 8},
            "candidates_per_task": {"type": "integer", "minimum": 1, "maximum": 2},
        }, []))
    if is_root:
        schemas.append(_fn("update_plan", "Record/update the audit plan ledger (latest call wins). Items with status='open' block finish unless residual_risk=true. Use evidence_fact_ids to bind completed items to graph facts.", {
            "items": {
                "type": "array", "maxItems": 20,
                "items": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string"},
                        "text": {"type": "string"},
                        "status": {"type": "string", "enum": ["open", "done", "dropped"]},
                        "evidence_fact_ids": {"type": "array", "items": {"type": "string"}},
                    },
                    "required": ["id", "text", "status"],
                },
            },
        }, ["items"]))
        schemas.append(_fn("update_question", "Record/update an open question ledger entry (latest state per question_id wins). status='open' blocks finish unless residual_risk=true.", {
            "question_id": {"type": "string"},
            "question": {"type": "string"},
            "owner": {"type": "string"},
            "status": {"type": "string", "enum": ["open", "resolved", "dropped"]},
        }, ["question", "status"]))
        schemas.append(_fn("finish", "Finish the whole audit run. Refused if unverified/needs_tiebreak candidates or open plan items / open questions remain unless residual_risk=true.", {
            "summary": {"type": "string"}, "residual_risk": {"type": "boolean"},
        }, ["summary"]))
        schemas.append(_fn("retire_memory", "Soft-retire a cross-run memory entry (status=retired, audited; never physically deleted). Only Lead may call this.", {
            "memory_id": {"type": "string"},
            "reason": {"type": "string"},
        }, ["memory_id"]))
    return schemas


# evaluate_candidate / candidate_review_pair are imported from .gates and re-exported here
# so existing callers (`from agentloop.runtime import evaluate_candidate`) keep working.


HARNESS_VERSION = "agentloop-harness/1"


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def harness_fingerprint(cfg: "RunConfig | None" = None, tool_overrides: dict | None = None) -> dict:
    """Version stamps recorded on every run so benchmark results stay comparable.

    - ``harness_version``: bump manually when loop/tool semantics change.
    - ``prompt_sha``: sha256 over system prompt template, lead playbook, role descriptions and role list.
    - ``tool_schema_sha``: sha256 over effective tool schemas for every role (includes console overrides).
    - ``config_sha``: sha256 over the canonical RunConfig (budgets, flags).
    - ``tool_overrides_sha``: sha256 over the raw console tool overrides map.
    """
    cfg = cfg or RunConfig()
    prompt_src = "\n".join([
        SYSTEM_BASE, LEAD_PLAYBOOK,
        json.dumps(ROLE_DESCRIPTIONS, ensure_ascii=False, sort_keys=True),
        json.dumps(list(SPAWNABLE_ROLES)),
    ])
    schemas: dict[str, list[dict]] = {}
    for role in ("lead",) + tuple(SPAWNABLE_ROLES):
        is_root = role == "lead"
        raw = build_tool_schemas(role, 0 if is_root else 1, is_root, cfg.max_depth, cfg.allow_nested_spawn)
        schemas[role] = apply_tool_overrides(raw, tool_overrides or {})
    return {
        "harness_version": HARNESS_VERSION,
        "prompt_sha": _sha256_text(prompt_src),
        "tool_schema_sha": _sha256_text(json.dumps(schemas, ensure_ascii=False, sort_keys=True)),
        "config_sha": _sha256_text(json.dumps(asdict(cfg), ensure_ascii=False, sort_keys=True)),
        "tool_overrides_sha": _sha256_text(json.dumps(tool_overrides or {}, ensure_ascii=False, sort_keys=True)),
    }


@dataclass
class RunConfig:
    max_depth: int = 3
    max_agents: int = 40
    # Slots kept free for review/verification roles so hunt/recon cannot consume the whole
    # agent budget and leave spawn_reviewers / reproducer with no slot. Effective value is
    # min(review_reserve_agents, max_agents // 4) so small --max-agents configs still work.
    review_reserve_agents: int = 4
    max_parallel_batch: int = 4
    max_steps_lead: int = 24
    max_steps_subagent: int = 14
    max_steps_critic: int = 6
    max_spawn_tasks_per_call: int = 8
    timeout_seconds: float = 1500.0
    agent_timeout_seconds: float = 420.0
    max_tokens_total: int = 0
    max_tokens_per_agent: int = 0
    per_api_call_timeout: float = 180.0
    max_slice_lines: int = 100
    max_slices_per_turn: int = 4
    max_tool_result_chars: int = 24000  # capture-once cap for model-facing tool output
    # Deterministic working-context budget (CC1): when the estimated prompt exceeds this,
    # older tool results are archived to artifacts and replaced with short placeholders.
    agent_context_token_budget: int = 80000
    context_keep_recent_tool_turns: int = 3
    max_concurrent_api_calls: int = 6  # OR5: global in-flight model-call backpressure
    review_candidates_per_task: int = 1
    # Review-slot quotas: at most N reviewer agents per (candidate, gate); reviewers must
    # leave `reproducer_reserve_agents` slots free so a dynamic reproducer can still spawn.
    max_review_attempts_per_gate: int = 2
    reproducer_reserve_agents: int = 1
    # MA2: 0 means use per-role defaults from context.CONTEXT_PACK_BUDGET_BY_ROLE.
    context_pack_token_budget: int = 0
    # LH1: optional overrides; empty role_token_quota uses DEFAULT_ROLE_TOKEN_QUOTA.
    role_token_quota: dict = field(default_factory=dict)
    max_agents_by_role: dict = field(default_factory=dict)
    # LH5: 0 means auto = min(max(30, 10% * timeout), 25% * timeout).
    finalize_grace_seconds: float = 0.0
    # LP6: optional per-role step overrides, e.g. {"critic": 4, "hunter": 10}.
    max_steps_by_role: dict = field(default_factory=dict)
    # LP7: runtime-level retry budget & transport breaker.
    api_max_retries: int = 2
    transport_breaker_failures: int = 3
    # LH4: convergence criterion (hint always; status enforcement opt-in).
    convergence_coverage_threshold: float = 0.6
    convergence_stagnant_steps: int = 3
    require_convergence: bool = False
    max_runtime_verifications: int = 6
    max_runtime_attempts_per_candidate: int = 2
    sandbox_timeout_seconds: int = 45
    sandbox_image: str = "python:3.12-slim-bookworm@sha256:392307d22300de8b5986851a12d9176dfc0fc073e65bf6523ebd7dcbeb23564e"
    sandbox_runtime: str = "runc"
    require_independent_verification: bool = True
    require_record_review: bool = True
    allow_nested_spawn: bool = True
    scripted_step_delay_ms: int = 350
    inject_citation_error: bool = True

    @classmethod
    def from_dict(cls, d: dict | None) -> "RunConfig":
        d = dict(d or {})
        fields = cls.__dataclass_fields__
        return cls(**{k: v for k, v in d.items() if k in fields})


class TokenLedger:
    def __init__(self, limit: int = 0):
        self.limit = limit
        self.used = 0
        self._lock = threading.Lock()

    def add(self, usage: dict) -> None:
        with self._lock:
            self.used += int(usage.get("total") or 0)

    def exhausted(self) -> bool:
        with self._lock:
            return self.limit > 0 and self.used >= self.limit


class AgentLoopRunner:
    def __init__(
        self, run_id: str, goal: str, target_dir: str | Path, run_dir: str | Path,
        backend_name: str = "scripted", model: str | None = None, config: dict | RunConfig | None = None,
        cancel_event: threading.Event | None = None, backend=None,
        api_key: str | None = None, base_url: str | None = None,
        sandbox_runner=None, hooks=None,
    ):
        self.run_id = run_id
        self.goal = goal
        self.target_dir = str(Path(target_dir).resolve())
        self.run_dir = Path(run_dir)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        # Console tool-catalog overrides (description + scalar parameter defaults only;
        # loaded once per run from runs_root/_settings; never changes handlers/roles).
        self._tool_overrides = load_tool_overrides(self.run_dir.parent)
        self.cfg = config if isinstance(config, RunConfig) else RunConfig.from_dict(config if isinstance(config, dict) else None)
        self.backend_name = backend_name
        self.cancel_event = cancel_event or threading.Event()
        self._spawn_lock = threading.Lock()
        self.lead_agent_id = f"lead_{run_id[-6:]}"
        self.backend = backend or build_backend(
            backend_name, model=model,
            scripted_step_delay_ms=self.cfg.scripted_step_delay_ms,
            inject_citation_error=self.cfg.inject_citation_error,
            api_key=api_key, base_url=base_url,
        )
        self.model = model or getattr(self.backend, "model", backend_name)
        _secrets = tuple(x for x in (getattr(self.backend, "api_key", None),) if isinstance(x, str) and len(x) >= 4)
        self._redact_secrets = _secrets
        self.store = GraphStore(self.run_dir / "graph.sqlite3", redact_secrets=_secrets)
        self.source: FrozenSource | None = None
        self.tokens = TokenLedger(self.cfg.max_tokens_total)
        self._started_monotonic = time.monotonic()
        self._run_deadline = self._started_monotonic + self.cfg.timeout_seconds
        self._finish_summary = ""
        self._residual_risk = False
        self._prepared = False
        self.sandbox_runner = sandbox_runner
        self.hooks = hooks
        self._runtime_lock = threading.Lock()
        self._runtime_reserved = 0
        self._api_sem = threading.BoundedSemaphore(max(1, int(self.cfg.max_concurrent_api_calls or 1)))
        # Harness boundaries: per-run nonce for untrusted tool output frames and
        # content-addressed spill storage for capture-once truncation.
        self._tool_nonce = make_nonce()
        self._artifact_store = ArtifactStore(self.run_dir / "artifacts", secrets=_secrets)
        self._read_slices_lock = threading.Lock()
        self._read_slices: dict[str, set[tuple]] = {}
        # LH1 per-role token accounting (thread-safe; shared across parallel subagents).
        self._role_tokens_lock = threading.Lock()
        self._role_tokens: dict[str, int] = {}
        self._slice_turn_lock = threading.Lock()
        self._bg_lock = threading.Lock()
        self._bg_threads: dict[str, threading.Thread] = {}
        self._bg_done: dict[str, threading.Event] = {}
        self._bg_results: dict[str, dict] = {}
        self._memory_store: MemoryStore | None = None
        self._memory_lock = threading.Lock()

    def _remaining_run_time(self) -> float:
        return self._run_deadline - time.monotonic()

    def _effective_finalize_grace(self) -> float:
        timeout = float(self.cfg.timeout_seconds or 0)
        if timeout <= 0:
            return 0.0
        try:
            configured = float(self.cfg.finalize_grace_seconds or 0)
        except (TypeError, ValueError):
            configured = 0.0
        grace = configured if configured > 0 else max(30.0, 0.10 * timeout)
        return min(grace, timeout * 0.25)

    def _role_quota_fraction(self, role: str) -> float:
        configured = self.cfg.role_token_quota or {}
        try:
            raw = configured.get(role)
            if raw is None:
                raw = DEFAULT_ROLE_TOKEN_QUOTA.get(role, 0.0)
            return max(0.0, min(1.0, float(raw)))
        except (TypeError, ValueError, AttributeError):
            return 0.0

    def _role_token_limit(self, role: str) -> int:
        """Hard per-role token cap derived from max_tokens_total (0 = unlimited)."""
        total = int(self.cfg.max_tokens_total or 0)
        if total <= 0:
            return 0
        return int(total * self._role_quota_fraction(role))

    def _add_role_tokens(self, role: str, total_tokens: int) -> None:
        if total_tokens <= 0:
            return
        with self._role_tokens_lock:
            self._role_tokens[role] = self._role_tokens.get(role, 0) + int(total_tokens)

    def _role_tokens_used(self, role: str) -> int:
        with self._role_tokens_lock:
            return self._role_tokens.get(role, 0)

    # MM1-4: cross-run memory helpers (lazy open so plain unit runs do not touch disk).
    def memory_store(self) -> MemoryStore:
        with self._memory_lock:
            if self._memory_store is None:
                self._memory_store = MemoryStore(self.run_dir.parent)
            return self._memory_store

    def close_memory(self) -> None:
        with self._memory_lock:
            if self._memory_store is not None:
                self._memory_store.close()
                self._memory_store = None

    def _recall_memories(self, *, limit: int = 5, token_budget: int = 1500) -> list[dict]:
        if self.source is None:
            return []
        try:
            hits = self.memory_store().query(
                "", target_digest=self.source.source_digest, limit=limit,
            )
        except Exception:
            return []
        selected: list[dict] = []
        for h in hits:
            cand = selected + [{
                "id": h["id"], "kind": h.get("kind"), "scope": h.get("scope"),
                "text": scrub_untrusted_text(str(h.get("text") or "")[:1200], self._tool_nonce),
                "confidence": h.get("confidence"),
                "provenance": "NOT_EVIDENCE", "verify_independently": True,
            }]
            if estimate_tokens([{"role": "user", "content": json.dumps(cand, ensure_ascii=False)}]) > token_budget:
                break
            selected = cand
        return selected

    def _record_injection(self, agent_id: str, role: str, tool: str, error: str, detail: str = "") -> None:
        try:
            self.store.record_injection_resisted(self.run_id, agent_id, role, tool, error, detail)
        except Exception:
            pass

    def _convergence_status(self, stagnant_steps: int = 0) -> dict:
        facts = self._all_facts()
        read_files, _touched = self.store.coverage_files(self.run_id)
        manifest = self.source.manifest if self.source is not None else {}
        code_files = [rel for rel in manifest if Path(rel).suffix.lower() in CODE_EXTS]
        critic_done = any(
            a.get("role") == "critic" and a.get("state") == "completed"
            for a in self.store.list_nodes(self.run_id, "agent")
        )
        return convergence_assessment(
            facts, require_record_review=self.cfg.require_record_review,
            code_files_total=len(code_files),
            code_files_read=len(set(code_files) & read_files),
            threshold=float(self.cfg.convergence_coverage_threshold or 0.0),
            critic_done=critic_done,
            stagnant_steps=stagnant_steps,
            stagnant_required=max(0, int(self.cfg.convergence_stagnant_steps or 0)),
        )

    def _derive_run_memories(self, status: str, summary: str) -> None:
        """MM3: memory writes happen ONLY in code here, never from model tool calls."""
        if self.source is None:
            return
        try:
            facts = self._all_facts()
            target = self.source.source_digest
            mem = self.memory_store()
            confirmed, rejected = [], []
            for n in facts:
                if n.get("fact_type") != "candidate":
                    continue
                st = evaluate_candidate(n, facts, self.cfg.require_record_review)
                if st == "confirmed":
                    confirmed.append(n)
                elif st == "rejected":
                    rejected.append(n)
            for c in rejected:
                meta = c.get("meta") or {}
                cites = [(x.get("file"), x.get("line_start"), x.get("line_end")) for x in (c.get("citations") or [])[:4]]
                mem.add(
                    scope="target", kind="false_positive", target_digest=target,
                    key=f"fp:{c['id']}",
                    text=f"已驳回误报 [{meta.get('cwe') or 'unknown'}] {c.get('title')}: {str(c.get('detail') or '')[:260]}",
                    evidence={"candidate_fact_id": c["id"], "citations": cites, "run_id": self.run_id},
                    confidence=0.7, created_by="code:auto_derive",
                )
            if status in ("completed", "completed_with_residuals") and (confirmed or rejected):
                text = (summary or "").strip()[:500]
                if text:
                    mem.add(
                        scope="target", kind="lesson", target_digest=target,
                        key=f"lesson:{self.run_id}:{status}",
                        text=text,
                        evidence={
                            "run_id": self.run_id, "run_status": status,
                            "confirmed_fact_ids": [c["id"] for c in confirmed[:12]],
                            "rejected_fact_ids": [c["id"] for c in rejected[:12]],
                        },
                        confidence=0.5, created_by="code:auto_derive",
                    )
        except Exception:
            # Memory derivation is best-effort and must never break report finalization.
            pass

    def _chat(self, messages: list[dict], tools: list[dict], timeout: float, allow_tools: bool = True) -> dict:
        """Single throttled model-call entry so parallel subagents share one backpressure gate."""
        with self._api_sem:
            return self.backend.chat(messages, tools, timeout=timeout, allow_tools=allow_tools)

    def stop(self, reason: str = "cancelled_by_user") -> None:
        self.cancel_event.set()
        self.store.mark_stopped(self.run_id, reason)

    def prepare(self) -> None:
        """Freeze source snapshot and persist run + root Lead node synchronously."""
        if self._prepared:
            return
        self.source = FrozenSource.build(self.target_dir, self.run_dir / "snapshot")
        (self.run_dir / "snapshot_manifest.json").write_text(
            json.dumps({"source_digest": self.source.source_digest, "files": self.source.manifest}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        self.harness_fingerprint = harness_fingerprint(self.cfg, self._tool_overrides)
        self.store.create_run(
            self.run_id, self.goal, self.target_dir, str(self.source.snapshot_dir), self.source.source_digest,
            self.source.manifest, self.backend_name, self.model, asdict(self.cfg), self.lead_agent_id,
            harness=self.harness_fingerprint,
        )
        self.store.add_fact(
            self.run_id, self.lead_agent_id, "source_snapshot",
            f"源码冻结快照 · {len(self.source.manifest)} 个文件",
            f"源码已冻结并计算 SHA-256 清单；source_digest={self.source.source_digest[:16]}。后续所有引用按该快照逐字核验。",
            [], {"source_digest": self.source.source_digest, "file_count": len(self.source.manifest)},
        )
        self._prepared = True

    @classmethod
    def resume_run(
        cls, run_id: str, *, runs_root: str | Path, backend=None, model: str | None = None,
        api_key: str | None = None, base_url: str | None = None, sandbox_runner=None,
        config_overrides: dict | None = None,
    ) -> "AgentLoopRunner":
        """LH2: rebuild a runner from an existing run ledger without re-freezing source."""
        run_dir = Path(runs_root) / run_id
        store = GraphStore(run_dir / "graph.sqlite3")
        try:
            run = store.get_run(run_id)
        finally:
            store.close()
        if run is None:
            raise ValueError(f"run not found: {run_id}")
        cfg = dict(run.get("config") or {})
        cfg.update(dict(config_overrides or {}))
        r = cls(
            run_id, run.get("goal") or "", run.get("target_dir") or "", run_dir,
            backend_name=run.get("backend") or "scripted", model=model or run.get("model"),
            config=cfg, backend=backend, api_key=api_key, base_url=base_url,
            sandbox_runner=sandbox_runner,
        )
        r.source = FrozenSource(Path(run["snapshot_dir"]), run["manifest"], run["source_digest"])
        r.harness_fingerprint = run.get("harness") or {}
        r._prepared = True
        return r

    def resume(self) -> dict:
        """Continue the Lead loop from the latest checkpoint; interrupted agents are marked."""
        interrupted = self.store.mark_interrupted_agents(self.run_id)
        events = self.store.events_since(self.run_id)
        cps = [
            e["payload"] for e in events
            if e["type"] == "agent.checkpoint" and e["payload"].get("agent_id") == self.lead_agent_id
        ]
        if not cps:
            raise ValueError("no lead checkpoint found for this run")
        cp = cps[-1]
        try:
            payload = json.loads(self._artifact_store.get_bytes(cp["artifact_sha"]).decode("utf-8"))
        except Exception as exc:
            raise ValueError(f"checkpoint artifact unreadable: {exc}") from exc
        if isinstance(payload.get("tool_nonce"), str):
            self._tool_nonce = payload["tool_nonce"]
        return self.run(resume_payload={
            "messages": payload.get("messages") or [],
            "step_no": int(payload.get("step_no") or cp.get("step_no") or 0),
            "interrupted": interrupted,
        })

    def run(self, resume_payload: dict | None = None) -> dict:
        from .report import build_report

        self.prepare()
        try:
            if resume_payload:
                root_result = self._run_agent_loop(
                    agent_id=self.lead_agent_id, role="lead", mission=self.goal,
                    depth=0, parent_id=None, context_fact_ids=[], is_root=True,
                    initial_messages=resume_payload.get("messages") or [],
                    start_step=int(resume_payload.get("step_no") or 0) + 1,
                )
            else:
                root_result = self._run_agent_loop(
                    agent_id=self.lead_agent_id, role="lead", mission=self.goal,
                    depth=0, parent_id=None, context_fact_ids=[], is_root=True,
                )
            self._drain_background()
            time.sleep(0.05)  # allow parallel child threads to finish teardown writes

            cancelled = self.cancel_event.is_set()
            rstate = root_result.get("state")
            if cancelled:
                status, reason = "stopped", "cancelled_by_user"
            elif rstate == "timeout":
                status, reason = "incomplete", "wall_clock_deadline_exceeded"
            elif rstate == "failed":
                status, reason = "incomplete", root_result.get("error") or "lead_loop_failed"
            elif rstate == "budget_exhausted":
                status, reason = "incomplete", root_result.get("error") or "budget_exhausted"
            elif rstate == "stalled":
                status, reason = "incomplete", "stalled"
            elif self._residual_risk or self._has_open_residuals():
                status, reason = "completed_with_residuals", ("lead_declared_residual_risk" if self._residual_risk else "unverified_or_unresolved_items_remain")
            else:
                status, reason = "completed", None

            if self.cfg.require_convergence and status in ("completed", "completed_with_residuals"):
                lead_node = self.store.get_node(self.run_id, self.lead_agent_id) or {}
                stale = int((lead_node.get("telemetry") or {}).get("stagnant_steps_peak") or 0)
                conv = self._convergence_status(stale)
                if not conv["converged"]:
                    status, reason = "incomplete", "convergence_not_met"
            report_summary = redact_text(self._finish_summary or root_result.get("summary") or "", self._redact_secrets)
            self._derive_run_memories(status, report_summary)
            self.store.add_fact(
                self.run_id, self.lead_agent_id, "summary",
                f"审计报告摘要 · {status}", report_summary, [],
                {"run_status": status, "stop_reason": reason or ""},
            )
            report = build_report(self.store, self.run_id, status, reason, report_summary)
            self.store.finish_run(self.run_id, status, reason, report)
            (self.run_dir / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
            (self.run_dir / "report.md").write_text(report["markdown"], encoding="utf-8")
            return report
        finally:
            self.close_memory()
            self.store.close()

    def _all_facts(self) -> list[dict]:
        return self.store.list_nodes(self.run_id, "fact")

    def _candidate_st(self, candidate: dict, all_facts: list[dict] | None = None) -> str:
        facts = all_facts if all_facts is not None else self._all_facts()
        return evaluate_candidate(candidate, facts, self.cfg.require_record_review)

    def _has_open_residuals(self) -> bool:
        facts = self._all_facts()
        for f in facts:
            if f.get("fact_type") == "candidate":
                st = evaluate_candidate(f, facts, self.cfg.require_record_review)
                if st in ("unverified", "pending_record", "needs_validation", "needs_tiebreak"):
                    return True
        return bool(open_plan_items(facts) or open_questions(facts))

    # ---------------------------------------------------------- agent loop

    def _run_agent_loop(
        self, agent_id: str, role: str, mission: str, depth: int,
        parent_id: str | None, context_fact_ids: list[str], is_root: bool,
        initial_messages: list[dict] | None = None, start_step: int = 1,
    ) -> dict:
        default_steps = self.cfg.max_steps_lead if is_root else (min(self.cfg.max_steps_subagent, self.cfg.max_steps_critic) if role == "critic" else self.cfg.max_steps_subagent)
        try:
            override_steps = int((self.cfg.max_steps_by_role or {}).get(role) or 0)
        except (TypeError, ValueError):
            override_steps = 0
        max_steps = override_steps if override_steps > 0 else default_steps
        agent_deadline = self._run_deadline if is_root else min(self._run_deadline, time.monotonic() + self.cfg.agent_timeout_seconds)
        tools = apply_tool_overrides(
            build_tool_schemas(role, depth, is_root, self.cfg.max_depth, self.cfg.allow_nested_spawn),
            self._tool_overrides,
        )
        role_desc = ROLE_DESCRIPTIONS.get(role, ROLE_DESCRIPTIONS["hunter"])
        sys_prompt = SYSTEM_BASE.format(role_name=role, role=role, role_desc=role_desc)
        sys_prompt += "\n" + nonce_instruction(self._tool_nonce)

        ctx_nodes = []
        all_facts_for_ctx = self._all_facts()
        latest_verdict_by_target: dict[str, dict] = {}
        for vf in sorted(all_facts_for_ctx, key=lambda n: (n.get("seq") or 0, n.get("id") or "")):
            if vf.get("fact_type") == "verdict":
                tid = (vf.get("meta") or {}).get("target_fact_id")
                if tid:
                    latest_verdict_by_target[str(tid)] = vf
        for fid in (context_fact_ids or [])[:8]:
            n = self.store.get_node(self.run_id, fid)
            if n and n["kind"] == "fact":
                v = latest_verdict_by_target.get(n["id"]) if n["fact_type"] == "candidate" else None
                ctx_nodes.append({
                    "id": n["id"], "fact_type": n["fact_type"], "title": n["title"],
                    "detail": n["detail"], "citations": n["citations"], "meta": n["meta"],
                    "verdict_summary": (
                        f"{((v.get('meta') or {}).get('gate') or 'candidate_review')}:{((v.get('meta') or {}).get('decision') or '')}"
                        if v else ""
                    ),
                })
        pack_budget = int(self.cfg.context_pack_token_budget or 0) or None
        ctx_pack, ctx_pack_stats = build_context_pack(ctx_nodes, role=role, token_budget=pack_budget)
        if ctx_pack:
            self.store.record_agent_telemetry(
                self.run_id, agent_id,
                context_pack_items=ctx_pack_stats["items_out"],
                context_pack_tokens=ctx_pack_stats["tokens"],
                context_pack_truncated=1 if (ctx_pack_stats["claim_truncated"] or ctx_pack_stats["citation_code_stripped"] or ctx_pack_stats["dropped_items"]) else 0,
            )
        memory_hits = self._recall_memories(limit=5, token_budget=1500)
        if memory_hits:
            try:
                self.store.record_memory_recalled(self.run_id, agent_id, [h["id"] for h in memory_hits], detail=f"count={len(memory_hits)}")
            except Exception:
                pass

        if initial_messages:
            messages: list[dict] = [dict(m) for m in initial_messages]
        else:
            messages = build_agent_messages(
                role=role, mission=mission, sys_prompt=sys_prompt,
                ctx_pack=ctx_pack or None, memory_hits=memory_hits or None,
                is_root=is_root, backend_name=self.backend_name, playbook=LEAD_PLAYBOOK,
                depth=depth, max_depth=self.cfg.max_depth, can_nested_spawn=self.cfg.allow_nested_spawn,
            )
        produced_fact_ids: list[str] = []
        local_tokens = 0
        final_summary = ""
        api_retries = 0
        text_nudges = 0
        terminal_state = "completed"
        terminal_error: str | None = None
        repeat_guard_exempt = {
            "finish", "finish_subagent", "spawn_subagent", "spawn_subagents",
            "spawn_reviewers", "verify_runtime", "report_fact",
        }
        call_seen_steps: dict[str, set[int]] = {}
        phase = "init"

        def _advance(event: str, detail: str = "") -> str:
            nonlocal phase
            nxt = phase_advance(phase, event)
            if nxt != phase:
                phase = nxt
                self.store.record_phase(self.run_id, agent_id, phase, event, detail)
            return phase

        finalize_notice = [""]

        def _enter_finalize_window(step_no: int, seconds_left: float) -> str:
            msg = (
                f"仅剩 {max(0, int(seconds_left))} 秒：已进入收尾宽限窗口，禁止再 spawn 新子代理/复核员，"
                "请立即汇总已确认结论并调用 finish / finish_subagent（未决项写入 summary 或显式 residual_risk）。"
            )
            self.store.record_step(self.run_id, agent_id, step_no, "finalize_window", text=msg)
            # Never break assistant(tool_calls)->tool pairing: only append a user message
            # when the transcript is not waiting for tool replies; otherwise carry the
            # notice inside the next tool result payload.
            last = messages[-1] if messages else {}
            if last.get("role") == "user" or (last.get("role") == "assistant" and not last.get("tool_calls")):
                messages.append({"role": "user", "content": msg})
            else:
                finalize_notice[0] = msg
            return msg

        if initial_messages:
            phase = "model_call"
            self.store.record_step(self.run_id, agent_id, 0, "resumed", text=f"resume from step {start_step}")
        else:
            _advance("start")
        finalize_grace = self._effective_finalize_grace()
        finalize_warned = False
        finalize_window = False
        consecutive_transport = 0
        empty_nudges = 0
        stagnant_steps = 0
        last_progress = (len(self._all_facts()), len(self.store.coverage_files(self.run_id)[0]))
        convergence_announced = False

        for step_no in range(max(1, int(start_step)), max_steps + 1):
            remaining = agent_deadline - time.monotonic()
            if self.cancel_event.is_set():
                _advance("cancel")
                self.store.finish_agent(self.run_id, agent_id, "cancelled", summary="用户停止运行", error="cancelled")
                return {"ok": False, "agent_id": agent_id, "state": "cancelled", "summary": "已取消", "fact_ids": produced_fact_ids}
            if remaining <= 0 or self._remaining_run_time() <= 0:
                _advance("timeout")
                summary = f"达到墙钟截止时间，已记录 {len(produced_fact_ids)} 条已验证事实。"
                self.store.finish_agent(self.run_id, agent_id, "timeout", summary=summary, error="deadline_exceeded")
                return {"ok": False, "agent_id": agent_id, "state": "timeout", "summary": summary, "fact_ids": produced_fact_ids}
            if self.tokens.exhausted() or (self.cfg.max_tokens_per_agent > 0 and local_tokens >= self.cfg.max_tokens_per_agent):
                _advance("budget")
                summary = f"token 预算触顶强制收口；已记录 {len(produced_fact_ids)} 条已验证事实。"
                self.store.finish_agent(self.run_id, agent_id, "budget_exhausted", summary=summary, error="token_budget_reached")
                return {
                    "ok": False, "agent_id": agent_id, "state": "budget_exhausted",
                    "error": "token_budget_reached", "summary": summary, "fact_ids": produced_fact_ids,
                }
            # LH1: per-role token quota hard cap (when max_tokens_total > 0).
            role_limit = self._role_token_limit(role)
            if role_limit > 0 and self._role_tokens_used(role) >= role_limit:
                _advance("budget")
                summary = f"角色 {role} 的 token 配额已用完（{role_limit}）；已记录 {len(produced_fact_ids)} 条已验证事实。"
                self.store.finish_agent(self.run_id, agent_id, "budget_exhausted", summary=summary, error="role_token_quota_exhausted")
                return {
                    "ok": False, "agent_id": agent_id, "state": "budget_exhausted",
                    "error": "role_token_quota_exhausted", "summary": summary, "fact_ids": produced_fact_ids,
                }
            # LH4: track no-progress steps (new facts / newly read files reset the counter).
            cur_progress = (len(self._all_facts()), len(self.store.coverage_files(self.run_id)[0]))
            if step_no > 1:
                if cur_progress == last_progress:
                    stagnant_steps += 1
                else:
                    stagnant_steps = 0
            last_progress = cur_progress
            self.store.record_agent_telemetry(self.run_id, agent_id, stagnant_steps_peak=stagnant_steps)
            conv_state = None
            if is_root:
                conv_state = self._convergence_status(stagnant_steps)
                if conv_state["converged"] and not convergence_announced:
                    convergence_announced = True
                    self.store.record_step(self.run_id, agent_id, step_no, "convergence_ready",
                                           text=json.dumps(conv_state, ensure_ascii=False))
            # LH5: finalize grace window — warn once, then block new spawns.
            if finalize_grace > 0 and remaining <= finalize_grace and not finalize_warned:
                finalize_warned = True
                finalize_window = True
                _enter_finalize_window(step_no, remaining)

            # CC1: deterministic working-context trimming before every model call.
            ctx_budget = int(self.cfg.agent_context_token_budget or 0)
            if ctx_budget > 0 and estimate_tokens(messages) > ctx_budget:
                _advance("compact")
                messages, ctx_stats = trim_messages_for_budget(
                    messages, ctx_budget,
                    spill=lambda raw: self._artifact_store.put_bytes(raw),
                    keep_recent_tool_turns=int(self.cfg.context_keep_recent_tool_turns),
                )
                _advance("resume")
                self.store.record_step(self.run_id, agent_id, step_no, "context_compacted",
                                       text=json.dumps(ctx_stats, ensure_ascii=False))
                # CC6 compression telemetry
                self.store.record_agent_telemetry(
                    self.run_id, agent_id,
                    context_budget_hits=1,
                    archived_tool_results=int(ctx_stats.get("archived_tool_results") or 0),
                    compactions=1,
                )
            prompt_est = estimate_tokens(messages) + estimate_tokens([{"role": "system", "content": json.dumps(tools, ensure_ascii=False, default=str)}])

            call_timeout = min(self.cfg.per_api_call_timeout, remaining)
            try:
                reply = self._chat(messages, tools, timeout=call_timeout, allow_tools=True)
                api_retries = 0
                consecutive_transport = 0
            except BackendError as exc:
                self.store.record_step(self.run_id, agent_id, step_no, "api_error", text=str(exc))
                if exc.kind == "transport":
                    consecutive_transport += 1
                max_retries = max(0, int(self.cfg.api_max_retries or 0))
                breaker = max(1, int(self.cfg.transport_breaker_failures or 3))
                if exc.kind == "transport" and consecutive_transport >= breaker:
                    err = f"transport_circuit_open: {consecutive_transport} consecutive transport failures: {exc}"
                    _advance("error", err)
                    self.store.finish_agent(self.run_id, agent_id, "failed", summary="", error=err)
                    return {"ok": False, "agent_id": agent_id, "state": "failed", "error": err, "summary": "", "fact_ids": produced_fact_ids}
                if exc.kind in ("rate_limited", "transport", "server", "timeout") and api_retries < max_retries and agent_deadline - time.monotonic() > 2:
                    api_retries += 1
                    ra = getattr(exc, "retry_after", None)
                    if ra is not None and float(ra) > 0:
                        delay = min(30.0, float(ra))
                    else:
                        delay = min(8.0, 0.5 * (1.5 ** (api_retries - 1)))
                    sleep_for = max(0.0, min(delay, agent_deadline - time.monotonic() - 0.5))
                    self.store.record_step(self.run_id, agent_id, step_no, "api_retry",
                                           text=json.dumps({"attempt": api_retries, "kind": exc.kind, "delay": round(sleep_for, 3), "retry_after": ra}))
                    time.sleep(sleep_for)
                    continue
                err = f"{exc.kind}: {exc}"
                _advance("error", err)
                self.store.finish_agent(self.run_id, agent_id, "failed", summary="", error=err)
                return {"ok": False, "agent_id": agent_id, "state": "failed", "error": err, "summary": "", "fact_ids": produced_fact_ids}
            except Exception as exc:  # custom backends in tests
                err = f"backend_exception: {type(exc).__name__}: {exc}"
                _advance("error", err)
                self.store.finish_agent(self.run_id, agent_id, "failed", error=err)
                return {"ok": False, "agent_id": agent_id, "state": "failed", "error": err, "summary": "", "fact_ids": produced_fact_ids}

            usage = reply.get("usage") or {}
            local_tokens += int(usage.get("total") or 0)
            self.tokens.add(usage)
            self._add_role_tokens(role, int(usage.get("total") or 0))
            finish_reason = str(reply.get("finish_reason") or "")
            raw_calls = reply.get("tool_calls") or []
            seen_call_ids: set[str] = set()
            calls = []
            dropped_dups = 0
            for rc in raw_calls:
                rid = str(rc.get("id") or "")
                if rid and rid in seen_call_ids:
                    dropped_dups += 1
                    continue
                if rid:
                    seen_call_ids.add(rid)
                calls.append(rc)
            if dropped_dups:
                self.store.record_step(self.run_id, agent_id, step_no, "duplicate_tool_call_ids",
                                       text=f"dropped {dropped_dups} duplicate tool_call id(s)")
            self.store.update_agent_progress(self.run_id, agent_id, usage=usage, step_delta=1, tool_delta=len(calls))
            self.store.record_agent_telemetry(
                self.run_id, agent_id, model_calls=1,
                context_tokens_peak=prompt_est,
                cached_prompt_tokens=int(usage.get("cached") or 0),
            )

            asst_msg: dict = {
                "role": "assistant",
                "content": reply.get("content") or "",
            }
            if calls:
                asst_msg["tool_calls"] = [
                    {
                        "id": c["id"], "type": "function",
                        "function": {"name": c["name"], "arguments": json.dumps(c["arguments"], ensure_ascii=False, separators=(",", ":"))},
                    }
                    for c in calls
                ]
            messages.append(asst_msg)

            if not calls:
                # Natural text termination: route through finish policy.
                content = reply.get("content") or ""
                if not content.strip():
                    # LP8: empty content with no tool calls is never silently treated as completion.
                    empty_nudges += 1
                    if empty_nudges < 2:
                        self.store.record_step(self.run_id, agent_id, step_no, "empty_response_nudge", text="")
                        messages.append({
                            "role": "user",
                            "content": "上一轮响应为空（既无文本也无工具调用），不得视为完成。请继续：调用工具推进任务，或调用 finish/finish_subagent 给出结论。",
                        })
                        continue
                    _advance("stall")
                    terminal_state = "stalled"
                    terminal_error = "empty_response"
                    final_summary = f"连续 {empty_nudges} 轮空响应（无文本也无工具调用），停止循环。"
                    break
                empty_nudges = 0
                if is_root:
                    _advance("finish")
                    fin_res = self._exec_finish(agent_id, content, residual_risk=False)
                    if not fin_res.get("accepted"):
                        _advance("refused")
                        self.store.record_step(self.run_id, agent_id, step_no, "assistant_text_refused", text=content)
                        messages.append({"role": "user", "content": f"不能直接结束：{fin_res.get('detail')}"})
                        continue
                    _advance("accepted")
                    final_summary = content
                    break
                if text_nudges < 1 and role in ("hunter", "verifier", "record_verifier"):
                    import re as _re
                    intent_hint = bool(_re.search(r"(now (issuing|submitting|reading|checking|reporting)|going to|i will |let me |接下来|下一步|即将|马上|现在(提交|读取|签发|核对))", content, _re.I))
                    if not produced_fact_ids or intent_hint:
                        text_nudges += 1
                        nudge = (
                            "你这一轮只输出了文字、没有调用任何工具，但使命尚未通过 finish_subagent 正式收口（图上你的 Fact 记录不足或你的文字显示还打算继续执行）。"
                            "请立即实际发起工具调用：未落库的候选/裁决现在就用 report_fact 提交（可多条并行），已提交完就调用 finish_subagent(summary=...)。禁止再次只回复文字预告。"
                        )
                        self.store.record_step(self.run_id, agent_id, step_no, "assistant_text_nudge", text=content)
                        messages.append({"role": "user", "content": nudge})
                        continue
                _advance("finish")
                _advance("subagent_done")
                final_summary = content.strip() or f"{role} 返回文本结论（未调用 finish_subagent）。"
                self.store.record_step(self.run_id, agent_id, step_no, "assistant_text", text=content)
                break

            _advance("model_ok")
            remaining_now = agent_deadline - time.monotonic()
            if finalize_grace > 0 and remaining_now <= finalize_grace and not finalize_warned:
                finalize_warned = True
                finalize_window = True
                _enter_finalize_window(step_no, remaining_now)
            step_results = []
            raw_results = []
            turn_state: dict = {}
            pre_results: list[dict | None] = []
            for tc in calls:
                name = tc["name"]
                args = tc["arguments"]
                pre: dict | None = None
                if self.cancel_event.is_set():
                    pre = {"ok": False, "error": "cancelled"}
                elif finish_reason == "length" and isinstance(args, dict) and "__invalid_json__" in args:
                    # LP8: output truncated by max length -> never execute half-parsed arguments.
                    pre = {
                        "ok": False, "error": "output_truncated", "retryable": True,
                        "detail": f"模型输出因 finish_reason=length 被截断，工具 {name} 的参数 JSON 不完整，未执行。",
                        "hint": "缩短参数（减少 citations 条数/文字长度）后重试同一工具；不要重复提交半截 JSON。",
                    }
                elif name not in repeat_guard_exempt:
                    sig = name + ":" + json.dumps(args if isinstance(args, dict) else {}, ensure_ascii=False, sort_keys=True, default=str)
                    seen_steps = call_seen_steps.setdefault(sig, set())
                    if len(seen_steps) >= 2:
                        # LP2: the exact same tool invocation already ran in two earlier steps.
                        pre = {
                            "ok": False, "error": "repeated_tool_call", "retryable": False,
                            "detail": f"相同工具调用（{name}）已在 {len(seen_steps)} 个先前回合执行过且无新信息，本回合被拒绝。",
                            "hint": "改用不同参数/工具，读取已有结果继续，或用 report_fact / finish_subagent 收尾。",
                        }
                    else:
                        seen_steps.add(step_no)
                pre_results.append(pre)
            if self.hooks is not None:
                for idx, tc in enumerate(calls):
                    if pre_results[idx] is not None:
                        continue
                    hctx = {"agent_id": agent_id, "role": role, "tool": tc["name"],
                            "arguments": tc["arguments"], "is_root": is_root, "step_no": step_no}
                    denial = self.hooks.before_tool(hctx)
                    if denial:
                        pre_results[idx] = {
                            "ok": False, "error": "hook_denied", "retryable": False,
                            "detail": denial, "hint": "PreToolUse hook denied this call; adjust plan or use another tool.",
                        }
                        try:
                            self.store.record_step(self.run_id, agent_id, step_no, "hook_denied",
                                                   text=f"{tc['name']}: {denial}")
                        except Exception:
                            pass
            # LP3: batches of read-only tools run concurrently (<=4) and refill in original order;
            # side-effect tools and mixed batches stay strictly sequential.
            if (
                len(calls) >= 2 and not self.cancel_event.is_set()
                and all(p is None for p in pre_results)
                and all(tc["name"] in PARALLEL_READ_ONLY_TOOLS for tc in calls)
            ):
                workers = min(4, len(calls))
                with ThreadPoolExecutor(max_workers=workers, thread_name_prefix=f"tool-{agent_id[-4:]}") as ex:
                    futs = [
                        ex.submit(
                            self._exec_tool, agent_id, role, depth, is_root,
                            tc["name"], tc["arguments"], produced_fact_ids,
                            turn_state, finalize_window,
                        )
                        for tc in calls
                    ]
                    exec_results = [f.result() for f in futs]
            else:
                exec_results = []
                for tc, pre in zip(calls, pre_results):
                    if pre is not None:
                        exec_results.append(pre)
                    else:
                        exec_results.append(self._exec_tool(
                            agent_id, role, depth, is_root, tc["name"], tc["arguments"],
                            produced_fact_ids, turn_state=turn_state, finalize_window=finalize_window,
                        ))
            for tc, result in zip(calls, exec_results):
                name = tc["name"]
                if self.hooks is not None:
                    try:
                        self.hooks.after_tool(
                            {"agent_id": agent_id, "role": role, "tool": name,
                             "arguments": tc["arguments"], "is_root": is_root, "step_no": step_no},
                            result if isinstance(result, dict) else {"value": result},
                        )
                    except Exception:
                        pass
                raw_results.append(result if isinstance(result, dict) else {"value": result})
                wire_result = {k: v for k, v in raw_results[-1].items() if not k.startswith("_")}
                if is_root and name in ("query_graph", "query_subgraph", "get_fact", "spawn_subagent", "spawn_subagents", "spawn_reviewers", "coverage_status"):
                    wire_result.setdefault("open_review_obligations", obligations_brief(self._all_facts(), self.cfg.require_record_review))
                # LH4: convergence hint for the Lead on every tool result.
                if is_root and conv_state is not None:
                    wire_result["convergence"] = conv_state
                # LH1/LH5: periodic budget + finalize-window hints on every tool result.
                rl = self._role_token_limit(role)
                wire_result["budget_remaining"] = {
                    "steps_left": max(0, max_steps - step_no + 1),
                    "role": role,
                    "role_tokens_left": (max(0, rl - self._role_tokens_used(role)) if rl > 0 else None),
                    "run_tokens_left": (max(0, self.tokens.limit - self.tokens.used) if self.tokens.limit > 0 else None),
                    "finalize_window": finalize_window,
                }
                if finalize_notice[0]:
                    wire_result["finalize_notice"] = finalize_notice[0]
                wire_json = json.dumps(wire_result, ensure_ascii=False, default=str, separators=(",", ":"))
                step_results.append({"name": name, "content": wire_json})
                # Model-facing tool output goes through capture-once (single
                # truncation point + artifact spill) and the nonce-tagged
                # untrusted-data frame. Recorded step output stays unwrapped
                # for the process view; neither path can alter graph facts.
                captured = capture_once(
                    wire_json, max_chars=self.cfg.max_tool_result_chars,
                    artifact_store=self._artifact_store,
                )
                messages.append({
                    "role": "tool", "tool_call_id": tc["id"], "name": name,
                    "content": wrap_untrusted_output(captured.text, self._tool_nonce),
                })
            self.store.record_step(self.run_id, agent_id, step_no, "tool_turn", text=reply.get("content") or "", tool_calls=calls, results=step_results)
            # LH2: durable per-step checkpoint (messages + nonce + step) as a content-addressed artifact.
            try:
                cp_sha = self._artifact_store.put_json({
                    "tool_nonce": self._tool_nonce, "step_no": step_no, "phase": "tool_exec",
                    "messages": messages,
                })
                self.store.record_checkpoint(self.run_id, agent_id, step_no, cp_sha, phase="tool_exec")
            except Exception:
                pass

            finish_accepted = any(
                tc["name"] == "finish" and r.get("accepted")
                for tc, r in zip(calls, raw_results)
            )
            if finish_accepted:
                _advance("finish_accepted")
                final_summary = self._finish_summary
                break
            sub_done = next(
                (r for tc, r in zip(calls, raw_results) if tc["name"] == "finish_subagent" and r.get("_stop_subagent")),
                None,
            )
            if sub_done is not None:
                _advance("subagent_done")
                final_summary = sub_done.get("summary") or ""
                break
            _advance("tool_ok")

        else:
            # Step budget exhausted: one forced no-tools conclusion attempt.
            _advance("budget")
            forced_text = ""
            remaining = agent_deadline - time.monotonic()
            if remaining > 0 and not self.cancel_event.is_set():
                try:
                    messages.append({"role": "user", "content": "工具步数已达上限，禁止再调用工具，请立即用一段简洁文字总结当前结论与已提交的 fact_ids。"})
                    reply = self._chat(messages, tools, timeout=min(self.cfg.per_api_call_timeout, remaining), allow_tools=False)
                    self.tokens.add(reply.get("usage") or {})
                    forced_text = reply.get("content") or ""
                except Exception:
                    forced_text = ""
            final_summary = forced_text or f"达到步数上限（{max_steps}），已提交 {len(produced_fact_ids)} 条通过门禁验证的事实。"
            terminal_state = "budget_exhausted"
            terminal_error = "step_budget_exhausted"

        final_state = terminal_state
        summary_out = (self._finish_summary or final_summary) if is_root else (final_summary or f"{role} 完成使命。")
        self.store.finish_agent(self.run_id, agent_id, final_state, summary=summary_out, error=terminal_error)
        # Refresh fact_ids discovered for this agent from graph.
        all_agent_facts = [
            n["id"] for n in self.store.list_nodes(self.run_id, "fact")
            if n.get("author_agent_id") == agent_id
        ]
        merged_ids = list(dict.fromkeys(produced_fact_ids + all_agent_facts))
        suggestions: list[str] = []
        for m in messages[::-1]:
            if m.get("role") == "assistant":
                # look at last finish_subagent args from tool_calls
                for tc in m.get("tool_calls") or []:
                    fn = tc.get("function") or {}
                    if fn.get("name") == "finish_subagent":
                        try:
                            suggestions = json.loads(fn.get("arguments") or "{}").get("suggested_followups") or []
                        except json.JSONDecodeError:
                            suggestions = []
                if suggestions:
                    break
        result = {
            "ok": final_state == "completed", "agent_id": agent_id, "role": role, "state": final_state,
            "summary": summary_out[:3000], "fact_ids": merged_ids, "suggested_followups": suggestions[:5],
        }
        if terminal_error:
            result["error"] = terminal_error
        return result

    # ---------------------------------------------------------- tool router

    def _exec_tool(
        self, agent_id: str, role: str, depth: int, is_root: bool,
        name: str, args: dict, produced_fact_ids: list[str], turn_state: dict | None = None,
        finalize_window: bool = False,
    ) -> dict:
        args = args if isinstance(args, dict) else {}
        try:
            if name == "update_plan":
                if not is_root:
                    return {"ok": False, "error": "role_forbidden", "detail": "只有 Lead 可以更新审计计划账本。", "retryable": False, "hint": "请直接 report_fact 提交证据，计划由 Lead 维护。"}
                return self._tool_update_plan(args)
            if name == "update_question":
                if not is_root:
                    return {"ok": False, "error": "role_forbidden", "detail": "只有 Lead 可以更新未决问题账本。", "retryable": False, "hint": "请在结论中说明未决问题，由 Lead 记录。"}
                return self._tool_update_question(args)
            if name == "query_memory":
                if role not in ("lead", "critic", "verifier"):
                    return {
                        "ok": False, "error": "role_forbidden", "retryable": False,
                        "detail": f"角色 {role} 不可查询长期记忆（仅 lead/critic/verifier）。",
                        "hint": "直接回源码取证或让 Lead 查询；不要重试本工具。",
                    }
                query_text = str(args.get("query") or "")[:200]
                kind = str(args.get("kind") or "").strip() or None
                try:
                    lim = max(1, min(5, int(args.get("limit") or 5)))
                except (TypeError, ValueError):
                    lim = 5
                target_digest = self.source.source_digest if self.source is not None else ""
                hits = self.memory_store().query(
                    query_text, target_digest=target_digest,
                    kinds=[kind] if kind else None, limit=lim,
                )
                items = [{
                    "id": h["id"], "kind": h.get("kind"), "scope": h.get("scope"),
                    "text": str(h.get("text") or "")[:1200], "confidence": h.get("confidence"),
                    "provenance": "NOT_EVIDENCE", "verify_independently": True,
                } for h in hits]
                return {
                    "ok": True, "count": len(items), "memories": items,
                    "note": "记忆条目为 NOT_EVIDENCE：只能作为线索，不能替代逐字源码引用、verdict 或 runtime_verification。",
                }
            if name == "retire_memory":
                if not is_root:
                    return {"ok": False, "error": "role_forbidden", "detail": "只有 Lead 可以 retire memory。", "retryable": False}
                mid = str(args.get("memory_id") or "").strip()
                if not mid:
                    return {"ok": False, "error": "invalid_memory_id", "detail": "memory_id 必填", "retryable": False}
                row = self.memory_store().retire(mid, reason=str(args.get("reason") or "")[:200], actor="lead")
                if row is None:
                    return {"ok": False, "error": "memory_not_found", "detail": mid, "retryable": False}
                return {"ok": True, "memory_id": mid, "status": row.get("status")}
            if name == "wait_subagents":
                if not is_root or role != "lead":
                    self._record_injection(agent_id, role, name, "role_forbidden", "non-lead wait_subagents attempt")
                    return {"ok": False, "error": "role_forbidden", "retryable": False,
                            "detail": "只有 Lead 可以调用 wait_subagents。", "hint": "子代理请直接完成自己的使命。"}
                return self._wait_subagents(args)
            if name == "list_files":
                files = self.source.list_files(str(args.get("pattern") or "*"))
                try:
                    offset = max(0, int(args.get("cursor") or 0))
                except (TypeError, ValueError):
                    offset = 0
                page = files[offset: offset + 400]
                out = {"ok": True, "count": len(files), "returned": len(page), "files": page}
                if offset + len(page) < len(files):
                    out["next_cursor"] = offset + len(page)
                return out
            if name == "read_artifact":
                return self._tool_read_artifact(args)
            if name == "read_code_slice":
                is_live_llm = self.backend_name != "scripted"
                max_lines = max(10, int(self.cfg.max_slice_lines or 100)) if is_live_llm else 200
                if is_live_llm and turn_state is not None:
                    max_per_turn = max(1, int(self.cfg.max_slices_per_turn or 4))
                    with self._slice_turn_lock:
                        used = int(turn_state.get("slice_calls") or 0)
                        if used >= max_per_turn:
                            return {
                                "ok": False, "error": "read_batch_too_large",
                                "detail": f"单轮最多执行 {max_per_turn} 个 read_code_slice 片段以保护上下文窗口。请下一轮按需继续（先用 grep_source 定位行号、每段读 20–60 行），并及时用 report_fact 提交已核实结论。",
                            }
                        turn_state["slice_calls"] = used + 1
                res = self.source.read_slice(args.get("file", ""), args.get("start_line", 1), args.get("end_line"), max_lines=max_lines)
                if res.get("ok"):
                    self.store.record_file_access(self.run_id, agent_id, [res["file"]], "read")
                    # CC5: mark repeats for the same agent without breaking verbatim citation needs.
                    rkey = (res["file"], res["start_line"], res["end_line"])
                    with self._read_slices_lock:
                        seen = self._read_slices.setdefault(agent_id, set())
                        if rkey in seen:
                            res["already_read_by_you"] = True
                            res["note"] = "该区间你此前已读过；可直接复用先前返回的 lines 作为逐字引用，无需再读。"
                        else:
                            seen.add(rkey)
                return res
            if name == "grep_source":
                try:
                    page_size = max(1, min(200, int(args.get("max_results") or 30)))
                except (TypeError, ValueError):
                    page_size = 30
                try:
                    offset = max(0, int(args.get("cursor") or 0))
                except (TypeError, ValueError):
                    offset = 0
                res = self.source.grep(str(args.get("pattern") or ""), args.get("file_glob"), offset + page_size + 1)
                if res.get("ok"):
                    all_hits = res.get("hits") or []
                    page = all_hits[offset: offset + page_size]
                    has_more = len(all_hits) > offset + page_size
                    res["hits"] = page
                    res["returned"] = len(page)
                    res["truncated"] = bool(res.get("truncated") or has_more)
                    if has_more:
                        res["next_cursor"] = offset + page_size
                    hit_files = sorted({h["file"] for h in page})
                    self.store.record_file_access(self.run_id, agent_id, hit_files, "grep")
                return res
            if name == "coverage_status":
                return self._tool_coverage_status()
            if name == "query_graph":
                return self._tool_query_graph(args)
            if name == "query_subgraph":
                return self._tool_query_subgraph(args)
            if name == "get_fact":
                return self._tool_get_fact(str(args.get("fact_id") or ""))
            if name == "report_fact":
                if is_root:
                    return {"ok": False, "error": "role_forbidden", "detail": "Lead 负责编排分工，请通过 spawn_subagent 让子代理提交事实。"}
                return self._tool_report_fact(agent_id, role, args, produced_fact_ids)
            if name in ("spawn_subagent", "spawn_subagents"):
                return self._tool_spawn(agent_id, role, depth, is_root, name, args, finalize_window=finalize_window)
            if name == "spawn_reviewers":
                if not is_root or role != "lead":
                    self._record_injection(agent_id, role, name, "role_forbidden", "non-lead spawn_reviewers attempt")
                    return {"ok": False, "error": "role_forbidden", "retryable": False,
                            "detail": "只有 Lead 可以调用 spawn_reviewers 派发复核门。", "hint": "不要重试；继续你的使命或由父代理派发。"}
                return self._tool_spawn_reviewers(agent_id, role, depth, is_root, args, finalize_window=finalize_window)
            if name == "verify_runtime":
                if role != "reproducer":
                    self._record_injection(agent_id, role, name, "role_forbidden", "non-reproducer verify_runtime attempt")
                return self._tool_verify_runtime(agent_id, role, args, produced_fact_ids)
            if name == "finish":
                if not is_root or role != "lead":
                    self._record_injection(agent_id, role, name, "role_forbidden", "non-lead finish attempt")
                    return {"ok": False, "error": "role_forbidden", "retryable": False,
                            "detail": "只有 Lead 可以调用 finish 结束整次运行。",
                            "hint": "子代理请改用 finish_subagent；不要重复调用 finish。"}
                return self._exec_finish(agent_id, str(args.get("summary") or ""), bool(args.get("residual_risk", False)))
            if name == "finish_subagent":
                summary = str(args.get("summary") or "")[:3000]
                return {
                    "ok": True, "_stop_subagent": True, "summary": summary,
                    "fact_ids": list(produced_fact_ids),
                    "suggested_followups": [str(s)[:300] for s in (args.get("suggested_followups") or [])[:5]],
                }
            return {
                "ok": False, "error": "unknown_tool", "detail": name, "retryable": False,
                "hint": "未知工具名；请使用当前角色可用的工具（不要重复调用不存在的工具名）。",
            }
        except SourceAccessError as exc:
            return {
                "ok": False, "error": "source_access_error", "detail": str(exc), "retryable": True,
                "hint": "检查文件是否在冻結快照内（用 list_files / grep_source 确认相对路径与行号）。",
            }
        except Exception as exc:
            return {
                "ok": False, "error": "tool_exception", "detail": f"{type(exc).__name__}: {exc}",
                "retryable": False, "hint": "工具内部错误；修正参数一次，若仍失败请改用其他工具或收尾。",
            }

    # ------------------------------------------------------------ tool impls

    def _tool_coverage_status(self) -> dict:
        read_files, touched_files = self.store.coverage_files(self.run_id)
        code_files = sorted(
            rel for rel in self.source.manifest if Path(rel).suffix.lower() in CODE_EXTS
        )
        unread = [f for f in code_files if f not in read_files]
        grep_only = sorted(f for f in touched_files - read_files if f in code_files)
        return {
            "ok": True, "code_files": code_files, "read_files": sorted(read_files & set(code_files)),
            "unread_code_files": unread, "grep_only_files": grep_only,
            "total_code_count": len(code_files), "read_count": len(code_files) - len(unread),
            "note": "read_files 仅统计实际执行过 read_code_slice 的文件，不信任模型自述。",
        }

    def _tool_query_graph(self, args: dict) -> dict:
        ft = args.get("fact_type")
        only_unverified = bool(args.get("only_unverified"))
        needs_record_review = bool(args.get("needs_record_review"))
        all_facts = self._all_facts()
        facts = []
        for n in all_facts:
            if ft and n.get("fact_type") != ft:
                continue
            item = {
                "fact_id": n["id"], "fact_type": n["fact_type"], "title": n["title"],
                "author_role": n.get("author_role"), "author_agent_id": n.get("author_agent_id"),
            }
            if n["fact_type"] == "candidate":
                st = evaluate_candidate(n, all_facts, self.cfg.require_record_review)
                item["status"] = st
                item["severity"] = (n.get("meta") or {}).get("severity")
                item["cwe"] = (n.get("meta") or {}).get("cwe")
                if only_unverified and st != "unverified":
                    continue
                if needs_record_review and st != "pending_record":
                    continue
            facts.append(item)
        return {"ok": True, "count": len(facts), "facts": facts[-60:]}

    def _tool_query_subgraph(self, args: dict) -> dict:
        def _int_arg(key: str, default: int) -> int:
            try:
                return int(args.get(key) or default)
            except (TypeError, ValueError):
                return default

        out = self.store.subgraph(
            self.run_id,
            root_fact_ids=args.get("root_fact_ids") if isinstance(args.get("root_fact_ids"), list) else None,
            fact_type=str(args.get("fact_type")) if args.get("fact_type") else None,
            depth=_int_arg("depth", 1),
            edge_types=args.get("edge_types") if isinstance(args.get("edge_types"), list) else None,
            max_nodes=_int_arg("max_nodes", 40),
            require_record_review=self.cfg.require_record_review,
        )
        if args.get("include_detail"):
            for node in out.get("nodes") or []:
                full = self.store.get_node(self.run_id, node["fact_id"])
                if full is not None:
                    node["detail"] = str(full.get("detail") or "")[:1200]
                    node["citations"] = full.get("citations") or []
        if not out["seed_ids"] and not out["missing_fact_ids"]:
            out["hint"] = "提供 root_fact_ids（已知 fact_id 列表）或 fact_type 作为子图起点。"
        return out

    def _tool_read_artifact(self, args: dict) -> dict:
        sha = str(args.get("sha256") or "").strip()
        try:
            offset = max(0, int(args.get("offset") or 0))
        except (TypeError, ValueError):
            offset = 0
        try:
            limit = max(1, min(8000, int(args.get("limit") or 4000)))
        except (TypeError, ValueError):
            limit = 4000
        try:
            data = self._artifact_store.get_bytes(sha)
        except Exception as exc:
            return {
                "ok": False, "error": "artifact_unavailable", "detail": str(exc)[:300], "retryable": False,
                "hint": "sha256 必须是 64 位小写十六进制且存在于本 run 的 artifacts/；从 capture 提示中的 how_to_fetch 复制。",
            }
        text = data.decode("utf-8", errors="replace")
        chunk = text[offset: offset + limit]
        out = {
            "ok": True, "sha256": sha, "total_chars": len(text), "bytes": len(data),
            "offset": offset, "returned_chars": len(chunk), "text": chunk,
            "truncated": offset + len(chunk) < len(text),
        }
        if out["truncated"]:
            out["next_offset"] = offset + len(chunk)
        return out

    def _tool_get_fact(self, fact_id: str) -> dict:
        n = self.store.get_node(self.run_id, fact_id)
        if not n or n["kind"] != "fact":
            return {"ok": False, "error": "fact_not_found", "detail": fact_id}
        out = dict(n)
        out["fact_id"] = n["id"]
        verdicts = []
        for v in self._all_facts():
            if v.get("fact_type") == "verdict" and (v.get("meta") or {}).get("target_fact_id") == fact_id:
                gate = (v.get("meta") or {}).get("gate", "candidate_review")
                verdicts.append({"fact_id": v["id"], "gate": gate, "decision": v["meta"]["decision"], "title": v["title"], "detail": v["detail"]})
        out["verdicts"] = verdicts
        if n.get("fact_type") == "candidate":
            out["status"] = evaluate_candidate(n, self._all_facts(), self.cfg.require_record_review)
        return {"ok": True, "fact": out}

    def _tool_update_plan(self, args: dict) -> dict:
        raw_items = args.get("items")
        if not isinstance(raw_items, list) or not raw_items:
            return {"ok": False, "error": "invalid_plan", "detail": "items 必须是非空数组（每项含 id/text/status）。", "retryable": False}
        items = []
        seen_ids = set()
        for idx, it in enumerate(raw_items[:20]):
            if not isinstance(it, dict):
                return {"ok": False, "error": "invalid_plan_item", "detail": f"items[{idx}] 必须是对象", "retryable": False}
            iid = str(it.get("id") or f"p{idx + 1}").strip()[:40]
            text = str(it.get("text") or "").strip()[:300]
            status = str(it.get("status") or "open").strip()
            if not iid or not text or status not in ("open", "done", "dropped"):
                return {"ok": False, "error": "invalid_plan_item", "detail": f"items[{idx}] 需要非空 id/text 且 status∈open|done|dropped", "retryable": False}
            if iid in seen_ids:
                return {"ok": False, "error": "duplicate_plan_item_id", "detail": f"plan item id 重复: {iid}", "retryable": False}
            seen_ids.add(iid)
            ev = [str(x) for x in (it.get("evidence_fact_ids") or [])][:8] if isinstance(it.get("evidence_fact_ids"), list) else []
            items.append({"id": iid, "text": text, "status": status, "evidence_fact_ids": ev})
        open_count = sum(1 for it in items if it["status"] == "open")
        detail = json.dumps(items, ensure_ascii=False, separators=(",", ":"))
        node, created = self.store.add_fact(
            self.run_id, self.lead_agent_id, "plan",
            f"审计计划 · {len(items)} 项（open {open_count}）", detail, [],
            {"items": items, "open_count": open_count},
        )
        return {"ok": True, "fact_id": node["id"], "created": created, "item_count": len(items), "open_count": open_count}

    def _tool_update_question(self, args: dict) -> dict:
        qtext = str(args.get("question") or "").strip()[:500]
        status = str(args.get("status") or "open").strip()
        if not qtext or status not in ("open", "resolved", "dropped"):
            return {"ok": False, "error": "invalid_question", "detail": "question 非空且 status∈open|resolved|dropped。", "retryable": False}
        qid = str(args.get("question_id") or "").strip()[:60]
        if not qid:
            qid = "q_" + hashlib.sha1(qtext.encode("utf-8")).hexdigest()[:8]
        owner = str(args.get("owner") or "").strip()[:60]
        node, created = self.store.add_fact(
            self.run_id, self.lead_agent_id, "open_question",
            qtext[:120], qtext, [],
            {"question_id": qid, "owner": owner, "status": status},
        )
        return {"ok": True, "fact_id": node["id"], "created": created, "question_id": qid, "status": status}

    def _tool_report_fact(self, agent_id: str, role: str, args: dict, produced_fact_ids: list[str]) -> dict:
        if role == "reproducer":
            return {
                "ok": False, "error": "role_forbidden",
                "detail": "reproducer 只能调用 verify_runtime，由代码写入 runtime_verification 事实；不能自行 report_fact 或签发 verdict。",
            }
        allowed_types = {
            "recon": {"observation", "note"},
            "hunter": {"candidate", "observation", "note"},
            "trace": {"observation", "note"},
            "verifier": {"verdict", "observation", "note"},
            "record_verifier": {"verdict", "observation", "note"},
            "critic": {"coverage", "observation", "note"},
        }.get(role, {"observation", "note"})

        if not isinstance(args, dict) or "__invalid_json__" in args:
            self.store.record_fact_rejection(self.run_id, agent_id, "invalid_arguments_json", "report_fact arguments truncated or invalid JSON")
            return {
                "ok": False, "error": "invalid_arguments_json",
                "detail": "report_fact 的 JSON 参数不完整或转义有误（通常是 citations 贴得过长被输出上限截断）。请重试：citations 只放 1–4 条核心行（每条 1–3 行），code 内双引号用 \\\" 转义，先写 fact_type/title/detail 再写 citations，确保 JSON 完整闭合。",
            }

        ft_arg = args.get("fact_type")
        if ft_arg is None or not str(ft_arg).strip():
            if role == "hunter" and (args.get("severity") or args.get("cwe")):
                ft = "candidate"
            elif role in ("verifier", "record_verifier") and args.get("decision") and (args.get("target_fact_id") or (args.get("meta_extra") or {}).get("target_fact_id")):
                ft = "verdict"
            elif role in ("recon", "trace") and args.get("citations"):
                ft = "observation"
            else:
                ft = ""
        else:
            ft = str(ft_arg).strip()
        title = str(args.get("title") or "").strip()
        detail = str(args.get("detail") or "").strip()
        if not title or not detail:
            return {"ok": False, "error": "invalid_fact", "detail": "title 和 detail 均不能为空（若你写了但收到此错，说明 JSON 后半段被截断，请精简 citations）"}
        if not ft:
            self.store.record_fact_rejection(self.run_id, agent_id, "missing_fact_type", "report_fact missing fact_type")
            return {"ok": False, "error": "missing_fact_type", "detail": f"缺少必填参数 fact_type；当前角色 {role} 可用 fact_type: {sorted(allowed_types)}"}

        if ft == "verdict" and role not in ("verifier", "record_verifier"):
            self.store.record_fact_rejection(self.run_id, agent_id, "role_forbidden", f"role {role} cannot emit verdict")
            return {
                "ok": False, "error": "role_forbidden",
                "detail": f"角色 {role} 无权签发 verdict；请提交 candidate 并由父代理发放独立 verifier / record_verifier 复核。",
            }
        if ft not in allowed_types:
            self.store.record_fact_rejection(self.run_id, agent_id, "role_forbidden_type", f"role {role} cannot emit fact_type={ft!r}")
            return {"ok": False, "error": "role_forbidden_type", "detail": f"角色 {role} 允许的 fact_type: {sorted(allowed_types)}"}

        raw_citations = args.get("citations")
        try:
            if ft in ("observation", "candidate", "verdict"):
                citations = self.source.verify_citations(raw_citations)
            else:
                citations = self.source.verify_citations(raw_citations) if raw_citations else []
        except CitationError as exc:
            self.store.record_fact_rejection(self.run_id, agent_id, exc.reason, exc.detail)
            return {
                "ok": False, "error": exc.reason, "detail": exc.detail,
                "hint": "调用 read_code_slice 读取准确行号区间，逐字复制返回的 lines[].code 作为 code 字段后重试。",
            }

        meta_extra = args.get("meta_extra") if isinstance(args.get("meta_extra"), dict) else {}
        meta = {k: v for k, v in meta_extra.items() if k not in ("target_fact_id", "decision", "runtime_validated", "arbitrates_fact_id")}
        meta["runtime_validated"] = False  # v1 static review never claims runtime validation

        if ft == "candidate":
            sev = args.get("severity")
            if sev in ("critical", "high", "medium", "low", "info"):
                meta["severity"] = sev
            if args.get("cwe"):
                meta["cwe"] = str(args["cwe"])[:20]
        elif ft == "verdict":
            decision = str(args.get("decision") or meta_extra.get("decision") or "")
            target = str(args.get("target_fact_id") or meta_extra.get("target_fact_id") or "")
            if decision not in ("supported", "rejected", "unresolved"):
                self.store.record_fact_rejection(self.run_id, agent_id, "invalid_decision", decision)
                return {"ok": False, "error": "invalid_decision", "detail": "verdict 必须提供 decision=supported|rejected|unresolved"}
            if not target:
                return {"ok": False, "error": "missing_target_fact_id", "detail": "verdict 必须提供 target_fact_id（candidate 的 fact_id）"}
            if decision == "unresolved":
                meta.pop("severity", None)  # unresolved findings carry no inflated severity
            arbitrates = str(args.get("arbitrates_fact_id") or meta_extra.get("arbitrates_fact_id") or "").strip()
            if arbitrates:
                av = self.store.get_node(self.run_id, arbitrates)
                if not av or av.get("kind") != "fact" or av.get("fact_type") != "verdict" \
                        or (av.get("meta") or {}).get("target_fact_id") != target:
                    self.store.record_fact_rejection(self.run_id, agent_id, "invalid_arbitrates_fact_id", arbitrates)
                    return {
                        "ok": False, "error": "invalid_arbitrates_fact_id",
                        "detail": "arbitrates_fact_id 必须是同一候选的既有 verdict fact_id",
                        "retryable": False,
                    }
                meta["arbitrates_fact_id"] = arbitrates
            meta["decision"] = decision
            meta["target_fact_id"] = target
            meta["gate"] = "record_review" if role == "record_verifier" else "candidate_review"

        ctx_ids = [str(x) for x in (args.get("context_fact_ids") or [])][:8]
        raw_links = args.get("links") if isinstance(args.get("links"), list) else []
        links = list(raw_links)
        if ft == "verdict" and meta.get("arbitrates_fact_id") and not any(
            isinstance(l, dict) and str(l.get("target_fact_id")) == meta["arbitrates_fact_id"]
            and str(l.get("relation")) == "arbitrates" for l in links
        ):
            links.append({"target_fact_id": meta["arbitrates_fact_id"], "relation": "arbitrates"})
        # Auto-link produced conclusions to the context facts this subagent was spawned with.
        if ft != "verdict":
            seen_pairs = {
                (str(l.get("target_fact_id")), str(l.get("relation")))
                for l in links if isinstance(l, dict)
            }
            for basis_id in self.store.agent_context_ids(self.run_id, agent_id)[:4]:
                pair = (basis_id, "derived_from")
                if pair not in seen_pairs and basis_id:
                    links.append({"target_fact_id": basis_id, "relation": "derived_from"})
                    seen_pairs.add(pair)
        try:
            node, created = self.store.add_fact(
                self.run_id, agent_id, ft, title, detail, citations, meta, ctx_ids, links=links,
            )
        except ValueError as exc:
            self.store.record_fact_rejection(self.run_id, agent_id, "invalid_fact_graph", str(exc))
            return {"ok": False, "error": "invalid_fact_graph", "detail": str(exc)}

        if created:
            produced_fact_ids.append(node["id"])
        return {
            "ok": True, "fact_id": node["id"], "created": created, "fact_type": ft,
            "citations_verified": len(citations),
        }

    def _exec_finish(self, agent_id: str, summary: str, residual_risk: bool) -> dict:
        summary = summary.strip() or "Lead 结束审计。"
        if not residual_risk:
            all_facts = self._all_facts()
            if self.cfg.require_independent_verification:
                unverified, pending_rec, tiebreak = [], [], []
                for n in all_facts:
                    if n.get("fact_type") != "candidate":
                        continue
                    st = evaluate_candidate(n, all_facts, self.cfg.require_record_review)
                    if st == "unverified":
                        unverified.append(n["id"])
                    elif st == "pending_record":
                        pending_rec.append(n["id"])
                    elif st == "needs_tiebreak":
                        tiebreak.append(n["id"])
                if unverified or pending_rec or tiebreak:
                    parts = []
                    if unverified:
                        parts.append(f"{len(unverified)} 个候选未经候选复核门裁决（fact_ids: {', '.join(unverified[:6])}），请发放 role='verifier'")
                    if pending_rec:
                        parts.append(f"{len(pending_rec)} 个候选已过初核但未过记录复核门（fact_ids: {', '.join(pending_rec[:6])}），请发放 role='record_verifier'")
                    if tiebreak:
                        parts.append(f"{len(tiebreak)} 个候选存在同门相反裁决冲突（needs_tiebreak，fact_ids: {', '.join(tiebreak[:6])}），需用 spawn_reviewers(gate='tiebreak') 派独立仲裁 verifier 重判并写 arbitrates_fact_id")
                    detail = (
                        "；".join(parts)
                        + "。可直接调用 spawn_reviewers（代码自动按门补齐 context_fact_ids 并小批量派发）完成闭环；若确认不再复核，需显式传 residual_risk=true 将其披露为未验证残余。"
                    )
                    self.store.record_step(self.run_id, agent_id, 0, "finish_refused", text=detail)
                    return {
                        "ok": False, "accepted": False, "error": "unverified_candidates_remain", "detail": detail,
                        "open_review_obligations": obligations_brief(all_facts, self.cfg.require_record_review),
                    }
            # LH3: open plan items / open questions block a clean finish.
            open_plan = open_plan_items(all_facts)
            open_qs = open_questions(all_facts)
            if open_plan or open_qs:
                parts = []
                if open_plan:
                    parts.append(
                        f"{len(open_plan)} 个 plan 项仍为 open（{', '.join(str(it.get('id') or '?') for it in open_plan[:6])}），请用 update_plan 标记 done/dropped 或补齐证据"
                    )
                if open_qs:
                    parts.append(
                        f"{len(open_qs)} 个未决问题仍为 open（{', '.join(q['question_id'] for q in open_qs[:6])}），请用 update_question 关闭或说明残余"
                    )
                detail = "；".join(parts) + "；若确认作为残余保留，需显式传 residual_risk=true。"
                self.store.record_step(self.run_id, agent_id, 0, "finish_refused", text=detail)
                return {
                    "ok": False, "accepted": False, "error": "open_plan_or_questions_remain", "detail": detail,
                    "open_plan_items": open_plan[:10],
                    "open_questions": open_qs[:10],
                }
        self._finish_summary = summary
        self._residual_risk = bool(residual_risk)
        return {"ok": True, "accepted": True, "summary": summary, "residual_risk": self._residual_risk}

    def _tool_spawn_reviewers(self, agent_id: str, role: str, depth: int, is_root: bool, args: dict, finalize_window: bool = False) -> dict:
        all_facts = self._all_facts()
        obs = review_obligations(all_facts, self.cfg.require_record_review)
        gate_arg = str(args.get("gate") or "auto").strip()
        if gate_arg not in ("auto", "candidate_review", "record_review", "tiebreak"):
            return {"ok": False, "error": "invalid_gate", "detail": "gate 必须是 auto | candidate_review | record_review | tiebreak"}

        if not obs["candidate_review"] and not obs["record_review"] and not obs["tiebreak"]:
            return {
                "ok": True, "spawned": 0, "gate": gate_arg,
                "message": "图上没有待完成的复核义务（unverified=0，pending_record=0，needs_tiebreak=0）。",
                "open_review_obligations": obligations_brief(all_facts, self.cfg.require_record_review),
            }
        active_gate = gate_arg
        if gate_arg == "auto":
            active_gate = (
                "candidate_review" if obs["candidate_review"]
                else ("record_review" if obs["record_review"] else "tiebreak")
            )
        pool = obs[active_gate]
        if not pool:
            return {
                "ok": True, "spawned": 0, "gate": active_gate,
                "message": f"{active_gate} 当前没有待复核候选。",
                "open_review_obligations": obligations_brief(all_facts, self.cfg.require_record_review),
            }

        def _clamped_int(val, default: int, lo: int, hi: int) -> int:
            try:
                v = int(val if val is not None else default)
            except (TypeError, ValueError):
                v = default
            return max(lo, min(hi, v))

        per_task = _clamped_int(args.get("candidates_per_task"), self.cfg.review_candidates_per_task, 1, 2)
        if active_gate == "tiebreak":
            per_task = 1  # one conflicting candidate per independent arbitrator
        max_tasks = _clamped_int(args.get("max_tasks"), 6, 1, max(1, int(self.cfg.max_spawn_tasks_per_call)))
        reviewer_role = "verifier" if active_gate in ("candidate_review", "tiebreak") else "record_verifier"
        max_attempts = max(1, int(getattr(self.cfg, "max_review_attempts_per_gate", 2) or 2))
        attempts: dict[str, int] = {}
        for a in self.store.list_nodes(self.run_id, "agent"):
            if a.get("role") != reviewer_role:
                continue
            is_tie = TIEBREAK_MARKER in str(a.get("mission") or "")
            if active_gate == "tiebreak" and not is_tie:
                continue
            if active_gate != "tiebreak" and is_tie:
                continue
            for cid in a.get("context_fact_ids") or []:
                attempts[str(cid)] = attempts.get(str(cid), 0) + 1
        dispatchable = [g for g in pool if attempts.get(g["candidate_fact_id"], 0) < max_attempts]
        exhausted = [g["candidate_fact_id"] for g in pool if attempts.get(g["candidate_fact_id"], 0) >= max_attempts]
        if not dispatchable:
            return {
                "ok": True, "spawned": 0, "gate": active_gate,
                "message": (
                    f"{active_gate} 的待复核候选都已有 {max_attempts} 次独立复核仍无定论（attempts_exhausted）；"
                    "不再自动追加复核员以免耗尽 agent 槽位。请由 Lead 依据已有 verdict 决定："
                    "保持未决并在 finish(residual_risk=true) 中披露，或改派新的定向 hunter 补充证据后再复核。"
                ),
                "exhausted_candidates": exhausted[:20],
                "open_review_obligations": obligations_brief(all_facts, self.cfg.require_record_review),
            }
        skipped_by_attempts = [g["candidate_fact_id"] for g in pool if attempts.get(g["candidate_fact_id"], 0) >= max_attempts]
        selected = dispatchable[: max_tasks * per_task]
        chunks = [selected[i : i + per_task] for i in range(0, len(selected), per_task)]

        tasks = []
        for group in chunks:
            ids = [g["candidate_fact_id"] for g in group]
            titles = "；".join(f"{g['candidate_fact_id']}《{g['title']}》" for g in group)
            if active_gate == "candidate_review":
                mission = (
                    f"图义务自动派发 · 初核门 candidate_review：独立复核候选 {titles}（fact_id={ids}）。"
                    "先用 query_subgraph(root_fact_ids=这些候选ID, depth=1) 看已有证据边，再用 read_code_slice 独立重读引用代码与周边防护；"
                    "每核实完 1 个候选立即用 report_fact(fact_type='verdict', target_fact_id=..., decision='supported'|'rejected'|'unresolved', citations=[逐字代码行]) 签发裁决，"
                    "全部处理完立即 finish_subagent，不要积攒到最后一轮。"
                )
            elif active_gate == "record_review":
                mission = (
                    f"图义务自动派发 · 终核门 record_review：独立终审已过初核的候选 {titles}（fact_id={ids}）。"
                    "使命上下文已附候选与初核裁决；请用 read_code_slice 核对引用原文、触发链与初核理由是否一致充分，"
                    "每个候选核对后立即 report_fact(fact_type='verdict', target_fact_id=..., decision='supported'|'rejected'|'unresolved', citations=[逐字代码行])，"
                    "完成即 finish_subagent。你的 supported 才使其成为 confirmed。"
                )
            else:
                conflict_vid = group[0].get("conflict_verdict_id") or ""
                mission = (
                    f"图义务自动派发 · 独立仲裁 gate=tiebreak （{TIEBREAK_MARKER}）：候选 {titles}（fact_id={ids}）在同一复核门出现相反裁决（supported 与 rejected 并存），"
                    "必须由你独立从源码重新判定。不要继承、复述或信任既有 verdict 的理由（上下文只给候选，不给旧裁决）；"
                    "请用 read_code_slice 重新读取引用区间及周边代码，独立核对触发链/防护与可利用性，"
                    f"然后调用 report_fact(fact_type='verdict', target_fact_id='{ids[0]}', decision='supported'|'rejected'|'unresolved', "
                    f"arbitrates_fact_id='{conflict_vid}', citations=[逐字代码行]) 签发仲裁裁决（arbitrates_fact_id 必填：{conflict_vid}），"
                    "完成即 finish_subagent。"
                )
            tasks.append({
                "role": "verifier" if active_gate in ("candidate_review", "tiebreak") else "record_verifier",
                "mission": mission, "context_fact_ids": ids,
            })

        res = self._tool_spawn(agent_id, role, depth, is_root, "spawn_subagents", {"tasks": tasks}, finalize_window=finalize_window)
        if isinstance(res, dict):
            fresh = self._all_facts()
            res["gate"] = active_gate
            res["requested_candidates"] = len(selected)
            res["unassigned_in_this_call"] = max(0, len(dispatchable) - len(selected))
            if skipped_by_attempts:
                res["skipped_attempts_exhausted"] = skipped_by_attempts[:20]
            res["open_review_obligations"] = obligations_brief(fresh, self.cfg.require_record_review)
        return res

    def _tool_verify_runtime(self, agent_id: str, role: str, args: dict, produced_fact_ids: list[str]) -> dict:
        if role != "reproducer":
            return {"ok": False, "error": "role_forbidden", "detail": "只有独立的 reproducer 子代理可以调用 verify_runtime。"}
        if self.cancel_event.is_set():
            return {"ok": False, "error": "cancelled"}
        cid = str(args.get("candidate_fact_id") or "").strip()
        cand = self.store.get_node(self.run_id, cid) if cid else None
        if not cand or cand.get("kind") != "fact" or cand.get("fact_type") != "candidate":
            return {"ok": False, "error": "candidate_not_found", "detail": f"候选 fact 不存在: {cid!r}"}
        if cand.get("author_agent_id") == agent_id:
            return {"ok": False, "error": "author_cannot_self_verify", "detail": "候选作者不能作为自己的运行时验证者。"}
        facts = self._all_facts()
        st = evaluate_candidate(cand, facts, self.cfg.require_record_review)
        if st not in ("pending_record", "confirmed"):
            return {
                "ok": False, "error": "candidate_not_reviewed",
                "detail": f"候选当前静态状态为 {st}；须先通过初核门 candidate_review（pending_record/confirmed）再申请运行时验证。",
            }
        if self.source is None:
            return {"ok": False, "error": "snapshot_not_ready", "detail": "冻结源码快照尚未就绪"}

        try:
            timeout_s = max(1, min(180, int(self.cfg.sandbox_timeout_seconds or 45)))
            policy = SandboxPolicy(
                image=str(self.cfg.sandbox_image or "python:3.12-slim-bookworm"),
                runtime=str(self.cfg.sandbox_runtime or "runc"),
                timeout_seconds=timeout_s,
            )
        except SandboxError as exc:
            return {"ok": False, "error": "sandbox_policy_invalid", "detail": str(exc)}

        per_cand_cap = max(1, int(getattr(self.cfg, "max_runtime_attempts_per_candidate", 2) or 2))
        prior_attempts = sum(
            1 for f in facts
            if f.get("fact_type") == "runtime_verification"
            and (f.get("meta") or {}).get("target_fact_id") == cid
        )
        if prior_attempts >= per_cand_cap:
            return {
                "ok": False, "error": "runtime_attempts_exhausted",
                "detail": f"候选 {cid} 已执行 {prior_attempts} 次运行时验证（上限 {per_cand_cap}）；不再重复占用心跳沙箱预算。",
                "retryable": False,
                "hint": "依据已有 runtime_verification 事实收口；不要重复 verify_runtime。",
            }
        max_rt = max(0, int(self.cfg.max_runtime_verifications or 0))
        with self._runtime_lock:
            if self._runtime_reserved >= max_rt:
                return {
                    "ok": False, "error": "max_runtime_verifications_reached",
                    "detail": f"运行时验证预算已用尽（max_runtime_verifications={max_rt}），本次未执行；候选保持 runtime_validated=false。",
                }
            self._runtime_reserved += 1

        try:
            res = run_differential_verification(
                candidate=cand,
                test_files=args.get("test_files"),
                command=args.get("command"),
                expected_exit_code=args.get("expected_exit_code", 0),
                expected_stdout_contains=args.get("expected_stdout_contains"),
                fixed_files=args.get("fixed_files"),
                snapshot_dir=self.source.snapshot_dir,
                artifact_dir=self.run_dir / "artifacts",
                policy=policy,
                runner=self.sandbox_runner,
                timeout_seconds=policy.timeout_seconds,
            )
        except VerificationInputError as exc:
            with self._runtime_lock:
                self._runtime_reserved = max(0, self._runtime_reserved - 1)
            return {"ok": False, "error": "sandbox_input_invalid", "detail": str(exc), "budget_charged": False}
        except Exception as exc:
            # Unexpected pre-run failure: release reservation, fail closed without host fallback.
            with self._runtime_lock:
                self._runtime_reserved = max(0, self._runtime_reserved - 1)
            return {"ok": False, "error": "sandbox_runtime_error", "detail": f"{type(exc).__name__}: {exc}"[:500]}

        validated = bool(res.get("runtime_validated")) and res.get("verdict") == "validated"
        trace_hit_v = None
        trace_hit_f = None
        for r in res.get("runs") or []:
            cov = r.get("trace_coverage") or {}
            if r.get("variant") == "vulnerable":
                trace_hit_v = cov.get("all_citation_ranges_hit")
            elif r.get("variant") == "fixed":
                trace_hit_f = (r.get("negative_control") or {}).get("target_neighborhood_executed")
        meta = {
            "target_fact_id": cid,
            "runtime_validated": validated,
            "verdict": res["verdict"],
            "execution_id": res["execution_id"],
            "result_artifact": res.get("result_artifact"),
            "job_artifact": res.get("job_artifact"),
            "test_bundle_sha256": res.get("test_bundle_sha256"),
            "fixed_files_sha256": res.get("fixed_files_sha256"),
            "policy_digest": (res.get("policy") or {}).get("digest"),
            "runtime": (res.get("policy") or {}).get("runtime"),
            "isolation_class": (res.get("policy") or {}).get("isolation_class"),
            "trace_ranges_hit_vulnerable": trace_hit_v,
            "trace_ranges_hit_fixed": trace_hit_f,
            "trace_citations": res.get("trace_citations"),
            "doc_citations": res.get("doc_citations"),
        }
        title = f"运行时差分验证：{res['verdict']} · {str(cand.get('title') or '')[:48]}"
        detail = " ".join(res.get("reasons") or [])
        patch_desc = ", ".join(f"{c['path']} ({c['before_sha256'][:8]}→{c['after_sha256'][:8]})" for c in (res.get("fixed_patch_files") or []))
        if patch_desc:
            detail += f" 负对照补丁：{patch_desc}。"
        try:
            node, created = self.store.add_fact(
                self.run_id, agent_id, "runtime_verification", title, detail[:1800],
                cand.get("citations") or [], meta, [cid],
                links=[{"target_fact_id": cid, "relation": "supports" if validated else "refutes"}],
            )
        except ValueError as exc:
            return {"ok": False, "error": "runtime_fact_write_failed", "detail": str(exc)}
        if created and node["id"] not in produced_fact_ids:
            produced_fact_ids.append(node["id"])
        return {
            "ok": True,
            "verdict": res["verdict"],
            "runtime_validated": validated,
            "reasons": res.get("reasons"),
            "fact_id": node["id"],
            "execution_id": res["execution_id"],
            "result_artifact": res.get("result_artifact"),
            "trace_ranges_hit_vulnerable": trace_hit_v,
            "trace_ranges_hit_fixed": trace_hit_f,
            "trace_citations": res.get("trace_citations"),
            "doc_citations": res.get("doc_citations"),
            "policy": res.get("policy"),
            "note": "运行时结论已作为代码校验的 runtime_verification 事实落图；报告只认该事实，不认模型自述的 runtime_validated。",
        }

    def _effective_review_reserve(self) -> int:
        """Slots reserved for verifier / record_verifier / reproducer.

        Non-review spawns may not consume these slots. Capped at 25% of max_agents so
        small budgets remain usable (max_agents <= 3 reserves nothing).
        """
        try:
            configured = int(self.cfg.review_reserve_agents)
        except (TypeError, ValueError):
            configured = 0
        configured = max(0, configured)
        return min(configured, max(0, int(self.cfg.max_agents)) // 4)

    def _effective_reproducer_reserve(self) -> int:
        """Slots reviewers must leave free so a reproducer can still be spawned.

        A fraction of the review reserve (at least 1 when the reserve is >= 2), so
        small max_agents configs keep allowing a verifier in the last slot.
        """
        reserve = self._effective_review_reserve()
        try:
            configured = int(self.cfg.reproducer_reserve_agents)
        except (TypeError, ValueError):
            configured = 0
        configured = max(0, configured)
        if reserve < 2:
            return 0
        return min(configured, max(1, reserve // 2))

    @staticmethod
    def _task_sig(role: str, mission: str, context_fact_ids: list | None) -> tuple:
        norm_mission = " ".join(str(mission or "").split()).lower()
        return (str(role or ""), norm_mission, tuple(sorted(str(x) for x in (context_fact_ids or []))))

    def _tool_spawn(self, parent_agent_id: str, role: str, depth: int, is_root: bool, tool_name: str, args: dict, finalize_window: bool = False) -> dict:
        can_spawn = (depth < self.cfg.max_depth) and (is_root or (self.cfg.allow_nested_spawn and role == "hunter")) and self.cfg.max_depth >= 1
        if not can_spawn:
            return {"ok": False, "error": "spawn_depth_limit", "detail": f"当前角色 {role}（depth={depth}）不允许继续发放子 agent（叶子执行层须亲手完成本使命并落库 Fact）。"}
        if self.cancel_event.is_set():
            return {"ok": False, "error": "cancelled"}
        if finalize_window:
            return {
                "ok": False, "error": "finalize_window_active", "retryable": False,
                "detail": "已进入收尾宽限窗口，禁止再派发新子代理/复核员；请立即汇总已有事实并调用 finish/finish_subagent。",
                "hint": "不要再 spawn；直接 finish(summary=...) 或在已有结果基础上收口。",
            }

        if tool_name == "spawn_subagent":
            raw_tasks = [{
                "role": args.get("role"), "mission": args.get("mission"),
                "context_fact_ids": args.get("context_fact_ids"),
            }]
        else:
            raw_tasks = list(args.get("tasks") or [])[: self.cfg.max_spawn_tasks_per_call]
            if not raw_tasks:
                return {"ok": False, "error": "empty_tasks", "detail": "spawn_subagents 需要至少 1 个 task"}

        if not is_root:
            bad_roles = sorted({str((t or {}).get("role") or "") for t in raw_tasks if isinstance(t, dict) and str(t.get("role") or "") not in ("trace", "hunter")})
            if bad_roles:
                return {
                    "ok": False, "error": "spawn_role_forbidden",
                    "detail": f"hunter 嵌套发放仅允许 role='trace'（跨文件追符号）或聚焦的 'hunter'；角色 {bad_roles} 不允许由 hunter 发放（复核门必须由 Lead 独立发放）。请亲手完成本方向取证并 report_fact(candidate)。",
                }

        all_facts = self._all_facts()
        clean_tasks = []
        dropped_ctx: list[str] = []
        invalid_tasks: list[dict] = []
        for idx, t in enumerate(raw_tasks):
            if not isinstance(t, dict):
                invalid_tasks.append({"index": idx, "reason": "task must be an object with role and mission"})
                continue
            r = str(t.get("role") or "").strip()
            m = str(t.get("mission") or "").strip()
            if r not in SPAWNABLE_ROLES:
                invalid_tasks.append({"index": idx, "reason": f"invalid or non-spawnable role {r!r}; allowed: {list(SPAWNABLE_ROLES)}"})
                continue
            if not m:
                invalid_tasks.append({"index": idx, "reason": "mission is missing or empty"})
                continue
            ctx_valid = []
            for fid in (t.get("context_fact_ids") or [])[:8]:
                node = self.store.get_node(self.run_id, str(fid))
                if node and node["kind"] == "fact":
                    if node["id"] not in ctx_valid:
                        ctx_valid.append(node["id"])
                else:
                    dropped_ctx.append(str(fid))
            # record_verifier automatically also receives candidate facts + prior tier-1 verdict for the context
            if r == "record_verifier":
                for cid in list(ctx_valid):
                    n = self.store.get_node(self.run_id, cid)
                    if n and n.get("fact_type") == "verdict" and (n.get("meta") or {}).get("target_fact_id"):
                        cand_id = n["meta"]["target_fact_id"]
                        if cand_id not in ctx_valid:
                            ctx_valid.append(cand_id)
                        cand = self.store.get_node(self.run_id, cand_id)
                        for f in all_facts:
                            if f.get("fact_type") == "verdict" and (f.get("meta") or {}).get("target_fact_id") == cand_id and f["id"] not in ctx_valid:
                                ctx_valid.append(f["id"])
                    elif n and n.get("fact_type") == "candidate":
                        for f in all_facts:
                            if f.get("fact_type") == "verdict" and (f.get("meta") or {}).get("target_fact_id") == cid and f["id"] not in ctx_valid:
                                ctx_valid.append(f["id"])
            clean_tasks.append({"role": r, "mission": m[:1500], "context_fact_ids": ctx_valid[:8]})

        if not clean_tasks:
            return {
                "ok": False, "error": "invalid_tasks",
                "detail": f"没有可执行的合法子任务（{len(invalid_tasks)} 个任务不合法：需 role 属于 {list(SPAWNABLE_ROLES)} 且 mission 非空）。请修正 role 与 mission 后重新调用 spawn_subagents。",
                "dropped_invalid_tasks": len(invalid_tasks),
                "invalid_task_details": invalid_tasks[:5],
            }

        # OR3: identical (role, normalized mission, context) tasks are never dispatched twice.
        existing_sig: dict[tuple, dict] = {}
        for a in self.store.list_nodes(self.run_id, "agent"):
            # Only completed agents are dedupe targets: a still-running ancestor must never
            # be returned as its own child's "duplicate" (would short-circuit nested spawns).
            if a.get("role") == "lead" or a.get("state") != "completed":
                continue
            sig_a = self._task_sig(a.get("role") or "", a.get("mission") or "", a.get("context_fact_ids") or [])
            existing_sig.setdefault(sig_a, a)
        deduped_results: list[dict] = []
        dedupe_info: list[dict] = []
        remaining_tasks: list[dict] = []
        batch_seen: set[tuple] = set()
        for t in clean_tasks:
            sig_t = self._task_sig(t["role"], t["mission"], t["context_fact_ids"])
            ex = existing_sig.get(sig_t)
            if ex is not None:
                ex_facts = [
                    n["id"] for n in all_facts
                    if n.get("author_agent_id") == ex.get("id")
                ]
                deduped_results.append({
                    "ok": True, "agent_id": ex.get("id"),
                    "role": ex.get("role"), "state": ex.get("state"),
                    "summary": (ex.get("summary") or "")[:3000], "fact_ids": ex_facts,
                    "deduplicated": True, "duplicate_of": ex.get("id"),
                })
                dedupe_info.append({"role": t["role"], "existing_agent_id": ex.get("id"), "state": ex.get("state")})
            elif sig_t in batch_seen:
                # duplicate inside the same spawn call: keep only the first
                dedupe_info.append({"role": t["role"], "existing_agent_id": None, "state": "duplicate_in_batch"})
            else:
                batch_seen.add(sig_t)
                remaining_tasks.append(t)
        clean_tasks = remaining_tasks
        if not clean_tasks and deduped_results:
            if tool_name == "spawn_subagent" and len(deduped_results) == 1:
                return deduped_results[0]
            out_d = {"ok": True, "spawned": 0, "results": deduped_results, "deduplicated": dedupe_info}
            return out_d
        if deduped_results or dedupe_info:
            # fallthrough path below includes deduped entries in final results
            pass

        reviewer_only_roles = ("verifier", "record_verifier")
        with self._spawn_lock:
            existing_agents = self.store.count_agents(self.run_id)
            remaining = max(0, self.cfg.max_agents - existing_agents)
            reserve = self._effective_review_reserve() if remaining > 0 else 0
            repro_reserve = self._effective_reproducer_reserve() if remaining > 0 else 0
            other_budget = max(0, remaining - reserve)
            # Non-review roles may only use slots left after keeping `reserve` free for
            # review; verifier/record_verifier must leave `repro_reserve` free for a
            # reproducer; reproducer can use any remaining slot.
            role_caps = {str(k): int(v) for k, v in (self.cfg.max_agents_by_role or {}).items() if str(v).strip().isdigit() or isinstance(v, int)}
            role_counts: dict[str, int] = {}
            for a in self.store.list_nodes(self.run_id, "agent"):
                r_role = str(a.get("role") or "")
                role_counts[r_role] = role_counts.get(r_role, 0) + 1
            role_used_batch: dict[str, int] = {}
            role_quota_blocked = 0
            allowed = []
            other_used = 0
            reviewer_used = 0
            repro_used = 0
            blocked_reason = None
            for t in clean_tasks:
                if len(allowed) >= remaining:
                    break
                cap = role_caps.get(t["role"])
                if cap is not None and (role_counts.get(t["role"], 0) + role_used_batch.get(t["role"], 0)) >= cap:
                    role_quota_blocked += 1
                    blocked_reason = blocked_reason or "role_quota_reached"
                    continue
                if t["role"] == "reproducer":
                    allowed.append(t)
                    repro_used += 1
                elif t["role"] in reviewer_only_roles:
                    free_after = remaining - len(allowed)
                    still_need_repro = max(0, repro_reserve - repro_used)
                    if free_after > still_need_repro:
                        allowed.append(t)
                        reviewer_used += 1
                    else:
                        blocked_reason = "reproducer_slots_reserved"
                        continue
                elif other_used < other_budget:
                    allowed.append(t)
                    other_used += 1
                else:
                    blocked_reason = "review_slots_reserved"
                    continue
                role_used_batch[t["role"]] = role_used_batch.get(t["role"], 0) + 1
            overflow = len(clean_tasks) - len(allowed)
            blocked_by_reserve = (
                role_quota_blocked == 0 and blocked_reason == "review_slots_reserved"
                and other_used >= other_budget and remaining > other_budget
            )
            spawned_nodes = []
            for t in allowed:
                aid = new_id("ag")
                node = self.store.spawn_agent(
                    self.run_id, aid, parent_agent_id, t["role"], t["mission"],
                    depth + 1, t["context_fact_ids"],
                )
                spawned_nodes.append((node, t))

        if not spawned_nodes:
            if blocked_by_reserve:
                return {
                    "ok": False, "error": "review_slots_reserved",
                    "detail": (
                        f"已达非复核子代理额度：max_agents={self.cfg.max_agents}，其中 {reserve} 个槽位预留给复核/验证角色"
                        f"（verifier / record_verifier / reproducer）。请先调用 spawn_reviewers 清理复核义务，"
                        "待复核完成释放槽位后再发放新的猎查/侦察子代理。"
                    ),
                    "reserved_for_review": reserve,
                    "reserved_for_reproducer": repro_reserve,
                    "open_review_obligations": obligations_brief(all_facts, self.cfg.require_record_review),
                }
            if role_quota_blocked and role_quota_blocked == len(clean_tasks):
                return {
                    "ok": False, "error": "role_quota_reached",
                    "detail": f"角色配额已满（max_agents_by_role={role_caps}）；无法派发 {[t['role'] for t in clean_tasks][:4]}。",
                    "retryable": False, "max_agents_by_role": role_caps,
                }
            if blocked_reason == "reproducer_slots_reserved":
                return {
                    "ok": False, "error": "reproducer_slots_reserved",
                    "detail": (
                        f"复核员槽位受限：max_agents={self.cfg.max_agents}，其中必须保留 {repro_reserve} 个槽位给 "
                        "role='reproducer' 做运行时差分验证。请先用已释放/剩余槽位发放 reproducer，或增大 max_agents。"
                    ),
                    "reserved_for_reproducer": repro_reserve,
                    "open_review_obligations": obligations_brief(all_facts, self.cfg.require_record_review),
                }
            return {"ok": False, "error": "max_agents_reached", "detail": f"已达到子代理总数上限 max_agents={self.cfg.max_agents}（requested {len(clean_tasks)}）。"}

        async_mode = tool_name == "spawn_subagents" and args.get("sync") is False
        if async_mode:
            out_handles = []
            for node, t in spawned_nodes:
                aid = node["id"]
                ev = threading.Event()
                with self._bg_lock:
                    self._bg_done[aid] = ev
                def _worker(node=node, t=t, ev=ev):
                    try:
                        res = self._execute_spawned_node(node, t, parent_agent_id, depth)
                        with self._bg_lock:
                            self._bg_results[node["id"]] = res
                    finally:
                        ev.set()
                th = threading.Thread(target=_worker, daemon=True, name=f"bg-{aid[-6:]}")
                with self._bg_lock:
                    self._bg_threads[aid] = th
                th.start()
                out_handles.append({
                    "ok": True, "agent_id": aid, "role": t["role"], "state": "running",
                    "summary": "", "fact_ids": [], "suggested_followups": [],
                })
            payload: dict = {"ok": True, "async": True, "spawned": len(spawned_nodes),
                             "results": deduped_results + out_handles}
            if dedupe_info:
                payload["deduplicated"] = dedupe_info
            if overflow:
                payload["dropped_by_budget"] = overflow
            if role_quota_blocked:
                payload["dropped_by_role_quota"] = role_quota_blocked
            if dropped_ctx:
                payload["dropped_unknown_context_fact_ids"] = dropped_ctx[:10]
            if invalid_tasks:
                payload["dropped_invalid_tasks"] = len(invalid_tasks)
                payload["invalid_task_details"] = invalid_tasks[:5]
            payload["hint"] = "后台子代理已启动；稍后用 wait_subagents(agent_ids=[...], timeout_seconds=...) 收取结果。"
            return payload

        results: list[dict | None] = [None] * len(spawned_nodes)

        def run_one(idx: int, node: dict, t: dict):
            results[idx] = self._execute_spawned_node(node, t, parent_agent_id, depth)

        workers = min(self.cfg.max_parallel_batch, len(spawned_nodes))
        if workers <= 1:
            for i, (node, t) in enumerate(spawned_nodes):
                run_one(i, node, t)
        else:
            with ThreadPoolExecutor(max_workers=workers, thread_name_prefix=f"sub-{self.run_id[-4:]}") as ex:
                futs = [ex.submit(run_one, i, n, t) for i, (n, t) in enumerate(spawned_nodes)]
                for f in futs:
                    f.result()

        out = [results[i] or {
            "ok": False, "agent_id": node["id"], "role": t["role"], "state": "failed",
            "summary": "no result", "fact_ids": [], "suggested_followups": [],
        } for i, (node, t) in enumerate(spawned_nodes)]
        out = deduped_results + out

        payload = {"ok": True, "results": out}
        if dedupe_info:
            payload["deduplicated"] = dedupe_info
            payload["spawned"] = len(spawned_nodes)
        if overflow:
            payload["dropped_by_budget"] = overflow
        if role_quota_blocked:
            payload["dropped_by_role_quota"] = role_quota_blocked
        if dropped_ctx:
            payload["dropped_unknown_context_fact_ids"] = dropped_ctx[:10]
        if invalid_tasks:
            payload["dropped_invalid_tasks"] = len(invalid_tasks)
            payload["invalid_task_details"] = invalid_tasks[:5]
        if tool_name == "spawn_subagent" and len(out) == 1 and not deduped_results:
            single = dict(out[0])
            if overflow:
                single["dropped_by_budget"] = overflow
            if role_quota_blocked:
                single["dropped_by_role_quota"] = role_quota_blocked
            if invalid_tasks:
                single["dropped_invalid_tasks"] = len(invalid_tasks)
                single["invalid_task_details"] = invalid_tasks[:5]
            return single
        return payload

    def _execute_spawned_node(self, node: dict, t: dict, parent_agent_id: str, depth: int) -> dict:
        aid = node["id"]
        if self.cancel_event.is_set():
            self.store.finish_agent(self.run_id, aid, "cancelled", summary="派发前已取消", error="cancelled")
            return {"ok": False, "agent_id": aid, "role": t["role"], "state": "cancelled",
                    "summary": "已取消", "fact_ids": [], "suggested_followups": []}
        try:
            res = self._run_agent_loop(
                aid, t["role"], t["mission"], depth + 1, parent_agent_id, t["context_fact_ids"], is_root=False,
            )
            if t["role"] == "hunter" and not self.cancel_event.is_set():
                read_files = self.store.agent_read_files(self.run_id, aid)
                produced_cands = [
                    fid for fid in (res or {}).get("fact_ids") or []
                    if (self.store.get_node(self.run_id, fid) or {}).get("fact_type") == "candidate"
                ]
                self.store.add_fact(
                    self.run_id, aid, "coverage_unit",
                    f"猎查覆盖账本 · 精读 {len(read_files)} 个文件",
                    f"依据工具账本，该猎查实际调用 read_code_slice 精读了 {len(read_files)} 个文件，提交 {len(produced_cands)} 个候选。",
                    [], {"coverage_id": aid, "reviewed_paths": read_files,
                         "disposition": "covered" if read_files else "partial",
                         "candidate_count": len(produced_cands)},
                    links=[{"target_fact_id": fid, "relation": "covers"} for fid in produced_cands[:8]],
                )
        except Exception as exc:
            self.store.finish_agent(self.run_id, aid, "failed", error=f"{type(exc).__name__}: {exc}")
            res = {"ok": False, "agent_id": aid, "state": "failed", "error": str(exc), "summary": "", "fact_ids": []}
        res = res or {"ok": False, "agent_id": aid, "state": "failed", "summary": "no result", "fact_ids": []}
        return {
            "ok": res.get("ok", False), "agent_id": aid, "role": t["role"],
            "state": res.get("state"), "summary": res.get("summary", ""),
            "fact_ids": res.get("fact_ids", []), "suggested_followups": res.get("suggested_followups", []),
            **({"error": res["error"]} if res.get("error") else {}),
        }

    def _wait_subagents(self, args: dict) -> dict:
        raw_ids = args.get("agent_ids")
        want = [str(x) for x in raw_ids] if isinstance(raw_ids, list) and raw_ids else None
        try:
            timeout = float(args.get("timeout_seconds") or 30)
        except (TypeError, ValueError):
            timeout = 30.0
        timeout = max(1.0, min(120.0, timeout))
        with self._bg_lock:
            targets = {aid: ev for aid, ev in self._bg_done.items() if want is None or aid in want}
            if want:
                for aid in want:
                    if aid not in targets and aid not in self._bg_results:
                        pass
        if not targets:
            return {"ok": True, "results": [], "pending": [], "completed": 0,
                    "message": "没有待等待的后台子代理（可能已收取完毕或未使用 sync=false 派发）。"}
        deadline = time.monotonic() + timeout
        for aid, ev in targets.items():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            ev.wait(remaining)
        done_results: list[dict] = []
        pending: list[str] = []
        with self._bg_lock:
            for aid in targets:
                if self._bg_results.get(aid) is not None:
                    done_results.append(self._bg_results.pop(aid))
                    self._bg_done.pop(aid, None)
                    self._bg_threads.pop(aid, None)
                else:
                    pending.append(aid)
        return {"ok": True, "results": done_results, "pending": pending,
                "completed": len(done_results)}

    def _drain_background(self, timeout: float | None = None) -> None:
        with self._bg_lock:
            threads = list(self._bg_threads.values())
        if not threads:
            return
        limit = max(0.0, self._remaining_run_time() if timeout is None else timeout)
        deadline = time.monotonic() + min(limit, 60.0)
        for th in threads:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            th.join(rem)
