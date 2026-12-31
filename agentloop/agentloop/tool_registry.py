"""HR2: single-source tool registry (schemas + role visibility + safety metadata).

Tool schemas are defined here once; runtime re-exports ``build_tool_schemas`` and
capabilities derives its catalog from this registry so schema/role/critical flags
can never drift. Hooks/policy checks stay enforced in runtime handlers (never
weakened by registry metadata).
"""
from __future__ import annotations
from dataclasses import dataclass, field

SPAWNABLE_ROLES = ("recon", "hunter", "trace", "verifier", "record_verifier", "final_verifier", "critic", "reproducer")


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    read_only: bool = False
    security_critical: bool = False
    roles: tuple[str, ...] = field(default_factory=tuple)


_SPECS: dict[str, ToolSpec] = {}


def register_tool(name: str, description: str, *, read_only: bool = False,
                  security_critical: bool = False, roles: tuple[str, ...] = ()) -> ToolSpec:
    spec = ToolSpec(name=name, description=description, read_only=read_only,
                    security_critical=security_critical, roles=roles)
    _SPECS[name] = spec
    return spec


def get_tool_spec(name: str) -> ToolSpec | None:
    return _SPECS.get(name)


def is_security_critical(name: str) -> bool:
    spec = _SPECS.get(name)
    if spec is not None:
        return spec.security_critical
    return name in {"report_fact", "verify_runtime", "finish", "finish_subagent",
                    "spawn_subagent", "spawn_subagents", "spawn_reviewers"}


def is_read_only(name: str) -> bool:
    spec = _SPECS.get(name)
    return bool(spec.read_only) if spec is not None else False


def registry_names() -> list[str]:
    return sorted(_SPECS)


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
        _fn("read_skill", "Load the full SKILL.md body of one audit skill listed in the system prompt SKILLS_AVAILABLE catalog (progressive disclosure: catalog is always visible, body loads only when you ask). Skills are method guidance, never source evidence or permissions.", {
            "name": {"type": "string", "description": "Skill name from SKILLS_AVAILABLE (e.g. codeaudit or plugin:skill)."},
        }, ["name"]),
        _fn("read_skill_file", "Read a referenced attachment of a skill (e.g. reference.md or a helper script) by relative path inside that skill's directory. Text files only, small files only.", {
            "name": {"type": "string"},
            "path": {"type": "string", "description": "Path relative to the skill directory, as listed by read_skill."},
        }, ["name", "path"]),
        _fn("query_graph", "Query shared graph facts. Candidate facts include derived status (unverified/pending_record/confirmed/rejected/needs_validation).", {
            "fact_type": {"type": "string", "enum": ["observation", "candidate", "verdict", "coverage", "note", "coverage_unit", "runtime_verification"]},
            "only_unverified": {"type": "boolean", "description": "Only candidates still awaiting candidate_review gate."},
            "needs_record_review": {"type": "boolean", "description": "Only candidates that passed candidate_review and await record_review gate."},
            "needs_final_review": {"type": "boolean", "description": "Only confirmed candidates that still await the independent final_verifier gate (final_review)."},
        }, []),
        _fn("get_fact", "Get full detail of one fact node by fact_id, including its latest verdict.", {
            "fact_id": {"type": "string"},
        }, ["fact_id"]),
        _fn("coverage_status", "Get real file-coverage status from actual read_code_slice/grep_source logs plus deterministic coverage-ledger validation (manifest completeness, hunter claim vs tool log, candidate citation checks, gaps/errors).", {}, []),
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
        schemas.append(_fn("verify_runtime", "Run an attested, network-isolated Docker sandbox differential PoC verification on a candidate that passed initial static review. Writes a code-authored runtime_verification Fact. runtime_validated=true requires BOTH: (a) vulnerable run triggers expected exit/marker AND execution trace hits EVERY candidate citation range; (b) fixed_files negative-control patch (non-empty .py overlay, AST-valid) does NOT trigger it, exits cleanly without Traceback, and still executes the cited neighborhoods.", {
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
        schemas.append(_fn("spawn_reviewers", "Graph-obligation review dispatch: code reads open review obligations from the graph, picks one gate per wave (candidate_review before record_review before tiebreak before final_review when gate='auto'), auto-attaches exact context_fact_ids, and dispatches small independent reviewer batches (default 1 candidate per reviewer, hard cap 2). tiebreak dispatches a fresh independent verifier that must not inherit prior verdict reasoning; final_review dispatches a fresh final_verifier for each already-confirmed candidate (post-confirmation final verification). Returns fresh open_review_obligations after the wave finishes. Call again until all counts reach zero.", {
            "gate": {"type": "string", "enum": ["auto", "candidate_review", "record_review", "tiebreak", "final_review"]},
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
        schemas.append(_fn("finish", "Finish the whole audit run. Refused if unverified/pending_record/needs_tiebreak candidates, open plan items / open questions, an invalid coverage ledger, or unmet phase obligations remain (phase obligations: recon — a recon-authored cited observation; critic — a critic-authored coverage fact; final_verify — every confirmed candidate has a final_verifier final_review verdict) unless residual_risk=true.", {
            "summary": {"type": "string"}, "residual_risk": {"type": "boolean"},
        }, ["summary"]))
        schemas.append(_fn("retire_memory", "Soft-retire a cross-run memory entry (status=retired, audited; never physically deleted). Only Lead may call this.", {
            "memory_id": {"type": "string"},
            "reason": {"type": "string"},
        }, ["memory_id"]))
    return schemas



# Safety / mutability metadata for status surfaces (runtime handlers remain authoritative).
for _ro in ("list_files", "query_subgraph", "read_code_slice", "grep_source", "read_artifact",
            "query_graph", "get_fact", "coverage_status", "query_memory",
            "read_skill", "read_skill_file"):
    register_tool(_ro, "read-only snapshot/graph tool", read_only=True, security_critical=False)
for _crit in ("report_fact", "verify_runtime", "finish", "finish_subagent",
              "spawn_subagent", "spawn_subagents", "spawn_reviewers"):
    _old = _SPECS.get(_crit)
    if _old is not None:
        register_tool(_crit, _old.description, read_only=_old.read_only, security_critical=True, roles=_old.roles)
    else:
        register_tool(_crit, "security-critical control tool", read_only=False, security_critical=True)
for _name in ("update_plan", "update_question", "retire_memory", "wait_subagents"):
    if _name not in _SPECS:
        register_tool(_name, "lead orchestration/ledger tool", read_only=False, security_critical=False)
