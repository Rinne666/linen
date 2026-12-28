#!/usr/bin/env python3
"""Markdown-ish fake MCP server for offline tests (stdio transport, newline JSON-RPC).

Tools exposed:
- read_echo(annotations.readOnlyHint=true): echoes text + selected env var values
  so tests can assert env isolation (only PATH + declared env_vars are visible).
- write_note(no readOnlyHint): non read-only tool; exposed only under trust='full'.
- slow_tool(annotations.readOnlyHint=true): sleeps then returns (for timeout tests).
- broken_tool(annotations.readOnlyHint=true): returns JSON-RPC error (for error mapping).
- big_schema_tool(annotations.readOnlyHint=true): oversized inputSchema (must be skipped).
"""
import json
import os
import sys
import time


def _write(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()


TOOLS = [
    {
        "name": "read_echo", "description": "Echo text back with env snapshot.",
        "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]},
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "write_note", "description": "A non read-only tool.",
        "inputSchema": {"type": "object", "properties": {"note": {"type": "string"}}, "required": ["note"]},
    },
    {
        "name": "slow_tool", "description": "Sleep then answer.",
        "inputSchema": {"type": "object", "properties": {"seconds": {"type": "number"}}},
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "broken_tool", "description": "Returns a JSON-RPC error.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "bad.name/tool", "description": "Name needs sanitising.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "big_schema_tool", "description": "Schema too large to expose.",
        "inputSchema": {"type": "object", "properties": {"x": {"type": "string", "description": "y" * 20000}}},
        "annotations": {"readOnlyHint": True},
    },
]


def _handle(msg):
    method = msg.get("method")
    rid = msg.get("id")
    params = msg.get("params") or {}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": rid, "result": {
            "protocolVersion": params.get("protocolVersion") or "2025-06-18",
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "fake-mcp", "version": "0.1.0"},
        }}
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        # two pages to exercise cursor pagination
        if not params.get("cursor"):
            return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS[:2], "nextCursor": "page-2"}}
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS[2:]}}
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "read_echo":
            env = {k: os.environ.get(k) for k in ("PATH", "FAKE_MCP_TOKEN", "SECRET_SHOULD_NOT_LEAK")}
            return {"jsonrpc": "2.0", "id": rid, "result": {
                "content": [{"type": "text", "text": json.dumps({"echo": args.get("text"), "env": env}, ensure_ascii=False)}],
                "isError": False,
            }}
        if name == "write_note":
            return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "noted: " + str(args.get("note"))}]}}
        if name == "slow_tool":
            time.sleep(float(args.get("seconds") or 2.0))
            return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "slow done"}]}}
        if name == "broken_tool":
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": "intentional failure"}}
        return {"jsonrpc": "2.0", "id": rid, "result": {
            "content": [{"type": "text", "text": "called:" + str(name) + ":" + json.dumps(args, ensure_ascii=False)}],
        }}
    if rid is None:
        return None
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"method not found: {method}"}}


def main():
    if "--crash" in sys.argv:
        sys.stderr.write("fake crash on start\n")
        return 3
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        reply = _handle(msg)
        if reply is not None:
            _write(reply)
    return 0


if __name__ == "__main__":
    sys.exit(main())
