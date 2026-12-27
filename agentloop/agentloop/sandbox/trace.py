"""In-container execution-trace wrapper.

Runs the candidate's Python entrypoint under ``sys.settrace`` inside the attested
container and emits compact line-interval coverage for files under ``/repo`` on
stderr at process exit (stdout stays untouched so marker matching is not polluted).
"""

TRACE_PREFIX = "__AGENTLOOP_TRACE_V1__"
TRACE_WRAPPER_NAME = "_graph_trace_runner.py"

TRACE_WRAPPER_SOURCE = r'''import json
import os
import runpy
import sys
import threading
import traceback

PREFIX = "__AGENTLOOP_TRACE_V1__"
MAX_FILES = 80
MAX_LINES_PER_FILE = 20000


def _ranges(nums):
    values = sorted(nums)
    if not values:
        return []
    out = []
    s = e = values[0]
    for n in values[1:]:
        if n == e or n == e + 1:
            e = n
        else:
            out.append([s, e])
            s = e = n
    out.append([s, e])
    return out


def main():
    argv = list(sys.argv[1:])
    if not argv:
        sys.stderr.write("trace wrapper: target script required\n")
        return 2
    sets = {}

    def trace(frame, event, arg):
        if event == "line":
            fn = frame.f_code.co_filename or ""
            if fn.startswith("/repo/"):
                rel = os.path.relpath(fn, "/repo")
                if rel and not rel.startswith(".git/") and ".." not in rel.split("/"):
                    bucket = sets.get(rel)
                    if bucket is None and len(sets) < MAX_FILES:
                        bucket = set()
                        sets[rel] = bucket
                    if bucket is not None and len(bucket) < MAX_LINES_PER_FILE:
                        bucket.add(int(frame.f_lineno))
        return trace

    code = 0
    sys.path.insert(0, "/repo")
    script_dir = os.path.dirname(os.path.abspath(argv[0])) or "/work"
    if script_dir not in sys.path:
        sys.path.insert(0, script_dir)
    threading.settrace(trace)
    sys.settrace(trace)
    try:
        runpy.run_path(argv[0], run_name="__main__")
    except SystemExit as exc:
        if exc.code is None:
            code = 0
        elif isinstance(exc.code, int) and not isinstance(exc.code, bool):
            code = exc.code
        else:
            sys.stderr.write(str(exc.code) + "\n")
            code = 1
    except BaseException:
        traceback.print_exc()
        code = 1
    finally:
        sys.settrace(None)
        threading.settrace(None)
        summary = {"files": {rel: _ranges(vals) for rel, vals in sorted(sets.items())}}
        sys.stderr.write("\n" + PREFIX + json.dumps(summary, separators=(",", ":")) + "\n")
        sys.stderr.flush()
    return code


if __name__ == "__main__":
    raise SystemExit(main())
'''
