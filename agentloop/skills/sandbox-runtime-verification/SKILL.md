---
name: sandbox-runtime-verification
description: "Use when preparing a reproducer mission for a statically confirmed Python candidate: writing the PoC, the non-empty fixed_files negative-control patch, and respecting the fail-closed Docker sandbox contract."
---

# Sandbox Runtime Verification (differential PoC)

## Contract

`verify_runtime` is the only way to produce `runtime_validated=true`. The verifier runs inside a hardened, offline, read-only-snapshot Docker container with `pull_policy='never'`. If Docker/attestation is unavailable the result is fail-closed with a reason — never a host-execution fallback.

A validation requires ALL of:

1. Container attestation + cleanup verified; run not timed out/OOM-killed; captured output not truncated.
2. Vulnerable run: exit code matches `expected_exit_code` and stdout contains `expected_stdout_contains`.
3. Execution trace on the vulnerable run hits **every** candidate citation range (only `.py` ranges are traced in v1).
4. `fixed_files`: non-empty, AST-valid `.py` overrides of snapshot files that actually differ from the snapshot.
5. Fixed run: expected marker not reproduced, no `Traceback`/exception stack, exit code 0–125, and the trace still executes the cited neighborhoods (±15 lines) so a skipped module cannot fake a pass.

## Writing the PoC

- `test_files`: minimal PoC script(s) mounted into the sandbox (e.g. `poc.py`). Import the vendored target module exactly as the cited path requires; do not read secrets or contact the network.
- `command`: argv array, e.g. `["python3", "poc.py"]` (no `-c`/`-m`).
- Make the positive signal a concrete side effect that only the flaw produces (e.g. reading a file outside the base directory, executing a marker, returning another user's record). Print `expected_stdout_contains` only on success.
- For negative-control `fixed_files`, provide the full corrected content of each overridden file (parameterized query, `realpath` containment check, `shlex`/whitelist, etc.), not a diff snippet.
- Keep both files small; the whole sandbox timeout budget is `sandbox_timeout_seconds` (default 45s).

## Boundaries

- PoC and fixed patch are evidence artifacts stored by SHA-256; their hash and full text are disclosed in the report so a reviewer can rerun them.
- `runtime_validated=true` proves the flaw under the sandbox's simplified environment; it does not prove end-to-end exploitability with production auth/network configuration. Keep it a separate axis from static `confirmed`.
- If the candidate is not `.py` or the trace cannot observe the cited language, do not pretend runtime validation succeeded; report the limitation.
