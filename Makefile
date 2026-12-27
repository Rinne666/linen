PYTHON ?= python3
export PYTHONDONTWRITEBYTECODE=1

.PHONY: test test-docker check demo serve doctor sandbox-doctor demo-sandbox bench

test:
	env -u PYTHONPATH PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=agentloop $(PYTHON) -W error::ResourceWarning -m unittest discover -s agentloop/tests

test-docker:
	env -u PYTHONPATH AGENTLOOP_DOCKER_TESTS=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=agentloop $(PYTHON) -m unittest discover -s agentloop/tests -p 'test_runtime_docker_e2e.py' -v

check: test
	env -u PYTHONPATH PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=agentloop $(PYTHON) -m agentloop run --backend scripted --delay-ms 0 --runs-root /tmp/agentloop-check-runs --format json > /tmp/agentloop-check-report.json
	@echo "offline scripted report written to /tmp/agentloop-check-report.json"

# Test pyramid (BM4): L0 unit (test), L1 scripted E2E (test-l1), L2 real-model micro bench (bench, manual/nightly).
test-l1: demo

demo:
	env -u PYTHONPATH PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=agentloop $(PYTHON) -m agentloop run --backend scripted --delay-ms 0 --runs-root /tmp/agentloop-demo-runs --format markdown

serve:
	cd agentloop && env -u PYTHONPATH PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -m agentloop serve --host 127.0.0.1 --port 8790

doctor:
	env -u PYTHONPATH PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=agentloop $(PYTHON) -m agentloop sandbox-doctor

sandbox-doctor:
	env -u PYTHONPATH PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=agentloop $(PYTHON) -m agentloop sandbox-doctor --probe

demo-sandbox:
	env -u PYTHONPATH PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=agentloop $(PYTHON) -m agentloop verify-sandbox --job agentloop/examples/sandbox_jobs/sqli_diff.json --artifacts-dir /tmp/agentloop-sandbox-artifacts

# Real-model micro benchmark (needs the local OpenAI-compatible gateway, e.g. magpie).
# Writes report/eval/summary JSON under OUT (default evaluations/<date>).
bench:
	@OUT=$${OUT:-evaluations/$$(date +%F)}; env -u PYTHONPATH PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=agentloop $(PYTHON) -m agentloop benchmark --suite agentloop/benchmarks/micro.json --out "$$OUT"
