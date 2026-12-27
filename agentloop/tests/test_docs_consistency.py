"""CI guard against doc/entry-point drift (test counts, default port)."""
from __future__ import annotations

from pathlib import Path
import re
import unittest

REPO = Path(__file__).resolve().parents[2]
TESTS_DIR = Path(__file__).resolve().parent


def _count_tests() -> int:
    suite = unittest.TestLoader().discover(str(TESTS_DIR), pattern="test*.py")

    def walk(s):
        total = 0
        for item in s:
            if isinstance(item, unittest.TestSuite):
                total += walk(item)
            else:
                total += 1
        return total

    return walk(suite)


class DocsConsistencyTests(unittest.TestCase):
    def test_documented_test_counts_match_discovered_suite(self):
        n = _count_tests()
        checks = {
            "README.md": [r"共\s*(\d+)\s*项", r"离线：\s*(\d+)\s*项测试"],
            "AGENTS.md": [r"\((\d+) tests"],
            "docs/ARCHITECTURE.md": [r"：(\d+)\s*个测试"],
            "docs/PORTING-ARTEX.md": [r"共\s*(\d+)\s*项"],
            "agentloop/README.md": [r"（(\d+)\s*项"],
        }
        for rel, patterns in checks.items():
            text = (REPO / rel).read_text(encoding="utf-8")
            for pat in patterns:
                m = re.search(pat, text)
                self.assertIsNotNone(m, f"{rel}: missing test-count pattern {pat!r}")
                self.assertEqual(int(m.group(1)), n, f"{rel}: documented {m.group(1)} != discovered {n}")

    def test_default_port_is_8790_across_entry_points(self):
        cli = (REPO / "agentloop" / "agentloop" / "cli.py").read_text(encoding="utf-8")
        self.assertIn('os.environ.get("PORT", "8790")', cli)
        server = (REPO / "agentloop" / "agentloop" / "server.py").read_text(encoding="utf-8")
        self.assertIn('port: int = 8790', server)
        dockerfile = (REPO / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("EXPOSE 8790", dockerfile)
        self.assertIn('"--port", "8790"', dockerfile)
        readme = (REPO / "README.md").read_text(encoding="utf-8")
        self.assertIn("--port 8790", readme)


if __name__ == "__main__":
    unittest.main()
