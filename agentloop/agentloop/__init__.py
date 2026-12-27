"""agentloop: standalone multi-agent audit runtime driven by recursive agent loops.

No external Dispatcher process, no intent lease queue: a Lead agent loop spawns
subagent loops directly through tools; a SQLite event-sourced graph records
every agent instance, tool step, verified fact and verdict.
"""

__version__ = "0.1.0"
