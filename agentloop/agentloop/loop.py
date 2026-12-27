"""HR1: loop state-machine facade (delegates to statemachine.py)."""
from .statemachine import EVENTS, PHASES, TERMINAL_PHASES, advance

__all__ = ["EVENTS", "PHASES", "TERMINAL_PHASES", "advance"]
