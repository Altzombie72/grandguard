"""GrandGuard: scam shield and routine-change early warning for older adults."""

__version__ = "0.1.0"

from .detector import Finding, Verdict, analyze  # noqa: E402
from .routine import Deviation, RoutineReport, analyze_routine, load_csv  # noqa: E402

__all__ = [
    "Deviation",
    "Finding",
    "RoutineReport",
    "Verdict",
    "analyze",
    "analyze_routine",
    "load_csv",
]
