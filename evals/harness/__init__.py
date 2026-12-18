"""Local Refdesk evaluation runtime."""
import datetime as dt
from pathlib import Path

EVAL_ROOT = Path(__file__).resolve().parents[1]
SCENARIOS_DIR = EVAL_ROOT / "scenarios"
BASELINES_DIR = EVAL_ROOT / "baselines"
DEFAULT_NOW = dt.datetime(2026, 12, 15, 5, 30, tzinfo=dt.timezone.utc)


class HarnessError(RuntimeError):
    """The evaluation environment could not establish or grade a trial."""
