"""Settings, read from environment variables (and an optional local .env file).

The Shodan API key is only ever read from the environment (SHODAN_API_KEY).
Locally it can sit in a .env file, which is git-ignored.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_dotenv(path: Path | None = None) -> None:
    """Load KEY=VALUE lines from .env without overriding real env vars."""
    path = path or ROOT / ".env"
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def get_api_key() -> str | None:
    load_dotenv()
    key = os.environ.get("SHODAN_API_KEY", "").strip()
    return key or None


def _f(name: str, default: float) -> float:
    v = os.environ.get(name)
    return float(v) if v not in (None, "") else default


def _i(name: str, default: int) -> int:
    v = os.environ.get(name)
    return int(v) if v not in (None, "") else default


@dataclass
class Settings:
    data_dir: Path
    lists_dir: Path
    # An item is declared GONE once it has been missing this long since last seen.
    grace_hours: float = 22.0
    # FLAPPING = at least this many returns inside the window.
    flap_returns: int = 2
    flap_window_days: int = 30
    # Shodan data older than this counts as stale when explaining a drop.
    stale_days: int = 30
    # CIDRs with at most this many addresses are expanded to single IPs.
    cidr_expand_max: int = 16
    # Present IPs whose host details are refreshed per run (oldest first).
    details_rotate: int = 100
    # If a source suddenly returns fewer than this share of its previous
    # items, treat the read as suspect and don't mark anything missing.
    source_drop_ratio: float = 0.5
    # Hard cap on search pages per saved query (1 page = 100 hosts = 1 credit).
    query_max_pages_cap: int = 10

    @property
    def db_path(self) -> Path:
        return self.data_dir / "harness.db"

    @property
    def tracked_list_path(self) -> Path:
        return self.lists_dir / "tracked_ips.csv"

    @property
    def saved_queries_path(self) -> Path:
        return self.lists_dir / "saved_queries.csv"

    @classmethod
    def from_env(cls) -> "Settings":
        load_dotenv()
        return cls(
            data_dir=Path(os.environ.get("HARNESS_DATA_DIR") or ROOT / "data"),
            lists_dir=Path(os.environ.get("HARNESS_LISTS_DIR") or ROOT / "lists"),
            grace_hours=_f("HARNESS_GRACE_HOURS", 22.0),
            flap_returns=_i("HARNESS_FLAP_RETURNS", 2),
            flap_window_days=_i("HARNESS_FLAP_WINDOW_DAYS", 30),
            stale_days=_i("HARNESS_STALE_DAYS", 30),
            cidr_expand_max=_i("HARNESS_CIDR_EXPAND_MAX", 16),
            details_rotate=_i("HARNESS_DETAILS_ROTATE", 100),
            source_drop_ratio=_f("HARNESS_SOURCE_DROP_RATIO", 0.5),
            query_max_pages_cap=_i("HARNESS_QUERY_MAX_PAGES", 10),
        )
