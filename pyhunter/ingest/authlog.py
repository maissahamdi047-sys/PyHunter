"""Ingestion de auth.log (sshd) : format syslog classique et ISO 8601."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from ..models import Event

_SYSLOG = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<rest>.*)$")
_ISO = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<rest>.*)$")
_FAIL = re.compile(r"Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
_OK = re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")


def _parse_ts(line: str, year: int):
    m = _ISO.match(line)
    if m:
        raw = m.group("ts").replace("Z", "+00:00")
        raw = re.sub(r"(\.\d{6})\d+", r"\1", raw)
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp(), m.group("rest")
    m = _SYSLOG.match(line)
    if m:
        dt = datetime.strptime(f"{year} {m['mon']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S")
        return dt.replace(tzinfo=timezone.utc).timestamp(), m.group("rest")
    return None, line


def read_auth_log(path: str | Path, year: int | None = None) -> Iterator[Event]:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"journal introuvable : {p}")
    year = year or datetime.now().year
    with p.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if "sshd" not in line:
                continue
            ts, rest = _parse_ts(line, year)
            if ts is None:
                continue
            m = _FAIL.search(rest)
            if m:
                yield Event(ts, "auth.log", "auth_failure", m["ip"], "", 22, "ssh",
                            user=m["user"], raw=line)
                continue
            m = _OK.search(rest)
            if m:
                yield Event(ts, "auth.log", "auth_success", m["ip"], "", 22, "ssh",
                            user=m["user"], raw=line)
