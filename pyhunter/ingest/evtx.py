"""Ingestion des journaux Windows Security : .evtx natif (python-evtx) ou export XML.

Export XML conseillé sous Windows (PowerShell) :
    wevtutil qe Security /q:"*[System[(EventID=4624 or EventID=4625)]]" /f:xml > security.xml
(voir scripts/export_windows_logs.ps1)
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from ..models import Event

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
RDP_LOGON_TYPES = {"3", "10"}   # 10 = RemoteInteractive (RDP), 3 = réseau (RDP avec NLA)


def _ts(system_time: str) -> float:
    s = system_time.replace("Z", "+00:00")
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _event_from_xml(elem: ET.Element) -> Event | None:
    eid = (elem.findtext("e:System/e:EventID", namespaces=NS) or "").strip()
    if eid not in ("4624", "4625"):
        return None
    tc = elem.find("e:System/e:TimeCreated", NS)
    if tc is None:
        return None
    data = {d.get("Name"): (d.text or "") for d in elem.findall("e:EventData/e:Data", NS)}
    ip = data.get("IpAddress", "").strip()
    if ip in ("", "-", "::1", "127.0.0.1"):
        return None            # ouverture de session locale : hors périmètre brute force réseau
    ltype = data.get("LogonType", "").strip()
    service = "rdp" if ltype in RDP_LOGON_TYPES else "windows"
    kind = "auth_failure" if eid == "4625" else "auth_success"
    return Event(_ts(tc.get("SystemTime", "")), "evtx", kind, ip, "", 3389, service,
                 user=data.get("TargetUserName", ""),
                 raw=f"EventID={eid} LogonType={ltype} User={data.get('TargetUserName','')} IP={ip}")


def _iter_xml_text(text: str) -> Iterator[ET.Element]:
    text = re.sub(r"<\?xml[^>]*\?>", "", text)
    root = ET.fromstring(f"<Events>{text}</Events>")
    yield from root.iter("{%s}Event" % NS["e"])


def read_evtx(path: str | Path) -> Iterator[Event]:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"journal introuvable : {p}")
    if p.suffix.lower() == ".evtx":
        try:
            from Evtx.Evtx import Evtx
        except ImportError as exc:
            raise RuntimeError("lecture .evtx native : pip install python-evtx "
                               "(ou exporter en XML avec wevtutil)") from exc
        with Evtx(str(p)) as log:
            for record in log.records():
                for el in _iter_xml_text(record.xml()):
                    ev = _event_from_xml(el)
                    if ev:
                        yield ev
        return
    for el in _iter_xml_text(p.read_text(encoding="utf-8", errors="replace")):
        ev = _event_from_xml(el)
        if ev:
            yield ev
