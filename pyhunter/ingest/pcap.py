"""Ingestion PCAP/PCAPNG avec scapy (lecture en flux, faible mémoire)."""
from __future__ import annotations

from pathlib import Path
from typing import Iterator

from ..models import Event


def read_pcap(path: str | Path) -> Iterator[Event]:
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.inet import IP, TCP
    from scapy.layers.inet6 import IPv6
    from scapy.utils import PcapReader

    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"capture introuvable : {p}")
    with PcapReader(str(p)) as reader:
        for pkt in reader:
            ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
            if ip is None:
                continue
            ts = float(pkt.time)
            src, dst = str(ip.src), str(ip.dst)
            tcp = pkt.getlayer(TCP)
            # SYN pur : drapeau S sans ACK (signature d'un scan SYN)
            if tcp is not None and (int(tcp.flags) & 0x12) == 0x02:
                yield Event(ts, "pcap", "tcp_syn", src, dst, int(tcp.dport),
                            "tcp", raw=f"SYN {src} -> {dst}:{int(tcp.dport)}")
                continue
            dns = pkt.getlayer(DNS)
            if dns is not None and dns.qr == 0 and pkt.haslayer(DNSQR):
                q = pkt[DNSQR].qname
                name = (q.decode("utf-8", "replace") if isinstance(q, bytes) else str(q)).rstrip(".")
                yield Event(ts, "pcap", "dns_query", src, dst, 53, "dns",
                            query=name.lower(), raw=f"DNS {src} -> {dst} A? {name}")
