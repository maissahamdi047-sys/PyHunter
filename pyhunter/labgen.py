"""Générateur de données de laboratoire SYNTHÉTIQUES (aucun trafic réel).

Produit un scénario d'attaque reproductible (graine fixe) :
  09:00-09:30  trafic normal (web, DNS légitimes, quelques erreurs de frappe SSH/RDP)
  09:05:00     scan de ports SYN depuis 203.0.113.45 vers le serveur 192.168.56.10
  09:07:00     brute force SSH depuis 198.51.100.23, suivi d'une connexion réussie (compromission)
  09:10:00     brute force RDP depuis 203.0.113.99 (événements Windows 4625 puis 4624)
  09:12:00     DGA : le poste 192.168.56.20 résout des noms pseudo-aléatoires
  09:18:00     tunnel DNS : le poste 192.168.56.31 exfiltre via de longs sous-domaines
Les adresses 203.0.113.0/24 et 198.51.100.0/24 sont réservées à la documentation (RFC 5737),
les domaines en .test sont réservés (RFC 6761) : rien ne peut atteindre Internet.
"""
from __future__ import annotations

import base64
import json
import random
import time
from datetime import datetime, timezone
from pathlib import Path

BASE = datetime(2026, 11, 27, 9, 0, 0, tzinfo=timezone.utc).timestamp()
SERVEUR, CLIENT, CLIENT2, DNS_SRV = "192.168.56.10", "192.168.56.20", "192.168.56.31", "192.168.56.2"
SCANNER, SSH_ATT, RDP_ATT = "203.0.113.45", "198.51.100.23", "203.0.113.99"


def _pcap(path: Path, rnd: random.Random) -> int:
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.utils import wrpcap

    pkts = []

    def add(pkt, t):
        pkt.time = BASE + t
        pkts.append(pkt)

    def syn(src, dst, dport, t):
        add(IP(src=src, dst=dst) / TCP(sport=rnd.randint(30000, 60000), dport=dport, flags="S"), t)

    def dns(src, name, t):
        add(IP(src=src, dst=DNS_SRV) / UDP(sport=rnd.randint(30000, 60000), dport=53)
            / DNS(rd=1, qd=DNSQR(qname=name)), t)

    for i in range(20):                                     # trafic web normal
        syn(CLIENT, SERVEUR, rnd.choice([80, 443]), 5 + i * 90)
    for i, n in enumerate(["www.microsoft.com", "update.microsoft.com", "github.com", "www.google.com",
                           "tek-up.de", "outlook.office.com", "a1b2c3d4e5f6a7b8c9.akamaiedge.net",
                           "dsce9x7k2m4p1q8w3z.cloudfront.net"]):
        for k in range(3):
            dns(CLIENT, n, 20 + i * 40 + k * 7)
    ports = sorted(set(range(1, 101)) | {135, 139, 443, 445, 3389, 8080})
    for i, port in enumerate(ports):                        # scan SYN : ~20 paquets/s
        syn(SCANNER, SERVEUR, port, 300 + i * 0.05)
    alpha = "abcdefghijklmnopqrstuvwxyz0123456789"
    for i in range(14):                                     # DGA
        label = "".join(rnd.choice(alpha) for _ in range(rnd.randint(16, 22)))
        dns(CLIENT, f"{label}.dga-lab.test", 720 + i * 8)
    for i in range(12):                                     # tunnel DNS (charge utile base32)
        payload = base64.b32encode(rnd.randbytes(30)).decode().rstrip("=").lower()
        dns(CLIENT2, f"{payload}.tunnel-lab.test", 1080 + i * 2)
    pkts.sort(key=lambda p: p.time)
    wrpcap(str(path), pkts)
    return len(pkts)


def _auth_log(path: Path, rnd: random.Random) -> int:
    lines = []

    def log(t, msg, pid=None):
        dt = datetime.fromtimestamp(BASE + t, tz=timezone.utc)
        lines.append(f"{dt.strftime('%b')} {dt.day:2d} {dt.strftime('%H:%M:%S')} srv-linux sshd[{pid or rnd.randint(1000, 9999)}]: {msg}")

    log(72, f"Accepted publickey for maissa from {CLIENT} port 51122 ssh2: RSA SHA256:demo")
    for i in range(3):                                      # fautes de frappe : sous le seuil
        log(120 + i * 6, f"Failed password for maissa from {CLIENT} port {50000 + i} ssh2")
    log(150, f"Accepted password for maissa from {CLIENT} port 50004 ssh2")
    users = ["root", "admin", "test", "ubuntu", "oracle", "postgres", "user", "pi"]
    for i in range(45):                                     # brute force : 45 essais en ~50 s
        u = users[i % len(users)]
        t = 420 + i * 1.1
        if u != "root":
            log(t, f"Invalid user {u} from {SSH_ATT} port {41000 + i}")
            log(t + 0.1, f"Failed password for invalid user {u} from {SSH_ATT} port {41000 + i} ssh2")
        else:
            log(t, f"Failed password for root from {SSH_ATT} port {41000 + i} ssh2")
    log(472, f"Accepted password for admin from {SSH_ATT} port 41999 ssh2")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(lines)


def _evtx_xml(path: Path, rnd: random.Random) -> int:
    evs = []

    def ev(t, eid, user, ltype, ip):
        ts = datetime.fromtimestamp(BASE + t, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "00Z"
        evs.append(
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
            f'<Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>{eid}</EventID>'
            f'<TimeCreated SystemTime="{ts}"/><Computer>WIN-SRV01</Computer></System><EventData>'
            f'<Data Name="TargetUserName">{user}</Data><Data Name="LogonType">{ltype}</Data>'
            f'<Data Name="IpAddress">{ip}</Data></EventData></Event>')

    ev(30, 4624, "maissa", 2, "-")                          # ouverture locale normale
    for i in range(3):                                      # erreurs de mot de passe : sous le seuil
        ev(200 + i * 9, 4625, "maissa", 3, "192.168.56.30")
    ev(240, 4624, "maissa", 3, "192.168.56.30")
    users = ["Administrator", "admin", "support", "backup"]
    for i in range(30):                                     # brute force RDP : 30 essais en ~45 s
        ev(600 + i * 1.5, 4625, users[i % 4] if i % 7 == 0 else "Administrator", 3, RDP_ATT)
    ev(652, 4624, "Administrator", 10, RDP_ATT)
    path.write_text("\n".join(evs) + "\n", encoding="utf-8")
    return len(evs)


def _demo_cache(path: Path) -> None:
    now = time.time()
    e = lambda t, v, mal, pays, own: (f"{t}:{v}", {
        "verdict": "malveillant", "malicious": mal, "suspicious": 2, "harmless": 55,
        "reputation": -40, "pays": pays, "proprietaire": own,
        "source": "demo-synthétique (valeurs fictives)", "permanent": True, "cached_at": now})
    data = dict([e("ip", SCANNER, 14, "XX", "AS-DEMO-1"), e("ip", SSH_ATT, 21, "XX", "AS-DEMO-2"),
                 e("ip", RDP_ATT, 9, "XX", "AS-DEMO-3"), e("domain", "dga-lab.test", 18, "", ""),
                 e("domain", "tunnel-lab.test", 11, "", "")])
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def generate(out: Path) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    rnd = random.Random(42)
    n = {"pcap": _pcap(out / "lab_attaque.pcap", rnd), "auth": _auth_log(out / "auth.log", rnd),
         "evtx": _evtx_xml(out / "security_events.xml", rnd)}
    _demo_cache(out / "vt_cache_demo.json")
    print(f"[lab] {n['pcap']} paquets, {n['auth']} lignes auth.log, {n['evtx']} événements Windows -> {out.resolve()}")
    d = lambda f: str(out / f)                      # séparateur adapté à l'OS (\\ Windows, / Linux)
    print(f"Analyse :\n  python -m pyhunter analyze --pcap {d('lab_attaque.pcap')} --auth-log {d('auth.log')} "
          f"--annee 2026 --evtx {d('security_events.xml')} --cache {d('vt_cache_demo.json')} --offline --out rapport")
    return n
