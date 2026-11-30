"""Moteur de détection : applique les règles YAML aux événements normalisés."""
from __future__ import annotations

import math
from collections import Counter, defaultdict
from typing import Iterable

from ..models import Alert, Event, iso, sev_rank
from ..rules import Rule
from .windows import find_episodes

_SLD2 = {"co.uk", "com.tn", "org.tn", "gov.tn", "com.au", "co.jp", "com.br"}


def shannon(text: str) -> float:
    if not text:
        return 0.0
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in Counter(text).values())


def split_domain(name: str) -> tuple[str, str]:
    """Retourne (sous-domaine, domaine de base) : a.b.evil.com -> ('a.b', 'evil.com')."""
    labels = [l for l in name.lower().strip(".").split(".") if l]
    if len(labels) < 2:
        return "", name.lower()
    k = 3 if ".".join(labels[-2:]) in _SLD2 else 2
    base = ".".join(labels[-k:])
    sub = ".".join(labels[:-k])
    return sub, base


def _evidence(events: list[Event], n: int = 6) -> list[str]:
    from ..models import iso as _iso
    sel = events if len(events) <= n else events[: n - 1] + events[-1:]
    out = [f"[{_iso(e.ts)}] {e.raw}" for e in sel]
    if len(events) > n:
        out.insert(n - 1, f"... ({len(events) - n} événements intermédiaires omis) ...")
    return out


# ---------------------------------------------------------------- scan de ports
def _port_scan(events: list[Event], rule: Rule) -> list[Alert]:
    syns = [e for e in events if e.kind == "tcp_syn" and e.source in rule.sources]
    by_src: dict[str, list[Event]] = defaultdict(list)
    for e in syns:
        by_src[e.src_ip].append(e)
    alerts = []
    for src, evs in by_src.items():
        evs.sort(key=lambda e: e.ts)
        for a, b in find_episodes(evs, rule.fenetre, rule.atteint,
                                  lambda i, e: (e.dst_ip, e.dst_port)):
            ep = evs[a:b + 1]
            hosts = sorted({e.dst_ip for e in ep})
            ports = sorted({e.dst_port for e in ep})
            kind = "vertical (un hôte, plusieurs ports)" if len(hosts) == 1 else \
                   "horizontal/mixte (plusieurs hôtes)"
            dur = max(ep[-1].ts - ep[0].ts, 0.001)
            alerts.append(Alert(
                id="", rule_id=rule.id, titre=rule.titre, severite=rule.severite,
                attack=list(rule.attack), kill_chain=rule.kill_chain, src_ip=src,
                start=ep[0].ts, end=ep[-1].ts, count=len(ep), sources=["pcap"],
                description=rule.description,
                details={"type_scan": kind, "cibles": hosts[:10],
                         "ports_distincts": len(ports), "ports_exemple": ports[:20],
                         "debit_syn_par_s": round(len(ep) / dur, 1)},
                evidence=_evidence(ep), iocs=[{"type": "ip", "value": src}],
                reponse=list(rule.reponse)))
    return alerts


# ------------------------------------------------------------------ brute force
def _brute_force(events: list[Event], rule: Rule) -> list[Alert]:
    def keep(e: Event) -> bool:
        return e.source in rule.sources and (not rule.service or e.service == rule.service)
    fails = [e for e in events if e.kind == "auth_failure" and keep(e)]
    succ = [e for e in events if e.kind == "auth_success" and keep(e)]
    by_src: dict[str, list[Event]] = defaultdict(list)
    for e in fails:
        by_src[e.src_ip].append(e)
    alerts = []
    for src, evs in by_src.items():
        evs.sort(key=lambda e: e.ts)
        for a, b in find_episodes(evs, rule.fenetre, rule.atteint, lambda i, e: i):
            ep = evs[a:b + 1]
            users = Counter(e.user for e in ep)
            sev, attack = rule.severite, list(rule.attack)
            details = {"service": rule.service or ep[0].service,
                       "comptes_cibles": dict(users.most_common(8)),
                       "comptes_distincts": len(users),
                       "echecs_par_minute": round(len(ep) / max((ep[-1].ts - ep[0].ts) / 60, 1 / 60), 1)}
            desc = rule.description
            if len(users) >= 5 and len(ep) / len(users) < 5:
                details["profil"] = "password spraying (peu d'essais par compte, beaucoup de comptes)"
                attack.append("T1110.003")
            ok = [s for s in succ if s.src_ip == src and ep[0].ts <= s.ts <= ep[-1].ts + 300]
            if ok:
                sev = "critique"
                attack.append("T1078")
                details["succes_apres_echecs"] = [{"compte": s.user, "heure": iso(s.ts)} for s in ok[:3]]
                desc += " ATTENTION : une ouverture de session réussie suit les échecs -> compromission probable."
            alerts.append(Alert(
                id="", rule_id=rule.id, titre=rule.titre, severite=sev, attack=attack,
                kill_chain=rule.kill_chain, src_ip=src, start=ep[0].ts, end=ep[-1].ts,
                count=len(ep), sources=list(rule.sources), description=desc.strip(),
                details=details, evidence=_evidence(ep + ok[:1]),
                iocs=[{"type": "ip", "value": src}], reponse=list(rule.reponse)))
    return alerts


# --------------------------------------------------------------------- DNS
def _dns(events: list[Event], rule: Rule) -> list[Alert]:
    min_len = int(rule.options.get("min_longueur", 10))
    min_req = int(rule.options.get("min_requetes", 3))
    blanche = [d.lower() for d in rule.options.get("liste_blanche", [])]
    groups: dict[tuple[str, str], list[tuple[Event, float, str]]] = defaultdict(list)
    for e in events:
        if e.kind != "dns_query" or e.source not in rule.sources:
            continue
        sub, base = split_domain(e.query)
        if not sub or any(base == w or base.endswith("." + w) for w in blanche):
            continue
        flat = sub.replace(".", "")
        if len(flat) < min_len:
            continue
        ent = shannon(flat)
        if rule.atteint(ent):
            groups[(e.src_ip, base)].append((e, ent, sub))
    alerts = []
    for (src, base), items in groups.items():
        items.sort(key=lambda t: t[0].ts)
        evs = [t[0] for t in items]
        for a, b in find_episodes(evs, rule.fenetre, lambda n: n >= min_req, lambda i, e: i):
            sel = items[a:b + 1]
            ep = [t[0] for t in sel]
            ents = [t[1] for t in sel]
            lens = [len(t[2]) for t in sel]
            tunnel = max(lens) >= 40
            alerts.append(Alert(
                id="", rule_id=rule.id, titre=rule.titre, severite=rule.severite,
                attack=list(rule.attack) + (["T1048"] if tunnel else []),
                kill_chain=rule.kill_chain, src_ip=src, start=ep[0].ts, end=ep[-1].ts,
                count=len(ep), sources=["pcap"], description=rule.description,
                details={"domaine": base, "poste_emetteur": src,
                         "entropie_moyenne": round(sum(ents) / len(ents), 2),
                         "entropie_max": round(max(ents), 2),
                         "sous_domaines_distincts": len({t[2] for t in sel}),
                         "longueur_max_sous_domaine": max(lens),
                         "profil": "tunnel DNS probable (labels très longs)" if tunnel
                                   else "DGA probable (labels pseudo-aléatoires)"},
                evidence=_evidence(ep), iocs=[{"type": "domain", "value": base}],
                reponse=list(rule.reponse)))
    return alerts


_DISPATCH = {"port_scan": _port_scan, "brute_force": _brute_force, "dns_entropy": _dns}


def run_detection(events: Iterable[Event], rules: list[Rule]) -> list[Alert]:
    evs = sorted(events, key=lambda e: e.ts)
    alerts: list[Alert] = []
    for rule in rules:
        alerts.extend(_DISPATCH[rule.detecteur](evs, rule))
    alerts.sort(key=lambda a: (a.start, -sev_rank(a.severite)))
    for i, a in enumerate(alerts, 1):
        a.id = f"A-{i:03d}"
    return alerts
