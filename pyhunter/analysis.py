"""Analyse de second niveau : score de risque expliqué, Kill Chain, dossiers par source, récit.

Rien ici n'est exigé pour détecter : ces calculs transforment une liste d'alertes brutes
en une lecture « analyste SOC » (priorisation, corrélation, scénario d'attaque).
"""
from __future__ import annotations

from collections import defaultdict
from typing import Iterable

from .enrich import est_interne
from .models import Alert, iso, niveau, sev_rank

# Cyber Kill Chain (Lockheed Martin) : clé technique -> libellé affiché
KILL_CHAIN = [
    ("Reconnaissance", "Reconnaissance"),
    ("Weaponization", "Armement"),
    ("Delivery", "Livraison"),
    ("Exploitation", "Exploitation"),
    ("Installation", "Installation"),
    ("Command & Control", "Commande & contrôle"),
    ("Actions on Objectives", "Actions sur objectifs"),
]
_BASE = {"faible": 20, "moyenne": 40, "haute": 60, "critique": 75}
_ORDRE_VERDICT = {"malveillant": 3, "suspect": 2, "inconnu": 1, "propre": 0}


def _verdicts(a: Alert) -> list[str]:
    return [i.get("enrichissement", {}).get("verdict", "") for i in a.iocs]


def score_alert(a: Alert) -> tuple[int, list[str]]:
    """Score 0-100 expliqué : chaque point ajouté est justifié (traçabilité)."""
    pts = _BASE.get(a.severite, 20)
    why = [f"Sévérité de la règle « {a.severite} » : base {pts}"]
    v = _verdicts(a)
    if "malveillant" in v:
        pts += 10
        why.append("+10 : IOC confirmé malveillant par la Threat Intelligence")
    elif "suspect" in v:
        pts += 5
        why.append("+5 : IOC jugé suspect par la Threat Intelligence")
    if a.details.get("succes_apres_echecs"):
        pts += 5
        why.append("+5 : ouverture de session réussie après les échecs (compromission probable)")
    if "tunnel" in str(a.details.get("profil", "")):
        pts += 5
        why.append("+5 : tunnel DNS probable (exfiltration)")
    if "Command" in a.kill_chain and est_interne(a.src_ip):
        pts += 5
        why.append("+5 : poste interne communiquant avec une infrastructure C2 probable")
    if "password spraying" in str(a.details.get("profil", "")):
        pts += 3
        why.append("+3 : password spraying (ciblage large de comptes)")
    pts = min(pts, 100)
    why.append(f"= {pts}/100 → niveau {niveau(pts)}")
    return pts, why


def score_all(alerts: Iterable[Alert]) -> None:
    for a in alerts:
        a.score, a.score_detail = score_alert(a)


def kill_chain_coverage(alerts: list[Alert]) -> list[dict]:
    cov = []
    for cle, label in KILL_CHAIN:
        ids = [a.id for a in alerts if a.kill_chain == cle]
        cov.append({"phase": cle, "libelle": label, "alertes": ids, "couverte": bool(ids)})
    return cov


def global_score(alerts: list[Alert]) -> dict:
    if not alerts:
        return {"score": 0, "niveau": "faible", "explication": ["Aucune alerte : aucune activité malveillante détectée."]}
    top = max(alerts, key=lambda a: a.score)
    phases = sum(1 for c in kill_chain_coverage(alerts) if c["couverte"])
    bonus = min(10, 3 * max(phases - 1, 0))
    total = min(100, top.score + bonus)
    ex = [f"Alerte la plus grave : {top.id} ({top.titre}) = {top.score}/100"]
    if bonus:
        ex.append(f"+{bonus} : {phases} phases de la Kill Chain couvertes (attaque structurée)")
    ex.append(f"= {total}/100 → niveau {niveau(total)}")
    return {"score": total, "niveau": niveau(total), "explication": ex}


def profiles(alerts: list[Alert]) -> list[dict]:
    """Un « dossier » par adresse source : tout ce qu'on sait d'elle, corrélé."""
    by: dict[str, list[Alert]] = defaultdict(list)
    for a in alerts:
        by[a.src_ip].append(a)
    out = []
    for ip, al in by.items():
        verdicts = [v for a in al for i in a.iocs if i.get("value") == ip
                    for v in [i.get("enrichissement", {}).get("verdict", "")] if v]
        verdicts.sort(key=lambda v: -_ORDRE_VERDICT.get(v, -1))
        out.append({
            "ip": ip, "interne": est_interne(ip),
            "alertes": [a.id for a in al],
            "regles": sorted({a.rule_id for a in al}),
            "phases": [a.kill_chain for a in sorted(al, key=lambda x: x.start) if a.kill_chain],
            "techniques": sorted({t for a in al for t in a.attack}),
            "severite_max": max((a.severite for a in al), key=sev_rank),
            "score": max(a.score for a in al),
            "premier": iso(min(a.start for a in al)), "dernier": iso(max(a.end for a in al)),
            "verdict_ti": verdicts[0] if verdicts else "non enrichi",
            "role": "poste interne suspect" if est_interne(ip) else "source externe hostile",
        })
    out.sort(key=lambda p: (-p["score"], p["ip"]))
    return out


def narrative(alerts: list[Alert]) -> list[str]:
    """Récit chronologique lisible (une phrase par étape) + conclusion."""
    if not alerts:
        return ["Aucune activité suspecte détectée dans les données analysées."]
    steps = []
    for a in sorted(alerts, key=lambda x: x.start):
        who = ("le poste interne " if est_interne(a.src_ip) else "la source externe ") + a.src_ip
        extra = ""
        if a.details.get("succes_apres_echecs"):
            extra = " — puis une connexion réussie : compte compromis"
        elif a.details.get("type_scan"):
            extra = f" — {a.details.get('ports_distincts')} ports sondés"
        steps.append(f"{iso(a.start)[11:19]}Z · {who} : {a.titre} ({a.count} évts){extra}.")
    cov = [c for c in kill_chain_coverage(alerts) if c["couverte"]]
    labels = " → ".join(c["libelle"] for c in cov)
    steps.append(f"Phases de la Kill Chain observées : {labels}." if cov else "")
    return [s for s in steps if s]
