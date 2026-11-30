"""Chargement et validation des règles YAML (séparées du code)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .models import SEVERITES

METRIQUES = {"echecs_auth": "brute_force",
             "ports_distincts": "port_scan",
             "entropie_dns": "dns_entropy"}
_COND = re.compile(r"^\s*(\w+)\s*(>=|>|<=|<|==)\s*([0-9]+(?:\.[0-9]+)?)\s*$")
_DUREE = re.compile(r"^\s*(\d+)\s*(s|m|h)?\s*$")


class RuleError(ValueError):
    """Règle YAML invalide (message lisible pour l'analyste)."""


def parse_duration(value) -> int:
    m = _DUREE.match(str(value))
    if not m:
        raise RuleError(f"fenêtre de temps invalide : {value!r} (ex. 60s, 5m)")
    n, unit = int(m.group(1)), m.group(2) or "s"
    return n * {"s": 1, "m": 60, "h": 3600}[unit]


@dataclass
class Rule:
    id: str
    titre: str
    sources: list[str]
    metrique: str
    operateur: str
    seuil: float
    fenetre: int
    severite: str
    attack: list[str]
    kill_chain: str = ""
    service: str = ""
    description: str = ""
    reponse: list[str] = field(default_factory=list)
    options: dict = field(default_factory=dict)

    @property
    def detecteur(self) -> str:
        return METRIQUES[self.metrique]

    def atteint(self, valeur: float) -> bool:
        return {">=": valeur >= self.seuil, ">": valeur > self.seuil,
                "<=": valeur <= self.seuil, "<": valeur < self.seuil,
                "==": valeur == self.seuil}[self.operateur]


def _build(raw: dict, idx: int) -> Rule:
    if not isinstance(raw, dict):
        raise RuleError(f"règle n°{idx} : un objet YAML (clé: valeur) est attendu")
    rid = raw.get("id", f"#{idx}")
    for champ in ("id", "titre", "source", "condition", "fenetre", "severite", "attack"):
        if champ not in raw:
            raise RuleError(f"règle {rid} : champ obligatoire manquant « {champ} »")
    m = _COND.match(str(raw["condition"]))
    if not m:
        raise RuleError(f"règle {rid} : condition illisible {raw['condition']!r} "
                        "(format attendu : metrique >= valeur)")
    metrique, op, val = m.group(1), m.group(2), float(m.group(3))
    if metrique not in METRIQUES:
        raise RuleError(f"règle {rid} : métrique inconnue « {metrique} » "
                        f"(disponibles : {', '.join(METRIQUES)})")
    if raw["severite"] not in SEVERITES:
        raise RuleError(f"règle {rid} : sévérité « {raw['severite']} » invalide "
                        f"({', '.join(SEVERITES)})")
    sources = raw["source"] if isinstance(raw["source"], list) else [raw["source"]]
    attack = raw["attack"] if isinstance(raw["attack"], list) else [raw["attack"]]
    connus = {"pcap", "auth.log", "evtx"}
    for s in sources:
        if s not in connus:
            raise RuleError(f"règle {rid} : source « {s} » inconnue ({', '.join(sorted(connus))})")
    reserve = {"id", "titre", "source", "condition", "fenetre", "severite", "attack",
               "kill_chain", "service", "description", "reponse"}
    return Rule(
        id=str(raw["id"]), titre=str(raw["titre"]), sources=sources,
        metrique=metrique, operateur=op, seuil=val,
        fenetre=parse_duration(raw["fenetre"]), severite=raw["severite"],
        attack=[str(a) for a in attack], kill_chain=str(raw.get("kill_chain", "")),
        service=str(raw.get("service", "")), description=str(raw.get("description", "")),
        reponse=[str(x) for x in raw.get("reponse", [])],
        options={k: v for k, v in raw.items() if k not in reserve},
    )


def load_rules(path: str | Path) -> list[Rule]:
    p = Path(path)
    if not p.exists():
        raise RuleError(f"fichier de règles introuvable : {p}")
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise RuleError(f"YAML invalide dans {p.name} : {exc}") from exc
    if not isinstance(data, list) or not data:
        raise RuleError(f"{p.name} doit contenir une liste de règles")
    rules = [_build(r, i) for i, r in enumerate(data, 1)]
    ids = [r.id for r in rules]
    doublons = {i for i in ids if ids.count(i) > 1}
    if doublons:
        raise RuleError(f"identifiants de règle en double : {', '.join(sorted(doublons))}")
    return rules
