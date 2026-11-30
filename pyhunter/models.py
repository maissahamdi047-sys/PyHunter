"""Modèles communs : schéma d'événement normalisé et alerte."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

SEVERITES = ["faible", "moyenne", "haute", "critique"]


def sev_rank(sev: str) -> int:
    return SEVERITES.index(sev) if sev in SEVERITES else 0


def niveau(score: int) -> str:
    """Seuils identiques au playbook SOAR (fil rouge) : <40 faible, 40-69 moyen, >=70 critique."""
    return "critique" if score >= 70 else "moyen" if score >= 40 else "faible"


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class Event:
    """Schéma commun produit par l'étape de normalisation."""
    ts: float                      # epoch UTC
    source: str                    # pcap | auth.log | evtx
    kind: str                      # tcp_syn | dns_query | auth_failure | auth_success
    src_ip: str = ""
    dst_ip: str = ""
    dst_port: int = 0
    service: str = ""              # ssh | rdp | windows | dns ...
    user: str = ""
    query: str = ""                # nom DNS demandé
    raw: str = ""                  # ligne/trame d'origine (preuve)


@dataclass
class Alert:
    id: str
    rule_id: str
    titre: str
    severite: str
    attack: list[str]
    kill_chain: str
    src_ip: str
    start: float
    end: float
    count: int
    sources: list[str]
    description: str = ""
    details: dict[str, Any] = field(default_factory=dict)
    evidence: list[str] = field(default_factory=list)
    iocs: list[dict[str, str]] = field(default_factory=list)
    reponse: list[str] = field(default_factory=list)
    score: int = 0                                   # score de risque 0-100 (voir analysis.py)
    score_detail: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "rule_id": self.rule_id, "titre": self.titre,
            "severite": self.severite, "attack": self.attack,
            "kill_chain": self.kill_chain, "src_ip": self.src_ip,
            "debut": iso(self.start), "fin": iso(self.end), "nombre": self.count,
            "sources": self.sources, "description": self.description,
            "details": self.details, "preuves": self.evidence,
            "iocs": self.iocs, "reponse": self.reponse,
            "score": self.score, "niveau": niveau(self.score),
            "score_detail": self.score_detail,
        }
