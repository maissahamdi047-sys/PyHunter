"""Exports opérationnels : liste de blocage, script de confinement (dry-run) et JSON pour SOAR.

PyHunter n'applique JAMAIS d'action lui-même : il prépare des artefacts que l'analyste relit.
Toutes les valeurs écrites dans un script sont validées (ipaddress / regex) avant écriture.
"""
from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path

from . import __version__
from .enrich import est_interne
from .models import Alert, iso, niveau

_DOMAINE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def _ip_valide(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def _verdict(a: Alert, value: str) -> str:
    for i in a.iocs:
        if i.get("value") == value:
            return i.get("enrichissement", {}).get("verdict", "non enrichi")
    return "non enrichi"


def build_containment(alerts: list[Alert]) -> dict:
    """Trie les IOC en : IP externes à bloquer, domaines à bloquer, postes internes à isoler."""
    ips, domaines, hotes = {}, {}, {}
    for a in alerts:
        if _ip_valide(a.src_ip):
            if est_interne(a.src_ip):
                if "Command" in a.kill_chain:                       # poste qui parle au C2
                    hotes.setdefault(a.src_ip, []).append(a.id)
            elif _verdict(a, a.src_ip) != "propre":
                ips.setdefault(a.src_ip, []).append(a.id)
        for i in a.iocs:
            v = str(i.get("value", "")).lower()
            if i.get("type") == "domain" and _DOMAINE.match(v) \
                    and i.get("enrichissement", {}).get("verdict") != "propre":
                domaines.setdefault(v, []).append(a.id)
    return {"ip_a_bloquer": ips, "domaines_a_bloquer": domaines, "hotes_a_isoler": hotes}


def write_blocklist(alerts: list[Alert], path: Path) -> dict:
    c = build_containment(alerts)
    lines = [f"# PyHunter {__version__} — liste de blocage (à relire avant application)",
             "# Format : valeur  # alertes liées", "", "[IP externes]"]
    lines += [f"{k}  # {', '.join(v)}" for k, v in sorted(c["ip_a_bloquer"].items())]
    lines += ["", "[Domaines]"] + [f"{k}  # {', '.join(v)}" for k, v in sorted(c["domaines_a_bloquer"].items())]
    lines += ["", "[Postes internes à isoler et analyser]"]
    lines += [f"{k}  # {', '.join(v)}" for k, v in sorted(c["hotes_a_isoler"].items())]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return c


def write_firewall_script(alerts: list[Alert], path: Path) -> None:
    """Script PowerShell de confinement. DRY-RUN par défaut : il faut passer -Apply."""
    c = build_containment(alerts)
    body = [
        "<#",
        f" PyHunter {__version__} — script de CONFINEMENT généré automatiquement.",
        " Mode simulation par défaut : n'affiche que les commandes. Utiliser -Apply (PowerShell",
        " administrateur, VM de laboratoire) après relecture par l'analyste.",
        "#>",
        "param([switch]$Apply)",
        "function Run($msg, [scriptblock]$cmd) {",
        "  if ($Apply) { Write-Host \"[APPLIQUÉ] $msg\" -ForegroundColor Green; & $cmd }",
        "  else        { Write-Host \"[DRY-RUN ] $msg\" -ForegroundColor Yellow }",
        "}",
        "",
    ]
    for ip, ids in sorted(c["ip_a_bloquer"].items()):
        body.append(f"Run 'Bloquer {ip} ({', '.join(ids)})' {{ New-NetFirewallRule -DisplayName 'PyHunter block {ip}' "
                    f"-Direction Inbound -RemoteAddress {ip} -Action Block | Out-Null }}")
    for d, ids in sorted(c["domaines_a_bloquer"].items()):
        body.append(f"Run 'Neutraliser {d} ({', '.join(ids)})' {{ Add-Content "
                    f"$env:windir\\System32\\drivers\\etc\\hosts '0.0.0.0 {d}' }}")
    for h, ids in sorted(c["hotes_a_isoler"].items()):
        body.append(f"Write-Host '[MANUEL  ] Isoler le poste {h} du réseau et l''analyser ({', '.join(ids)})' "
                    "-ForegroundColor Cyan")
    path.write_text("\r\n".join(body) + "\r\n", encoding="utf-8-sig")


def write_firewall_script_sh(alerts: list[Alert], path: Path) -> None:
    """Équivalent Linux (RHEL : firewalld). DRY-RUN par défaut : il faut passer --apply."""
    c = build_containment(alerts)
    b = ["#!/usr/bin/env bash",
         f"# PyHunter {__version__} — script de CONFINEMENT (RHEL / firewalld) généré automatiquement.",
         "# Simulation par défaut : n'affiche que les commandes. Relire puis lancer avec --apply (root, VM de labo).",
         "APPLY=0; [ \"$1\" = \"--apply\" ] && APPLY=1",
         "run() { # $1 = description, $2 = commande",
         "  if [ $APPLY -eq 1 ]; then echo \"[APPLIQUÉ] $1\"; eval \"$2\"; else echo \"[DRY-RUN ] $1\"; fi; }",
         ""]
    for ip, ids in sorted(c["ip_a_bloquer"].items()):
        fam = "ipv6" if ":" in ip else "ipv4"
        b.append(f"run 'Bloquer {ip} ({', '.join(ids)})' "
                 f"'firewall-cmd --add-rich-rule=\"rule family={fam} source address={ip} drop\"'")
    for d, ids in sorted(c["domaines_a_bloquer"].items()):
        b.append(f"run 'Neutraliser {d} ({', '.join(ids)})' 'echo \"0.0.0.0 {d}\" >> /etc/hosts'")
    for h, ids in sorted(c["hotes_a_isoler"].items()):
        b.append(f"echo '[MANUEL  ] Isoler le poste {h} du réseau et l analyser ({', '.join(ids)})'")
    b += ["[ $APPLY -eq 1 ] && echo \"Règles temporaires (non permanentes). Pour persister : firewall-cmd --runtime-to-permanent\""]
    path.write_text("\n".join(b) + "\n", encoding="utf-8", newline="\n")
    path.chmod(0o755)


def write_soar(alerts: list[Alert], path: Path) -> None:
    """Alertes au format JSON simple, prêtes pour un webhook SOAR (fil rouge du module)."""
    payload = [{
        "alert_id": a.id, "type": "network-detection", "source_tool": f"PyHunter {__version__}",
        "rule_id": a.rule_id, "title": a.titre, "severity": a.severite,
        "risk_score": a.score, "risk_level": niveau(a.score),
        "src_ip": a.src_ip, "first_seen": iso(a.start), "last_seen": iso(a.end),
        "mitre_attack": a.attack, "kill_chain": a.kill_chain,
        "observables": [{"type": i["type"], "value": i["value"],
                         "verdict": i.get("enrichissement", {}).get("verdict", "non enrichi")} for i in a.iocs],
    } for a in alerts]
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
