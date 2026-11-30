"""Interface en ligne de commande de PyHunter."""
from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path

from . import __version__
from .detectors import run_detection
from .export import write_blocklist, write_firewall_script, write_firewall_script_sh, write_soar
from .models import SEVERITES, sev_rank
from .enrich import enrich_alerts
from .ingest import read_auth_log, read_evtx, read_pcap
from .report import build_report, write_html, write_json
from .rules import RuleError, load_rules

DEFAULT_RULES = Path(__file__).resolve().parent.parent / "rules" / "default_rules.yml"


BANNER = r"""
  ___       _  _             _
 | _ \_  _ | || |_  _ _ _  | |_ ___ _ _
 |  _/ || || __ | || | ' \ |  _/ -_) '_|
 |_|  \_, ||_||_|\_,_|_||_| \__\___|_|
      |__/   chasse aux menaces PCAP & journaux  ·  v{v}
"""
_ANSI = {"critique": "1;97;41", "haute": "1;31", "moyenne": "1;33", "faible": "1;34", "ok": "32", "dim": "2"}


def _color(txt: str, key: str) -> str:
    """Couleurs ANSI uniquement sur un vrai terminal (et si NO_COLOR n'est pas défini)."""
    import os
    if os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return txt
    return f"\033[{_ANSI[key]}m{txt}\033[0m"


def _utf8_console() -> None:
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8")     # consoles Windows (cp1252)
        except Exception:
            pass


def cmd_analyze(a: argparse.Namespace) -> int:
    print(_color(BANNER.format(v=__version__), "dim"))
    if not (a.pcap or a.auth_log or a.evtx):
        print("Erreur : fournir au moins --pcap, --auth-log ou --evtx", file=sys.stderr)
        return 1
    try:
        rules = load_rules(a.rules)
    except RuleError as exc:
        print(f"Erreur de règle : {exc}", file=sys.stderr)
        return 1
    events, fichiers = [], []
    try:
        for path, reader, kw in ((a.pcap, read_pcap, {}), (a.auth_log, read_auth_log, {"year": a.annee}),
                                 (a.evtx, read_evtx, {})):
            if path:
                n0 = len(events)
                events.extend(reader(path, **kw))
                fichiers.append(Path(path).name)
                print(f"[ingestion] {Path(path).name} : {len(events) - n0} événement(s) normalisé(s)")
    except (FileNotFoundError, RuntimeError, OSError, ValueError) as exc:
        print(f"Erreur de lecture : {exc}", file=sys.stderr)
        return 1
    if not events:
        print("Aucun événement exploitable dans les fichiers fournis.", file=sys.stderr)

    alerts = run_detection(events, rules)
    print(f"[détection] {len(rules)} règle(s) appliquée(s) -> {len(alerts)} alerte(s)")
    stats = enrich_alerts(alerts, cache_path=a.cache, offline=a.offline, api_key=a.vt_key,
                          log=print)
    print(f"[enrichissement] mode {stats['mode']} · cache {stats['cache']} · API {stats['api']} · erreurs {stats['erreurs']}")

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    meta = {"fichiers": fichiers, "regles": [r.id for r in rules], "enrichissement": stats,
            "evenements_analyses": len(events)}
    report = build_report(alerts, meta)
    formats = {f.strip() for f in a.format.split(",")}
    if "all" in formats:
        formats = {"html", "json", "blocklist", "soar"}
    inconnus = formats - {"html", "json", "blocklist", "soar"}
    if inconnus:
        print(f"Erreur : format inconnu {', '.join(sorted(inconnus))} (html, json, blocklist, soar, all)",
              file=sys.stderr)
        return 1
    if "blocklist" in formats:
        write_blocklist(alerts, out / "blocklist.txt")
        write_firewall_script(alerts, out / "confinement.ps1")
        write_firewall_script_sh(alerts, out / "confinement.sh")
    if "soar" in formats:
        write_soar(alerts, out / "alertes_soar.json")
    if "json" in formats:
        write_json(report, out / "rapport.json")
    if "html" in formats:
        write_html(report, alerts, out / "rapport.html")
    for al in alerts:
        tag = _color(f"[{al.severite.upper():8}]", al.severite)
        print(f"  {al.id} {tag} {al.rule_id:7} {al.src_ip:15} risque {al.score:3}/100  {al.titre} ({al.count} évts)")
    g = report["score_global"]
    print(f"[synthèse] risque global {g['score']}/100 ({g['niveau']}) · "
          f"{sum(1 for c in report['kill_chain'] if c['couverte'])}/7 phases Kill Chain couvertes")
    print(f"[rapport] {out.resolve()}")
    if a.fail_on and any(sev_rank(x.severite) >= sev_rank(a.fail_on) for x in alerts):
        print(f"[fail-on] alerte de sévérité >= {a.fail_on} : code de sortie 2", file=sys.stderr)
        return 2
    return 0


def cmd_rules(a: argparse.Namespace) -> int:
    """Valide et affiche les règles YAML (utile avant une analyse ou une soutenance)."""
    try:
        rules = load_rules(a.rules)
    except RuleError as exc:
        print(f"Erreur de règle : {exc}", file=sys.stderr)
        return 1
    print(f"{len(rules)} règle(s) valide(s) dans {Path(a.rules).name}\n")
    print(f"{'ID':8} {'SÉVÉRITÉ':9} {'SOURCE':9} {'CONDITION':22} {'FENÊTRE':8} ATT&CK")
    for r in rules:
        cond = f"{r.metrique} {r.operateur} {r.seuil:g}"
        print(f"{r.id:8} {_color(f'{r.severite:9}', r.severite)} {'/'.join(r.sources):9} {cond:22} "
              f"{r.fenetre:>5}s   {', '.join(r.attack)}")
    return 0


def cmd_lab(a: argparse.Namespace) -> int:
    from .labgen import generate
    generate(Path(a.out))
    return 0


def main(argv: list[str] | None = None) -> int:
    _utf8_console()
    p = argparse.ArgumentParser(prog="pyhunter", description="PyHunter - analyse PCAP / journaux d'authentification")
    p.add_argument("--version", action="version", version=f"PyHunter {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    an = sub.add_parser("analyze", help="analyser des captures et journaux")
    an.add_argument("--pcap"), an.add_argument("--auth-log"), an.add_argument("--evtx")
    an.add_argument("--rules", default=str(DEFAULT_RULES), help="fichier de règles YAML")
    an.add_argument("--out", default="rapport", help="dossier de sortie")
    an.add_argument("--format", default="html,json",
                    help="html, json, blocklist (liste + script de confinement), soar, ou all")
    an.add_argument("--fail-on", choices=SEVERITES, help="code de sortie 2 si une alerte atteint cette sévérité (CI)")
    an.add_argument("--annee", type=int, default=datetime.now().year,
                    help="année des horodatages de auth.log (syslog sans année)")
    an.add_argument("--offline", action="store_true", help="n'interroge pas VirusTotal (cache seul)")
    an.add_argument("--vt-key", help="clé API VirusTotal (sinon variable VT_API_KEY)")
    an.add_argument("--cache", default=".pyhunter_cache.json", help="fichier de cache des IOC")
    an.set_defaults(func=cmd_analyze)
    ru = sub.add_parser("rules", help="valider et lister les règles YAML")
    ru.add_argument("--rules", default=str(DEFAULT_RULES))
    ru.set_defaults(func=cmd_rules)
    lab = sub.add_parser("lab", help="générer des données de laboratoire synthétiques")
    lab.add_argument("--out", default="lab_data")
    lab.set_defaults(func=cmd_lab)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
