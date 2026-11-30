"""Génération du rapport JSON et HTML (autonome, sans ressource externe)."""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from html import escape
from pathlib import Path

from . import __version__
from .analysis import (global_score, kill_chain_coverage, narrative, profiles,
                       score_all)
from .export import build_containment
from .mitre import describe
from .models import Alert, iso, niveau, sev_rank

NIST = {
    "Détection et analyse": "Qualifier l'alerte, confirmer avec les preuves, définir le périmètre",
    "Confinement": "Bloquer la source, isoler l'hôte, désactiver les comptes concernés",
    "Éradication": "Supprimer la cause (malware, comptes, règles), corriger la faille",
    "Récupération": "Retour à la normale surveillé, restauration depuis sauvegarde saine",
    "Post-incident": "Leçons apprises, mise à jour des règles de détection",
}
COULEURS = {"critique": "#7a0019", "haute": "#c0392b", "moyenne": "#d68910", "faible": "#2e86c1"}


def build_report(alerts: list[Alert], meta: dict) -> dict:
    score_all(alerts)
    mitre = {}
    for a in alerts:
        for t in a.attack:
            mitre.setdefault(t, {**describe(t), "alertes": []})["alertes"].append(a.id)
    timeline = sorted(({"heure": iso(a.start), "alerte": a.id, "evenement": a.titre,
                        "source": a.src_ip, "severite": a.severite} for a in alerts),
                      key=lambda x: x["heure"])
    sev = Counter(a.severite for a in alerts)
    return {
        "outil": f"PyHunter {__version__}",
        "genere_le": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "meta": meta,
        "synthese": {"total_alertes": len(alerts),
                     "par_severite": {s: sev.get(s, 0) for s in ("critique", "haute", "moyenne", "faible")},
                     "ip_sources": sorted({a.src_ip for a in alerts})},
        "score_global": global_score(alerts),
        "recit": narrative(alerts),
        "kill_chain": kill_chain_coverage(alerts),
        "sources": profiles(alerts),
        "confinement": build_containment(alerts),
        "alertes": [a.to_dict() for a in alerts],
        "chronologie": timeline,
        "mitre_attack": sorted(mitre.values(), key=lambda m: m["id"]),
        "phases_nist_sp800_61r2": NIST,
    }


def write_json(report: dict, path: Path) -> None:
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")




# ============================================================ rapport HTML
SEV = ("critique", "haute", "moyenne", "faible")
TACTIQUES = ["Reconnaissance", "Initial Access", "Execution", "Persistence", "Privilege Escalation",
             "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Collection",
             "Command and Control", "Exfiltration", "Impact"]

CSS = """
:root{--bg:#f3f5f8;--panel:#fff;--ink:#16212e;--mute:#5d6b7b;--line:#dbe1e8;--soft:#eaeff5;--accent:#0f766e;
--c-critique:#9f1239;--c-haute:#c2410c;--c-moyenne:#a16207;--c-faible:#1d4ed8;--hero1:#0b1b2b;--hero2:#134e4a;
--code:#0d1824;--codeink:#d3e6f8;--ok:#15803d}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#0b121a;--panel:#131d29;--ink:#e6edf5;
--mute:#98a7b8;--line:#243345;--soft:#1a2735;--accent:#2dd4bf;--c-critique:#fb7185;--c-haute:#fb923c;
--c-moyenne:#facc15;--c-faible:#60a5fa;--hero1:#050b12;--hero2:#0f3d3a;--code:#070d14;--ok:#4ade80}}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 "Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif}
.hero{background:radial-gradient(1200px 400px at 85% -20%,#2dd4bf33,transparent),
linear-gradient(135deg,var(--hero1),var(--hero2));color:#fff;padding:34px 0 38px}
.wrap{max-width:1120px;margin:auto;padding:0 24px}
.hero .wrap{display:flex;gap:32px;align-items:center;justify-content:space-between;flex-wrap:wrap}
.brand{font:700 13px/1 ui-monospace,Consolas,monospace;letter-spacing:.18em;color:#5eead4;margin:0 0 12px}
.hero h1{margin:0 0 8px;font-size:34px;line-height:1.15;letter-spacing:-.02em}
.hero p{margin:3px 0;opacity:.82;font-size:14px;max-width:620px}
.gauge{text-align:center}.gauge svg{display:block;margin:auto}.gauge small{opacity:.8;font-size:12px}
nav.toc{position:sticky;top:0;z-index:5;background:color-mix(in srgb,var(--panel) 92%,transparent);
backdrop-filter:blur(6px);border-bottom:1px solid var(--line)}
nav.toc .wrap{display:flex;gap:4px;overflow-x:auto;padding-top:6px;padding-bottom:6px}
nav.toc a{color:var(--mute);text-decoration:none;font-size:13px;padding:5px 11px;border-radius:99px;white-space:nowrap}
nav.toc a:hover{background:var(--soft);color:var(--ink)}
main{padding:10px 0 50px}
section{margin-top:38px}
h2{font-size:21px;margin:0 0 14px;display:flex;align-items:center;gap:10px;letter-spacing:-.01em}
h2 i{font:700 12px ui-monospace,Consolas,monospace;font-style:normal;color:var(--accent);
border:1px solid var(--accent);border-radius:6px;padding:2px 7px}
h3{margin:0 0 6px;font-size:17px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px 20px}
.grid{display:grid;gap:14px}.g5{grid-template-columns:repeat(5,1fr)}.g2{grid-template-columns:1.2fr 1fr}
@media(max-width:820px){.g5{grid-template-columns:repeat(2,1fr)}.g2{grid-template-columns:1fr}.hero h1{font-size:27px}}
.kpi{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px;border-top:4px solid var(--line)}
.kpi b{display:block;font-size:34px;line-height:1.1;letter-spacing:-.02em}.kpi span{color:var(--mute);font-size:13px}
.b{display:inline-block;color:#fff;padding:2px 10px;border-radius:99px;font-size:11px;font-weight:700;
letter-spacing:.05em;vertical-align:middle}
.b.critique{background:var(--c-critique)}.b.haute{background:var(--c-haute)}
.b.moyenne{background:var(--c-moyenne)}.b.faible{background:var(--c-faible)}
@media(prefers-color-scheme:dark){:root:not([data-theme=light]) .b{color:#0b121a}}
.stack{display:flex;height:14px;border-radius:99px;overflow:hidden;background:var(--soft);margin:12px 0 6px}
.stack div{height:100%}.legend{display:flex;gap:14px;flex-wrap:wrap;font-size:12px;color:var(--mute)}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:5px}
ol.story{list-style:none;margin:0;padding:0;border-left:2px solid var(--line)}
ol.story li{position:relative;padding:3px 0 9px 20px;font-size:14px}
ol.story li:before{content:"";position:absolute;left:-6px;top:9px;width:10px;height:10px;border-radius:50%;
background:var(--accent);border:2px solid var(--panel)}
ol.story li:last-child:before{background:var(--c-critique)}
.chain{display:flex;gap:0;overflow-x:auto;padding-bottom:4px}
.step{flex:1 0 128px;position:relative;padding:12px 18px 12px 26px;background:var(--soft);color:var(--mute);
clip-path:polygon(0 0,calc(100% - 16px) 0,100% 50%,calc(100% - 16px) 100%,0 100%,16px 50%);margin-right:-6px;
text-align:center;font-size:12.5px;min-height:70px}
.step:first-child{clip-path:polygon(0 0,calc(100% - 16px) 0,100% 50%,calc(100% - 16px) 100%,0 100%);padding-left:16px}
.step b{display:block;font-size:13.5px}.step.on{background:var(--accent);color:#04201d}
.step.on b{color:#04201d}.step em{font-style:normal;font-weight:700}
table{border-collapse:collapse;width:100%;font-size:13px;margin:8px 0}
th,td{border-bottom:1px solid var(--line);padding:7px 9px;text-align:left;vertical-align:top}
th{color:var(--mute);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.kv th{text-transform:none;font-size:13px;width:210px;letter-spacing:0}
code{background:var(--soft);padding:1px 6px;border-radius:5px;font:12.5px ui-monospace,Consolas,monospace}
.m{color:var(--mute);font-size:12.5px}
svg text{font-family:inherit}
.gantt text{fill:var(--ink);font-size:11.5px}.gantt .ax{fill:var(--mute);font-size:10.5px}
.src{border-left:5px solid var(--line)}.src h3 code{font-size:15px}
.chips{display:flex;gap:6px;flex-wrap:wrap;margin:6px 0}
.chip{border:1px solid var(--line);background:var(--soft);border-radius:6px;padding:1px 8px;font-size:12px}
.sr{position:absolute;opacity:0;pointer-events:none}
.filterbar{display:flex;gap:8px;flex-wrap:wrap;margin:0 0 14px}
.filterbar label{cursor:pointer;border:1px solid var(--line);background:var(--panel);padding:5px 14px;border-radius:99px;
font-size:13px;user-select:none}
.filterbar label:hover{border-color:var(--accent)}
#f-all:checked~.filterbar [for=f-all],#f-critique:checked~.filterbar [for=f-critique],
#f-haute:checked~.filterbar [for=f-haute],#f-moyenne:checked~.filterbar [for=f-moyenne],
#f-faible:checked~.filterbar [for=f-faible]{background:var(--ink);color:var(--bg);border-color:var(--ink)}
input.sr:focus-visible~.filterbar label{outline:0}
#f-critique:checked~.alerts .alert:not([data-sev=critique]),#f-haute:checked~.alerts .alert:not([data-sev=haute]),
#f-moyenne:checked~.alerts .alert:not([data-sev=moyenne]),#f-faible:checked~.alerts .alert:not([data-sev=faible]){display:none}
.alert{background:var(--panel);border:1px solid var(--line);border-left-width:6px;border-radius:12px;padding:16px 20px;margin:0 0 16px}
.alert[data-sev=critique]{border-left-color:var(--c-critique)}.alert[data-sev=haute]{border-left-color:var(--c-haute)}
.alert[data-sev=moyenne]{border-left-color:var(--c-moyenne)}.alert[data-sev=faible]{border-left-color:var(--c-faible)}
.ahead{display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap;align-items:flex-start}
.meta{display:flex;gap:6px 18px;flex-wrap:wrap;font-size:13px;color:var(--mute);margin:4px 0 8px}
.meta b{color:var(--ink);font-weight:600}
.risk{min-width:210px}.risk .lbl{display:flex;justify-content:space-between;font-size:12px;color:var(--mute)}
.risk .lbl b{color:var(--ink);font-size:15px}
.bar{position:relative;height:9px;border-radius:99px;background:linear-gradient(90deg,var(--c-faible) 0 40%,
var(--c-moyenne) 40% 70%,var(--c-critique) 70%);opacity:.9;margin-top:4px}
.bar i{position:absolute;top:-4px;width:4px;height:17px;border-radius:3px;background:var(--ink);
border:1.5px solid var(--panel);transform:translateX(-2px)}
details{margin:6px 0}summary{cursor:pointer;color:var(--accent);font-size:13px;font-weight:600}
pre{background:var(--code);color:var(--codeink);padding:12px 14px;border-radius:8px;overflow-x:auto;font-size:12px;
line-height:1.5;margin:6px 0}
ul.why{margin:6px 0 0;padding-left:20px;font-size:13px;color:var(--mute)}
ol.todo{list-style:none;padding:0;margin:6px 0}ol.todo li{padding:3px 0 3px 26px;position:relative;font-size:14px}
ol.todo li:before{content:"";position:absolute;left:0;top:7px;width:14px;height:14px;border:2px solid var(--accent);
border-radius:4px}
.matrix{display:grid;gap:10px;grid-template-columns:repeat(auto-fit,minmax(170px,1fr))}
.col{background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}
.col h4{margin:0;padding:8px 10px;font-size:12px;background:var(--soft);color:var(--mute);text-transform:uppercase;
letter-spacing:.05em}
.tech{display:block;padding:8px 10px;border-top:1px solid var(--line);text-decoration:none;color:var(--ink);font-size:13px}
.tech b{font-family:ui-monospace,Consolas,monospace;font-size:12px;color:var(--accent)}
.tech small{display:block;color:var(--mute)}.tech.h1{background:color-mix(in srgb,var(--c-moyenne) 16%,transparent)}
.tech.h2{background:color-mix(in srgb,var(--c-haute) 22%,transparent)}
.tech.h3{background:color-mix(in srgb,var(--c-critique) 28%,transparent)}
.cycle{display:grid;gap:10px;grid-template-columns:repeat(auto-fit,minmax(190px,1fr))}
.cycle div{background:var(--panel);border:1px solid var(--line);border-top:4px solid var(--accent);border-radius:10px;
padding:12px 14px;font-size:13px}.cycle b{display:block;margin-bottom:4px;font-size:14px}
.cycle .n{font:700 11px ui-monospace,monospace;color:var(--accent)}
footer{border-top:1px solid var(--line);padding:22px 0 40px;color:var(--mute);font-size:12.5px}
a{color:var(--accent)}
@media(max-width:700px){table{display:block;overflow-x:auto}.kv th{width:120px}.wrap{padding:0 16px}.alert{padding:14px}}
@media print{nav.toc,.filterbar{display:none}body{background:#fff;color:#000}.hero{background:#0b1b2b;
-webkit-print-color-adjust:exact;print-color-adjust:exact}.alert,.panel{break-inside:avoid;box-shadow:none}
#f-all~.alerts .alert{display:block!important}}
"""


def _badge(sev: str) -> str:
    return f'<span class="b {escape(sev) if sev in SEV else ""}">{escape(sev.upper())}</span>'


def _col(sev: str) -> str:
    return f"var(--c-{sev})" if sev in SEV else "var(--mute)"


def _gauge(score: int, size: int = 150) -> str:
    r = size / 2 - 12
    c = 2 * 3.14159 * r
    color = {"critique": "#fb7185", "moyen": "#facc15", "faible": "#60a5fa"}[niveau(score)]
    return (f'<svg width="{size}" height="{size}" viewBox="0 0 {size} {size}" role="img" '
            f'aria-label="Score de risque global {score} sur 100">'
            f'<circle cx="{size/2}" cy="{size/2}" r="{r}" fill="none" stroke="#ffffff26" stroke-width="12"/>'
            f'<circle cx="{size/2}" cy="{size/2}" r="{r}" fill="none" stroke="{color}" stroke-width="12" '
            f'stroke-linecap="round" stroke-dasharray="{c * score / 100:.1f} {c:.1f}" '
            f'transform="rotate(-90 {size/2} {size/2})"/>'
            f'<text x="50%" y="49%" text-anchor="middle" fill="#fff" font-size="38" font-weight="700">{score}</text>'
            f'<text x="50%" y="66%" text-anchor="middle" fill="#ffffffb0" font-size="12">/ 100</text></svg>')


def _gantt(alerts: list[Alert]) -> str:
    if not alerts:
        return ""
    t0 = min(a.start for a in alerts)
    t1 = max(max(a.end for a in alerts), t0 + 60)
    W, L, R, rowh = 1060, 190, 30, 30
    H = 34 + rowh * len(alerts)
    span = t1 - t0

    def x(t: float) -> float:
        return L + (W - L - R) * (t - t0) / span

    o = [f'<svg class="gantt" viewBox="0 0 {W} {H}" width="100%" role="img" '
         f'aria-label="Frise chronologique des alertes">']
    for k in range(6):                                          # axe temporel
        t = t0 + span * k / 5
        o.append(f'<line x1="{x(t):.0f}" y1="22" x2="{x(t):.0f}" y2="{H}" stroke="var(--line)"/>'
                 f'<text class="ax" x="{x(t):.0f}" y="14" text-anchor="middle">{iso(t)[11:16]}</text>')
    for i, a in enumerate(sorted(alerts, key=lambda a: a.start)):
        y = 34 + i * rowh
        w = max(x(a.end) - x(a.start), 9)
        o.append(f'<text x="{L - 10}" y="{y + 14}" text-anchor="end">{escape(a.id)} · {escape(a.rule_id)}</text>'
                 f'<rect x="{x(a.start):.1f}" y="{y}" width="{w:.1f}" height="18" rx="9" fill="{_col(a.severite)}">'
                 f'<title>{escape(a.titre)} — {escape(a.src_ip)} — {iso(a.start)} → {iso(a.end)}</title></rect>'
                 f'<text class="ax" x="{min(x(a.start) + w + 8, W - 120):.0f}" y="{y + 13}">{escape(a.src_ip)}</text>')
    o.append("</svg>")
    return "".join(o)


def _enrich(iocs: list[dict]) -> str:
    rows = []
    for i in iocs:
        e = i.get("enrichissement", {})
        det = ""
        if "malicious" in e:
            det = f"{e['malicious']} moteur(s) malveillant(s), {e.get('suspicious', 0)} suspect(s)"
            if e.get("pays") or e.get("proprietaire"):
                det += f" — {escape(str(e.get('pays', '')))} {escape(str(e.get('proprietaire', '')))}"
        rows.append(f"<tr><td>{escape(i['type'])}</td><td><code>{escape(i['value'])}</code></td>"
                    f"<td><b>{escape(str(e.get('verdict', 'non enrichi')))}</b></td>"
                    f"<td>{det}</td><td class='m'>{escape(str(e.get('source', '')))}</td></tr>")
    return ("<table><tr><th>Type</th><th>IOC</th><th>Verdict</th><th>Détail</th><th>Source</th></tr>"
            + "".join(rows) + "</table>")


def _matrix(report: dict) -> str:
    cols: dict[str, list[dict]] = {}
    for m in report["mitre_attack"]:
        for tac in m["tactique"].replace(" and ", " and ").split(" / "):
            cols.setdefault(tac.strip(), []).append(m)
    ordre = [t for t in TACTIQUES if t in cols] + sorted(t for t in cols if t not in TACTIQUES)
    o = ["<div class='matrix'>"]
    for tac in ordre:
        o.append(f"<div class='col'><h4>{escape(tac)}</h4>")
        for m in cols[tac]:
            n = len(m["alertes"])
            o.append(f"<a class='tech h{min(n, 3)}' href='{escape(m['url'])}'><b>{escape(m['id'])}</b> "
                     f"{escape(m['nom'])}<small>{n} alerte(s) · {escape(', '.join(m['alertes']))}</small></a>")
        o.append("</div>")
    return "".join(o) + "</div>"


def write_html(report: dict, alerts: list[Alert], path: Path) -> None:
    s, meta = report["synthese"], report["meta"]
    g = report["score_global"]
    total = max(s["total_alertes"], 1)
    o = [f"<!doctype html><html lang='fr'><head><meta charset='utf-8'>"
         f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
         f"<title>Rapport PyHunter</title><style>{CSS}</style></head><body>"]
    # --- héros
    o.append("<header class='hero'><div class='wrap'><div><p class='brand'>PYHUNTER · RAPPORT D'ANALYSE</p>"
             f"<h1>{s['total_alertes']} alerte(s), {len(s['ip_sources'])} source(s) hostile(s)</h1>"
             f"<p>Généré le {escape(report['genere_le'])} · {escape(report['outil'])}</p>"
             f"<p>Sources analysées : {escape(', '.join(meta.get('fichiers', [])) or '-')} · "
             f"{meta.get('evenements_analyses', 0)} événements normalisés</p></div>"
             f"<div class='gauge'>{_gauge(g['score'])}<small>Risque global · niveau <b>{escape(g['niveau'])}</b></small>"
             "</div></div></header>")
    o.append("<nav class='toc'><div class='wrap'><a href='#synthese'>Synthèse</a><a href='#killchain'>Kill Chain</a>"
             "<a href='#chrono'>Chronologie</a><a href='#sources'>Sources</a><a href='#alertes'>Alertes</a>"
             "<a href='#attack'>MITRE ATT&amp;CK</a><a href='#confinement'>Confinement</a><a href='#nist'>NIST</a>"
             "</div></nav><main><div class='wrap'>")
    # --- 1 synthèse
    o.append("<section id='synthese'><h2><i>01</i>Synthèse</h2><div class='grid g5'>")
    o.append(f"<div class='kpi'><b>{s['total_alertes']}</b><span>alerte(s)</span></div>")
    for sev in SEV:
        o.append(f"<div class='kpi' style='border-top-color:{_col(sev)}'><b style='color:{_col(sev)}'>"
                 f"{s['par_severite'][sev]}</b><span>{sev}</span></div>")
    o.append("</div>")
    o.append("<div class='stack' role='img' aria-label='Répartition par sévérité'>"
             + "".join(f"<div style='width:{100 * s['par_severite'][v] / total:.1f}%;background:{_col(v)}'></div>"
                       for v in SEV) + "</div>")
    if not alerts:
        o.append("<p>Aucune détection : les règles chargées n'ont produit aucune alerte sur ces données.</p>")
    o.append("<div class='grid g2' style='margin-top:14px'><div class='panel'><h3>Récit de l'attaque</h3>"
             "<ol class='story'>" + "".join(f"<li>{escape(x)}</li>" for x in report["recit"])
             + "</ol></div><div class='panel'><h3>Pourquoi ce score global ?</h3><ul class='why'>"
             + "".join(f"<li>{escape(x)}</li>" for x in g["explication"])
             + "</ul><p class='m'>Seuils alignés sur le playbook SOAR : &lt; 40 faible · 40-69 moyen · ≥ 70 critique.</p>"
             f"<p class='m'>Règles chargées : {escape(', '.join(meta.get('regles', [])))} · enrichissement : "
             f"{escape(str(meta.get('enrichissement', {}).get('mode', '-')))}</p></div></div></section>")
    # --- 2 kill chain
    o.append("<section id='killchain'><h2><i>02</i>Cyber Kill Chain</h2><div class='panel'><div class='chain'>")
    for c in report["kill_chain"]:
        o.append(f"<div class='step {'on' if c['couverte'] else ''}'><b>{escape(c['libelle'])}</b>"
                 + (f"<em>{escape(', '.join(c['alertes']))}</em>" if c["couverte"] else "non observée") + "</div>")
    o.append("</div></div></section>")
    # --- 3 chronologie
    o.append("<section id='chrono'><h2><i>03</i>Chronologie de l'attaque</h2><div class='panel'>"
             + _gantt(alerts) + "<table><tr><th>Heure (UTC)</th><th>Alerte</th><th>Événement</th><th>Source</th>"
             "<th>Sévérité</th></tr>")
    for t in report["chronologie"]:
        o.append(f"<tr><td>{escape(t['heure'])}</td><td>{escape(t['alerte'])}</td><td>{escape(t['evenement'])}</td>"
                 f"<td><code>{escape(t['source'])}</code></td><td>{_badge(t['severite'])}</td></tr>")
    o.append("</table></div></section>")
    # --- 4 sources
    o.append("<section id='sources'><h2><i>04</i>Dossiers par source</h2><div class='grid' "
             "style='grid-template-columns:repeat(auto-fit,minmax(320px,1fr))'>")
    for p in report["sources"]:
        o.append(f"<div class='panel src' style='border-left-color:{_col(p['severite_max'])}'>"
                 f"<h3><code>{escape(p['ip'])}</code> {_badge(p['severite_max'])}</h3>"
                 f"<p class='m'>{escape(p['role'])} · verdict TI : <b>{escape(p['verdict_ti'])}</b> · "
                 f"score {p['score']}/100</p><div class='chips'>"
                 + "".join(f"<span class='chip'>{escape(t)}</span>" for t in p["techniques"])
                 + f"</div><p class='m'>{escape(p['premier'])} → {escape(p['dernier'])}<br>"
                 f"Alertes : {escape(', '.join(p['alertes']))} · Phases : {escape(' → '.join(p['phases']) or '-')}</p></div>")
    o.append("</div></section>")
    # --- 5 alertes (filtres CSS purs)
    o.append("<section id='alertes'><h2><i>05</i>Détail des alertes</h2>")
    o.append("".join(f"<input class='sr' type='radio' name='f' id='f-{k}' aria-label='Filtre {k}'"
                     f"{' checked' if k == 'all' else ''}>" for k in ("all",) + SEV))
    o.append("<div class='filterbar'>" + "".join(
        f"<label for='f-{k}'>{lab}</label>" for k, lab in
        (("all", "Toutes"), ("critique", "Critiques"), ("haute", "Hautes"), ("moyenne", "Moyennes"),
         ("faible", "Faibles"))) + "</div><div class='alerts'>")
    for a in sorted(alerts, key=lambda x: (-x.score, -sev_rank(x.severite), x.start)):
        o.append(f"<article class='alert' data-sev='{escape(a.severite)}'><div class='ahead'><div>"
                 f"<h3>{escape(a.id)} — {escape(a.titre)} {_badge(a.severite)}</h3>"
                 f"<div class='meta'><span><b>Règle</b> {escape(a.rule_id)}</span>"
                 f"<span><b>Source</b> <code>{escape(a.src_ip)}</code></span>"
                 f"<span><b>Période</b> {iso(a.start)} → {iso(a.end)}</span>"
                 f"<span><b>Événements</b> {a.count}</span><span><b>Kill Chain</b> {escape(a.kill_chain or '-')}</span>"
                 f"<span><b>ATT&amp;CK</b> {escape(', '.join(a.attack))}</span></div></div>"
                 f"<div class='risk'><div class='lbl'><span>Risque · {niveau(a.score)}</span><b>{a.score}/100</b></div>"
                 f"<div class='bar'><i style='left:{a.score}%'></i></div></div></div>"
                 f"<p>{escape(a.description)}</p>"
                 "<details><summary>Pourquoi ce score ?</summary><ul class='why'>"
                 + "".join(f"<li>{escape(x)}</li>" for x in a.score_detail) + "</ul></details><table class='kv'>")
        for k, v in a.details.items():
            o.append(f"<tr><th>{escape(str(k))}</th><td>{escape(json_s(v))}</td></tr>")
        o.append("</table><details open><summary>Preuves (lignes brutes)</summary><pre>"
                 + escape("\n".join(a.evidence)) + "</pre></details>")
        o.append("<b>Enrichissement des IOC</b>" + _enrich(a.iocs))
        if a.reponse:
            o.append("<b>Procédure de réponse (NIST SP 800-61r2)</b><ol class='todo'>"
                     + "".join(f"<li>{escape(r)}</li>" for r in a.reponse) + "</ol>")
        o.append("</article>")
    o.append("</div></section>")
    # --- 6 ATT&CK
    o.append("<section id='attack'><h2><i>06</i>Correspondance MITRE ATT&amp;CK</h2>" + _matrix(report)
             + "<table><tr><th>Technique</th><th>Nom</th><th>Tactique</th><th>Alertes</th></tr>")
    for m in report["mitre_attack"]:
        o.append(f"<tr><td><a href='{escape(m['url'])}'>{escape(m['id'])}</a></td><td>{escape(m['nom'])}</td>"
                 f"<td>{escape(m['tactique'])}</td><td>{escape(', '.join(m['alertes']))}</td></tr>")
    o.append("</table></section>")
    # --- 7 confinement
    c = report["confinement"]
    o.append("<section id='confinement'><h2><i>07</i>Confinement recommandé</h2><div class='grid' "
             "style='grid-template-columns:repeat(auto-fit,minmax(260px,1fr))'>")
    for titre, cle in (("IP externes à bloquer", "ip_a_bloquer"), ("Domaines à neutraliser", "domaines_a_bloquer"),
                       ("Postes à isoler et analyser", "hotes_a_isoler")):
        o.append(f"<div class='panel'><h3>{titre}</h3>"
                 + ("".join(f"<p style='margin:3px 0'><code>{escape(k)}</code> <span class='m'>{escape(', '.join(v))}</span></p>"
                            for k, v in sorted(c[cle].items())) or "<p class='m'>Aucun</p>") + "</div>")
    o.append("</div><p class='m'>Les fichiers <code>blocklist.txt</code> et <code>confinement.ps1</code> "
             "(simulation par défaut, option <code>-Apply</code>) sont générés avec <code>--format all</code>.</p></section>")
    # --- 8 NIST
    o.append("<section id='nist'><h2><i>08</i>Cycle de réponse NIST SP 800-61r2</h2><div class='cycle'>")
    for n, (ph, txt) in enumerate(NIST.items(), 1):
        o.append(f"<div><span class='n'>PHASE {n}</span><b>{escape(ph)}</b>{escape(txt)}</div>")
    o.append("</div></section></div></main><footer><div class='wrap'>Rapport autonome (aucune ressource externe, "
             "aucun script). Données de laboratoire synthétiques · Heuristiques : voir « Limites assumées » du README."
             "</div></footer></body></html>")
    path.write_text("".join(o), encoding="utf-8")


def json_s(v) -> str:
    return json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else str(v)
