# PyHunter — Analyse de PCAP et de journaux (Projet 2, CyberOps ING-5-SSIR-S9-P3)

Outil en ligne de commande, développé et testé sous **Windows** (Python 3.11+), sans SIEM :
lit des captures **PCAP/PCAPNG** (scapy), des journaux **auth.log** (SSH) et des journaux Windows **EVTX/XML** (événements 4624/4625),
détecte **scan de ports, brute force SSH/RDP, DNS suspect (entropie)**, enrichit les IOC via **VirusTotal** (cache local + mode hors ligne)
et produit un **rapport HTML + JSON** avec correspondance **MITRE ATT&CK**.

```
Ingestion → Normalisation → Détection (règles YAML) → Enrichissement (VT + cache) → Rapport HTML/JSON
```

## Windows et RedHat : même outil, mêmes résultats
| | Windows (PowerShell) | RedHat / Linux (bash) |
|---|---|---|
| Installation | `python -m venv .venv` puis `.\.venv\Scripts\Activate.ps1` | `python3.11 -m venv .venv && source .venv/bin/activate` |
| Commandes PyHunter | identiques (`python -m pyhunter ...`), chemins en `\` | identiques, chemins en `/` |
| Journal d'authentification | EVTX/XML (`scripts\export_windows_logs.ps1`) | `/var/log/secure` (RHEL) ou `auth.log` |
| Générateurs d'attaques (S9) | `scripts\lab_attaques_windows.ps1` | `scripts/lab_attaques_linux.sh` |
| Script de confinement généré | `confinement.ps1` (`-Apply`) | `confinement.sh` (`--apply`, firewalld) |
| Guide pas à pas | `docs/Scenarios_de_test.md` | `docs/Guide_RedHat.md` |

## Installation (PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m pytest            # 46 tests
```
Npcap/Wireshark ne sont nécessaires que pour **capturer** du trafic ; PyHunter se contente de **lire** des fichiers.

## Utilisation
```powershell
python -m pyhunter lab --out lab_data                       # données synthétiques
python -m pyhunter analyze --pcap lab_data\lab_attaque.pcap --auth-log lab_data\auth.log --annee 2026 `
       --evtx lab_data\security_events.xml --cache lab_data\vt_cache_demo.json --offline --out rapport
```
Options : `--rules` (YAML), `--offline`, `--vt-key` / variable `VT_API_KEY`, `--cache`, `--format html,json`, `--annee` (année des horodatages syslog).
Export des journaux Windows : `scripts\export_windows_logs.ps1` (PowerShell administrateur).

## Fonctionnalités ajoutées (au-delà du cahier des charges)
- **Score de risque 0-100 expliqué** par alerte et global (seuils alignés sur le playbook SOAR : <40 / 40-69 / ≥70).
- **Cyber Kill Chain** : couverture des 7 phases, **récit d'attaque** automatique, **dossiers par IP source**.
- **Rapport HTML refondu** : autonome (sans script ni ressource externe), frise chronologique SVG, filtres par sévérité
  en CSS pur, matrice MITRE ATT&CK, mode sombre, impression propre.
- **Confinement préparé, jamais appliqué** : `--format blocklist` → `blocklist.txt` + `confinement.ps1` (dry-run, `-Apply` requis).
- **Fil rouge SOAR** : `--format soar` → `alertes_soar.json` (observables, score, ATT&CK) prêt pour un webhook ; `--format all` pour tout.
- `--fail-on haute` : code de sortie 2 si une alerte atteint la sévérité (intégration CI) ; `pyhunter rules` : valide et liste les règles.

## Structure
| Dossier | Contenu |
|---|---|
| `pyhunter/ingest/` | lecteurs PCAP, auth.log, EVTX/XML → schéma commun `Event` |
| `pyhunter/detectors/` | fenêtre glissante + détecteurs (scan, brute force, DNS) |
| `pyhunter/rules.py`, `rules/default_rules.yml` | règles YAML : seuil, fenêtre, sévérité, ATT&CK |
| `pyhunter/enrich.py` | VirusTotal, cache, hors ligne, gestion d'erreurs |
| `pyhunter/report.py`, `mitre.py` | rapport HTML/JSON, ATT&CK |
| `pyhunter/analysis.py`, `export.py` | score de risque, Kill Chain, dossiers par IP ; blocklist / script / SOAR |
| `tests/` | 46 tests pytest |
| `docs/` | `Scenarios_de_test.md`, `Guide_RedHat.md`, `Procedure_de_reponse.md` |
| `exemple_rapport/` | rapport produit sur les données de labo |

## Limites assumées
- Heuristiques sur SYN pur : un scan « furtif » très lent (> fenêtre) n'est pas vu (régler `fenetre`).
- Les horodatages de auth.log sans fuseau sont interprétés en UTC.
- Entropie DNS : risque de faux positifs sur CDN → `liste_blanche` dans la règle.
- Données de démonstration VirusTotal fictives (cache `vt_cache_demo.json`).
