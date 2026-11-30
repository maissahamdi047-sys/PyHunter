# PyHunter — Scénarios de test (Windows)

Chaque scénario donne : **objectif → commandes PowerShell → résultat attendu → preuve à capturer** (capture d'écran pour le rapport / la soutenance).
Toutes les commandes se lancent depuis le dossier du projet, dans PowerShell.

> **Règle du cahier des charges** : données synthétiques ou captures de laboratoire uniquement, aucun trafic réel.
> Les scénarios S1 à S8 utilisent des données synthétiques (aucun risque). S9 (optionnel) utilise 2 VM en réseau « host-only ».

---

## S0 — Installation et tests unitaires

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m pytest -v
```
Si PowerShell bloque l'activation : `Set-ExecutionPolicy -Scope Process Bypass`.

**Attendu** : `46 passed`. **Preuve** : capture du terminal avec le résumé pytest.

---

## S1 — Génération du scénario d'attaque de laboratoire

```powershell
python -m pyhunter lab --out lab_data
```
**Attendu** : 3 fichiers + 1 cache : `lab_attaque.pcap` (~176 paquets), `auth.log` (90 lignes), `security_events.xml` (36 événements), `vt_cache_demo.json`.

Chronologie injectée (UTC, 27/11/2026) :

| Heure | Attaque injectée | Source |
|---|---|---|
| 09:05:00 | Scan SYN de 106 ports | 203.0.113.45 → 192.168.56.10 |
| 09:07:00 | Brute force SSH (45 essais) puis connexion réussie | 198.51.100.23 |
| 09:10:00 | Brute force RDP (30 événements 4625) puis 4624 | 203.0.113.99 |
| 09:12:00 | DGA : noms pseudo-aléatoires | poste 192.168.56.20 |
| 09:18:00 | Tunnel DNS : sous-domaines très longs | poste 192.168.56.31 |

---

## S2 — Analyse complète (cas nominal, les 3 sources)

```powershell
python -m pyhunter analyze --pcap lab_data\lab_attaque.pcap --auth-log lab_data\auth.log --annee 2026 --evtx lab_data\security_events.xml --cache lab_data\vt_cache_demo.json --offline --out rapport
start rapport\rapport.html
```
**Attendu (terminal)** : `5 alerte(s)` :

| ID | Règle | Sévérité | Source | Événements | ATT&CK |
|---|---|---|---|---|---|
| A-001 | PS-001 scan de ports | moyenne | 203.0.113.45 | ~106 | T1046 |
| A-002 | BF-001 brute force SSH | **critique** | 198.51.100.23 | 45 | T1110, T1078 |
| A-003 | BF-002 brute force RDP | **critique** | 203.0.113.99 | 30 | T1110, T1078 |
| A-004 | DNS-001 DGA | haute | 192.168.56.20 | ~11 | T1071.004, T1568.002 |
| A-005 | DNS-001 tunnel DNS | haute | 192.168.56.31 | ~12 | + T1048 |

(Les nombres DNS peuvent varier de ±1 selon la version de Python : seuls les messages et sévérités comptent.)

**Preuve** : capture du terminal + capture du rapport HTML (synthèse, chronologie, une alerte détaillée avec preuves).

---

## S3 — Scan de ports (PS-001)

Vérifier dans `rapport.html`, alerte A-001 : `type_scan = vertical`, `ports_distincts ≈ 106`, `debit_syn_par_s ≈ 20`, période 09:05:00 → 09:05:05, une **seule** alerte (les fenêtres glissantes sont fusionnées).

Test de seuil : copier les règles (`copy rules\default_rules.yml rules\test.yml`), passer PS-001 à `ports_distincts >= 200`, relancer avec `--rules rules\test.yml` → **l'alerte A-001 disparaît**.

---

## S4 — Brute force SSH (BF-001) et compromission

Vérifier A-002 : 45 échecs en ~48 s, 8 comptes ciblés (`root, admin, test…`), et surtout `succes_apres_echecs: admin à 09:07:52` → sévérité relevée à **critique** (+ T1078 Valid Accounts).
**Faux positif contrôlé** : les 3 échecs de `maissa` depuis 192.168.56.20 (faute de frappe) ne déclenchent **rien** (3 < 10).

---

## S5 — Brute force RDP depuis les journaux Windows (BF-002)

Même vérification pour A-003 : 30 événements 4625 → alerte, puis événement 4624 `LogonType=10` de la même IP → critique.
**Faux positifs contrôlés** : 3 échecs depuis 192.168.56.30 et l'ouverture de session locale (IP « - ») sont ignorés.

---

## S6 — DNS suspect par entropie (DNS-001)

Vérifier A-004 / A-005 : `entropie_moyenne ≈ 3.75` (DGA) et `≈ 4.49` avec labels de 48 caractères (tunnel → T1048 ajoutée).
**Faux positifs contrôlés** : `www.microsoft.com`, `github.com`, et les noms à forte entropie sous `akamaiedge.net` / `cloudfront.net` (liste blanche) ne génèrent aucune alerte.

---

## S7 — Règles YAML configurables (sans toucher au code)

```powershell
copy rules\default_rules.yml rules\test.yml
notepad rules\test.yml
```
| Modification dans `test.yml` | Commande | Attendu |
|---|---|---|
| BF-001 : `echecs_auth >= 60` | `--rules rules\test.yml` | A-002 disparaît (45 < 60) |
| BF-001 : `echecs_auth >= 8` + `fenetre: 10s` | idem | A-002 réapparaît |
| BF-001 : `severite: faible` | idem | sévérité faible… mais **toujours critique** car succès après échecs |
| Supprimer la ligne `severite` d'une règle | idem | `Erreur de règle : règle BF-001 : champ obligatoire manquant « severite »` (code retour 1) |
| `condition: foo >= 3` | idem | `métrique inconnue « foo »` |
| `fenetre: abc` | idem | `fenêtre de temps invalide` |

**Preuve** : captures avant/après de l'une de ces modifications.

---

## S8 — Enrichissement VirusTotal : cache, hors ligne, panne

**a) Hors ligne avec cache de démonstration** (déjà fait en S2) : dans le rapport, section « Enrichissement des IOC » → verdict `malveillant`, source `demo-synthétique (cache)`. Les IP privées (192.168.x.x) affichent `interne` et ne sont **jamais** envoyées à l'API.

**b) Hors ligne sans cache** :
```powershell
python -m pyhunter analyze --pcap lab_data\lab_attaque.pcap --offline --cache vide.json --out rapport_vide
```
Attendu : `mode hors ligne`, verdict `non enrichi` (aucun appel réseau, aucune erreur).

**c) En ligne avec clé réelle** (clé gratuite sur virustotal.com ; quota 4 requêtes/min, l'outil espace les appels de 15 s) :
```powershell
$env:VT_API_KEY = "VOTRE_CLE"
python -m pyhunter analyze --pcap lab_data\lab_attaque.pcap --cache cache_reel.json --out rapport_vt
python -m pyhunter analyze --pcap lab_data\lab_attaque.pcap --cache cache_reel.json --out rapport_vt   # 2e fois
```
Attendu : 1re exécution `API n` ; 2e exécution `cache n · API 0` (cache local). Les IP/domaines de documentation (203.0.113.x, `.test`) renvoient « inconnu » (404) : c'est normal.
Pour voir un vrai verdict, utiliser une IP publique connue dans un `auth.log` de test (aucun trafic n'est envoyé vers elle, seule une consultation VT est faite).

**d) Clé invalide / API indisponible** :
```powershell
$env:VT_API_KEY = "cle_bidon"
python -m pyhunter analyze --pcap lab_data\lab_attaque.pcap --cache nouveau.json --out rapport_err
```
Attendu : l'analyse **ne plante pas** ; verdict `indisponible`, source `erreur API HTTP 401`, compteur `erreurs`. Même chose en coupant le Wi-Fi (« erreur API : … »).

> La clé n'apparaît jamais dans le code, les rapports ni le cache. Ne la mettez pas dans Git.

---

## S9 — (Optionnel, recommandé pour la soutenance) Lab réel avec 2 VM Windows

Réseau « host-only » : VM-Cible `192.168.56.30` (journalisation des ouvertures de session activée), VM-Attaquante `192.168.56.40`. Wireshark sur la VM-Cible.

1. **Capture** : démarrer Wireshark sur l'interface host-only (ou `pktmon start --capture` en administrateur).
2. **Scan** (sur VM-Attaquante) :
   ```powershell
   . .\scripts\lab_attaques_windows.ps1
   Start-LabScanPorts -Cible 192.168.56.30 -Debut 1 -Fin 100
   ```
   (alternative : `nmap -sT -p 1-100 192.168.56.30`)
3. **Échecs de connexion** : `Start-LabEchecsLogon -Cible 192.168.56.30 -Nombre 30`
4. **DNS pseudo-aléatoire** : `Start-LabDnsAleatoire -Nombre 14` (domaine réservé `.test`)
5. Arrêter Wireshark, enregistrer `lab_reel.pcapng`.
6. **Export des journaux** (sur VM-Cible, PowerShell administrateur) : `.\scripts\export_windows_logs.ps1 -Out security_reel.xml -Heures 1`
7. **Analyse** :
   ```powershell
   python -m pyhunter analyze --pcap lab_reel.pcapng --evtx security_reel.xml --offline --out rapport_reel
   ```
**Attendu** : alertes PS-001, BF-002 (échecs 4625 de type 3 depuis 192.168.56.40) et DNS-001. Les DNS dépendent de la requête réellement vue sur le réseau capturé.

---

## Grille de validation (à cocher avant la soutenance)

- [ ] `pytest` : 40 tests verts (S0)
- [ ] 3 détections obligatoires démontrées : scan, brute force, DNS (S2 à S6)
- [ ] Règles YAML modifiées sans toucher au code + erreurs lisibles (S7)
- [ ] Enrichissement avec cache et mode hors ligne (S8)
- [ ] Rapport HTML + JSON avec ATT&CK, chronologie, preuves, procédure de réponse (S2)
- [ ] Absence de faux positifs sur le trafic normal (S4, S5, S6)


---

## S10 — Score de risque, exports et code de sortie

```powershell
python -m pyhunter analyze --pcap lab_data\lab_attaque.pcap --auth-log lab_data\auth.log --annee 2026 `
       --evtx lab_data\security_events.xml --cache lab_data\vt_cache_demo.json --offline --format all --fail-on critique --out rapport
echo $LASTEXITCODE          # 2 : au moins une alerte critique
.\rapport\confinement.ps1     # DRY-RUN : affiche les commandes sans rien appliquer
python -m pyhunter rules    # validation et liste des règles YAML
```
**Attendu** : risque global 96/100 (critique), 3/7 phases Kill Chain, 5 fichiers de sortie. **Preuve** : capture du rapport HTML et du dry-run.
