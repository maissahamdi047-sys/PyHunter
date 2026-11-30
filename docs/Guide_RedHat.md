# PyHunter sur RedHat (RHEL / Rocky / Alma) — scénarios S0 à S10

Remplace les commandes PowerShell de `Scenarios_de_test.md` : mêmes scénarios, mêmes résultats attendus.
Seule différence : **BF-002 (RDP / EVTX) ne se reproduit en direct que sur Windows** ; sous Linux on l'analyse via `lab_data/security_events.xml` (fourni).

## Préparation (VM-A = « analyse », VM-B = « attaquante » pour S9)
```bash
sudo dnf install -y python3.11 python3.11-pip tcpdump nmap bind-utils git
python3.11 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```
(`sshpass` pour S9 : `sudo dnf install -y epel-release && sudo dnf install -y sshpass`.)

## S0–S8, S10 (une seule VM, rien d'autre à installer)
```bash
python -m pytest -v                                                      # S0 : 46 passed
python -m pyhunter lab --out lab_data                                    # S1
python -m pyhunter analyze --pcap lab_data/lab_attaque.pcap --auth-log lab_data/auth.log --annee 2026 \
   --evtx lab_data/security_events.xml --cache lab_data/vt_cache_demo.json --offline --out rapport   # S2
# S3-S7 : copier les règles puis les modifier
cp rules/default_rules.yml rules/test.yml && nano rules/test.yml
python -m pyhunter rules --rules rules/test.yml
python -m pyhunter analyze --pcap lab_data/lab_attaque.pcap --rules rules/test.yml --offline \
   --cache lab_data/vt_cache_demo.json --out rapport_s3
echo $?                                                                  # code de retour (erreurs YAML = 1)
# S8
python -m pyhunter analyze --pcap lab_data/lab_attaque.pcap --offline --cache vide.json --out rapport_vide
export VT_API_KEY="VOTRE_CLE"; python -m pyhunter analyze --pcap lab_data/lab_attaque.pcap --cache cache_reel.json --out rapport_vt
export VT_API_KEY="cle_bidon"; python -m pyhunter analyze --pcap lab_data/lab_attaque.pcap --cache nouveau.json --out rapport_err; unset VT_API_KEY
# S10
python -m pyhunter analyze --pcap lab_data/lab_attaque.pcap --auth-log lab_data/auth.log --annee 2026 \
   --evtx lab_data/security_events.xml --cache lab_data/vt_cache_demo.json --offline --format all --fail-on critique --out rapport_s10
echo $?                                    # 2
bash rapport_s10/confinement.sh            # DRY-RUN (rien n'est appliqué)
```
Voir le rapport HTML : copier `rapport/rapport.html` sur votre PC (`scp`) ou `python -m http.server 8000 --directory rapport`.

## S9 — lab réel avec 2 VM RHEL (réseau host-only)
Cible = VM-A `192.168.56.30` (sshd actif, tcpdump, PyHunter). Attaquante = VM-B `192.168.56.40` (copier `scripts/lab_attaques_linux.sh`).
```bash
# VM-A (cible) : capture
sudo tcpdump -i <interface_host_only> -w lab_reel.pcap -s 128 &     # ip -br a pour l'interface
# VM-B (attaquante)
source lab_attaques_linux.sh
lab_scan_ports 192.168.56.30 1 100
lab_echecs_ssh 192.168.56.30 30
lab_dns_aleatoire 192.168.56.30 14
# VM-A : arrêter la capture, copier le journal SSH, analyser
sudo pkill tcpdump
sudo cp /var/log/secure ./secure_reel.log && sudo chown $USER secure_reel.log
python -m pyhunter analyze --pcap lab_reel.pcap --auth-log secure_reel.log --annee $(date +%Y) --offline --out rapport_reel
```
Attendu : PS-001, BF-001 (échecs SSH depuis 192.168.56.40) et DNS-001. Si firewalld bloque le trafic de test : `sudo firewall-cmd --add-service=ssh` ou vérifier la zone de l'interface.
