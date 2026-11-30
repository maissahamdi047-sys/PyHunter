#!/usr/bin/env bash
# GÉNÉRATEURS D'ATTAQUES POUR LABORATOIRE ISOLÉ UNIQUEMENT (réseau host-only entre 2 VM RHEL).
# Ne jamais cibler une machine qui ne vous appartient pas.   Charger :  source scripts/lab_attaques_linux.sh
# Prérequis (VM attaquante) : sudo dnf install -y bind-utils sshpass   (sshpass : dépôt EPEL)

lab_scan_ports() {        # lab_scan_ports CIBLE [DEBUT] [FIN]  : ~20 SYN/s (S9a)
  local cible=$1 d=${2:-1} f=${3:-100} p
  for p in $(seq "$d" "$f"); do
    (timeout 0.3 bash -c "exec 3<>/dev/tcp/$cible/$p" 2>/dev/null) &
    sleep 0.05
  done; wait; echo "Scan $d-$f terminé vers $cible"
}

lab_echecs_ssh() {        # lab_echecs_ssh CIBLE [NOMBRE]  : échecs SSH -> /var/log/secure de la cible (S9b)
  local cible=$1 n=${2:-30} i users=(root admin test ubuntu oracle postgres user pi)
  for i in $(seq 1 "$n"); do
    sshpass -p "MauvaisMotDePasse$i" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 \
      -o PreferredAuthentications=password -o PubkeyAuthentication=no \
      "${users[$((i % ${#users[@]}))]}@$cible" true 2>/dev/null
    sleep 0.3
  done; echo "$n tentatives SSH échouées envoyées à $cible"
}

lab_dns_aleatoire() {     # lab_dns_aleatoire CIBLE [NOMBRE] [DOMAINE] : requêtes DNS vues par la cible (S9c)
  local cible=$1 n=${2:-14} dom=${3:-dga-lab.test} i label
  for i in $(seq 1 "$n"); do
    label=$(tr -dc 'a-z0-9' </dev/urandom | head -c 18)
    dig +time=1 +tries=1 +short "@$cible" "$label.$dom" >/dev/null 2>&1
    sleep 2
  done; echo "$n requêtes DNS envoyées via $cible vers *.$dom"
}
