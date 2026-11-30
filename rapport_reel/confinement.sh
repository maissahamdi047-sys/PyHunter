#!/usr/bin/env bash
# PyHunter 1.0.0 — script de CONFINEMENT (RHEL / firewalld) généré automatiquement.
# Simulation par défaut : n'affiche que les commandes. Relire puis lancer avec --apply (root, VM de labo).
APPLY=0; [ "$1" = "--apply" ] && APPLY=1
run() { # $1 = description, $2 = commande
  if [ $APPLY -eq 1 ]; then echo "[APPLIQUÉ] $1"; eval "$2"; else echo "[DRY-RUN ] $1"; fi; }

[ $APPLY -eq 1 ] && echo "Règles temporaires (non permanentes). Pour persister : firewall-cmd --runtime-to-permanent"
