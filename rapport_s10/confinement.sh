#!/usr/bin/env bash
# PyHunter 1.0.0 — script de CONFINEMENT (RHEL / firewalld) généré automatiquement.
# Simulation par défaut : n'affiche que les commandes. Relire puis lancer avec --apply (root, VM de labo).
APPLY=0; [ "$1" = "--apply" ] && APPLY=1
run() { # $1 = description, $2 = commande
  if [ $APPLY -eq 1 ]; then echo "[APPLIQUÉ] $1"; eval "$2"; else echo "[DRY-RUN ] $1"; fi; }

run 'Bloquer 198.51.100.23 (A-002)' 'firewall-cmd --add-rich-rule="rule family=ipv4 source address=198.51.100.23 drop"'
run 'Bloquer 203.0.113.45 (A-001)' 'firewall-cmd --add-rich-rule="rule family=ipv4 source address=203.0.113.45 drop"'
run 'Bloquer 203.0.113.99 (A-003)' 'firewall-cmd --add-rich-rule="rule family=ipv4 source address=203.0.113.99 drop"'
run 'Neutraliser dga-lab.test (A-004)' 'echo "0.0.0.0 dga-lab.test" >> /etc/hosts'
run 'Neutraliser tunnel-lab.test (A-005)' 'echo "0.0.0.0 tunnel-lab.test" >> /etc/hosts'
echo '[MANUEL  ] Isoler le poste 192.168.56.20 du réseau et l analyser (A-004)'
echo '[MANUEL  ] Isoler le poste 192.168.56.31 du réseau et l analyser (A-005)'
[ $APPLY -eq 1 ] && echo "Règles temporaires (non permanentes). Pour persister : firewall-cmd --runtime-to-permanent"
