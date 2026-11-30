# Procédure de réponse à incident — PyHunter (NIST SP 800-61r2)

| Phase NIST | Actions | Alertes concernées |
|---|---|---|
| **1. Détection et analyse** | Lancer `pyhunter analyze` ; ouvrir `rapport.html` ; traiter d'abord les alertes **critiques** ; valider les preuves (lignes brutes) ; consulter l'enrichissement des IOC | Toutes |
| **2. Confinement** | Bloquer l'IP source au pare-feu ; restreindre RDP (3389) / SSH (22) ; désactiver le compte ciblé ; isoler du réseau le poste qui émet du DNS suspect | BF-001, BF-002, PS-001, DNS-001 |
| **3. Éradication** | Réinitialiser les mots de passe, forcer MFA / clés SSH ; supprimer malware et persistance sur le poste DNS-001 ; fermer les services inutiles révélés par le scan | BF-*, DNS-001, PS-001 |
| **4. Récupération** | Restauration depuis sauvegarde saine si compromission ; réactivation progressive ; surveillance renforcée 7 à 30 jours | Alertes critiques |
| **5. Post-incident** | Leçons apprises ; ajustement des seuils YAML ; ajout des IOC au blocage ; mise à jour du rapport | Toutes |

## Arbre de décision rapide
1. **Succès après échecs** (alerte critique BF-001/BF-002) → traiter comme **compte compromis** : confinement immédiat + changement des identifiants + revue des actions du compte.
2. **Scan seul** → reconnaissance : bloquer, vérifier l'exposition, surveiller une éventuelle suite (brute force, exploitation).
3. **DNS-001** → poste probablement infecté : isoler, analyser (processus, tâches planifiées), chercher d'autres postes résolvant le même domaine.

## Lien avec la Cyber Kill Chain
Reconnaissance (PS-001) → Exploitation / accès initial (BF-001/002) → Command & Control (DNS-001). L'enchaînement constaté dans le laboratoire reproduit cette chronologie.
