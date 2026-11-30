<#
 PyHunter 1.0.0 — script de CONFINEMENT généré automatiquement.
 Mode simulation par défaut : n'affiche que les commandes. Utiliser -Apply (PowerShell
 administrateur, VM de laboratoire) après relecture par l'analyste.
#>
param([switch]$Apply)
function Run($msg, [scriptblock]$cmd) {
  if ($Apply) { Write-Host "[APPLIQUÉ] $msg" -ForegroundColor Green; & $cmd }
  else        { Write-Host "[DRY-RUN ] $msg" -ForegroundColor Yellow }
}

