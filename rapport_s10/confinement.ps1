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

Run 'Bloquer 198.51.100.23 (A-002)' { New-NetFirewallRule -DisplayName 'PyHunter block 198.51.100.23' -Direction Inbound -RemoteAddress 198.51.100.23 -Action Block | Out-Null }
Run 'Bloquer 203.0.113.45 (A-001)' { New-NetFirewallRule -DisplayName 'PyHunter block 203.0.113.45' -Direction Inbound -RemoteAddress 203.0.113.45 -Action Block | Out-Null }
Run 'Bloquer 203.0.113.99 (A-003)' { New-NetFirewallRule -DisplayName 'PyHunter block 203.0.113.99' -Direction Inbound -RemoteAddress 203.0.113.99 -Action Block | Out-Null }
Run 'Neutraliser dga-lab.test (A-004)' { Add-Content $env:windir\System32\drivers\etc\hosts '0.0.0.0 dga-lab.test' }
Run 'Neutraliser tunnel-lab.test (A-005)' { Add-Content $env:windir\System32\drivers\etc\hosts '0.0.0.0 tunnel-lab.test' }
Write-Host '[MANUEL  ] Isoler le poste 192.168.56.20 du réseau et l''analyser (A-004)' -ForegroundColor Cyan
Write-Host '[MANUEL  ] Isoler le poste 192.168.56.31 du réseau et l''analyser (A-005)' -ForegroundColor Cyan
