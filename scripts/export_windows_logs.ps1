<#
 Exporte les événements 4624 (succès) et 4625 (échec) du journal Sécurité Windows
 au format XML lisible par PyHunter.   Exécuter dans PowerShell EN ADMINISTRATEUR.
 Usage :  .\scripts\export_windows_logs.ps1 -Out security_events.xml -Heures 24
#>
param([string]$Out = "security_events.xml", [int]$Heures = 24)
$ms = $Heures * 3600 * 1000
wevtutil qe Security /q:"*[System[(EventID=4624 or EventID=4625) and TimeCreated[timediff(@SystemTime) <= $ms]]]" /f:xml |
    Out-File -Encoding utf8 $Out
$n = (Select-String -Path $Out -Pattern "<EventID>" -AllMatches).Matches.Count
Write-Host "$n événement(s) exporté(s) vers $Out"
