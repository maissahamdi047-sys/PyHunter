<#
 GÉNÉRATEURS D'ATTAQUES POUR LABORATOIRE ISOLÉ UNIQUEMENT (réseau « host-only » entre VMs).
 Ne jamais cibler une machine qui ne vous appartient pas.
 Charger les fonctions :   . .\scripts\lab_attaques_windows.ps1
#>

function Start-LabScanPorts {          # génère ~20 SYN/s vers une VM cible (scénario S9a)
    param([Parameter(Mandatory)][string]$Cible, [int]$Debut = 1, [int]$Fin = 100)
    $Debut..$Fin | ForEach-Object {
        $c = New-Object Net.Sockets.TcpClient
        $null = $c.BeginConnect($Cible, $_, $null, $null)
        Start-Sleep -Milliseconds 50
        $c.Close()
    }
    Write-Host "Scan $Debut-$Fin terminé vers $Cible"
}

function Start-LabEchecsLogon {        # génère des événements 4625 sur la VM cible (scénario S9b)
    param([Parameter(Mandatory)][string]$Cible, [int]$Nombre = 30, [string]$Compte = "Administrator")
    1..$Nombre | ForEach-Object {
        net use "\\$Cible\IPC$" /user:$Compte "MauvaisMotDePasse$_" 2>$null | Out-Null
        Start-Sleep -Milliseconds 800
    }
    Write-Host "$Nombre tentatives échouées envoyées à $Cible"
}

function Start-LabDnsAleatoire {       # génère des requêtes DNS pseudo-aléatoires (scénario S9c)
    param([int]$Nombre = 14, [string]$Domaine = "dga-lab.test")
    $car = (48..57) + (97..122)
    1..$Nombre | ForEach-Object {
        $label = -join ($car | Get-Random -Count 18 | ForEach-Object { [char]$_ })
        Resolve-DnsName "$label.$Domaine" -ErrorAction SilentlyContinue | Out-Null
        Start-Sleep -Seconds 2
    }
    Write-Host "$Nombre requêtes DNS envoyées vers *.$Domaine"
}
