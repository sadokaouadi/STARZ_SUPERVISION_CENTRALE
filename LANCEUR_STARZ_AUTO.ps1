# STARZ_SUPERVISION_AUTO_RUNNER_V2
# Lanceur de la supervision STARZ, pas du compteur de production.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$modules = @{
    'STARZ_SUPERVISION_M1' = @{ Bat = 'DEMARRER_SUPERVISION.bat'; Port = 8766; Attente = 25 }
    'STARZ_SUPERVISION_M2' = @{ Bat = 'DEMARRER_SUPERVISION_RDC.bat'; Port = 8767; Attente = 25 }
    'STARZ_SUPERVISION_CENTRALE' = @{ Bat = 'DEMARRER_SUPERVISION_CENTRALE.bat'; Port = 8770; Attente = 35 }
}
try {
    $nom = Split-Path -Path $PSScriptRoot -Leaf
    if (-not $modules.ContainsKey($nom)) {
        throw ('Dossier de supervision inconnu : ' + $nom)
    }
    $m = $modules[$nom]
    Start-Sleep -Seconds $m.Attente

    # Eviter de lancer une deuxieme supervision sur le meme port.
    $ecoutes = @(Get-NetTCPConnection -LocalPort $m.Port -State Listen -ErrorAction SilentlyContinue)
    if ($ecoutes.Count -gt 0) { exit 0 }

    $bat = Join-Path $PSScriptRoot $m.Bat
    if (-not (Test-Path -LiteralPath $bat -PathType Leaf)) {
        throw ('Demarrage absent : ' + $bat)
    }
    Start-Process -FilePath $bat -WorkingDirectory $PSScriptRoot -ErrorAction Stop
}
catch {
    try {
        $journal = Join-Path $PSScriptRoot 'DEMARRAGE_AUTO_ERREURS.txt'
        $message = ('{0} : {1}' -f (Get-Date -Format 's'), $_.Exception.Message)
        Add-Content -LiteralPath $journal -Value $message -Encoding UTF8
    }
    catch {}
    exit 1
}
