param(
    [string]$OutDir = "dist-windows"
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot

$stage = Join-Path $OutDir "portable-stage"
Remove-Item -Recurse -Force $OutDir -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $stage | Out-Null

$exePath = Join-Path $repoRoot "target\release\sondakit-app.exe"
if (-not (Test-Path $exePath)) {
    throw "Release binary not found at $exePath. Run 'npx tauri build --bundles nsis' in apps/app first."
}

Copy-Item $exePath (Join-Path $stage "Sondakit.exe")
Set-Content -Path (Join-Path $stage "sondakit.portable") -Value "portable-mode=1" -NoNewline
Copy-Item (Join-Path $repoRoot "LICENSE") (Join-Path $stage "LICENSE")
Copy-Item (Join-Path $repoRoot "README.md") (Join-Path $stage "README.md")

$portableZip = Join-Path $OutDir "Sondakit-windows-x64-portable.zip"
Compress-Archive -Path "$stage\*" -DestinationPath $portableZip -Force
Remove-Item -Recurse -Force $stage

$installer = Get-ChildItem (Join-Path $repoRoot "target\release\bundle\nsis\*.exe") -ErrorAction SilentlyContinue | Select-Object -First 1
if ($installer) {
    Copy-Item $installer.FullName (Join-Path $OutDir $installer.Name)
}

Get-ChildItem "$OutDir\*.exe", "$OutDir\*.zip" | ForEach-Object {
    $hash = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower()
    "$hash  $($_.Name)"
} | Set-Content (Join-Path $OutDir "SHA256SUMS-windows.txt")

Get-ChildItem $OutDir | Format-Table Name, Length -AutoSize
