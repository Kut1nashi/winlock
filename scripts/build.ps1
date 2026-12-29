param(
    [string]$Version = "0.1.0",
    [string]$Output = "dist\winlock.exe"
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    $outPath = Join-Path $repoRoot $Output
    $outDir = Split-Path -Parent $outPath
    if (-not (Test-Path $outDir)) {
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    }

    $env:GOOS = "windows"
    $env:GOARCH = "amd64"
    $env:CGO_ENABLED = "0"

    $ldflags = "-s -w -X github.com/Kut1nashi/winlock/internal/version.Version=$Version"
    & go build -trimpath -ldflags $ldflags -o $outPath .\cmd\winlock
    if ($LASTEXITCODE -ne 0) {
        throw "go build failed with exit code $LASTEXITCODE"
    }

    $item = Get-Item $outPath
    Write-Host ("Built {0} ({1:N0} bytes)" -f $item.FullName, $item.Length)
}
finally {
    Pop-Location
}
