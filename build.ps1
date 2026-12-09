# Windows version of build.sh. Needs Go 1.24+ (https://go.dev/dl/).
#   powershell -ExecutionPolicy Bypass -File build.ps1
$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot 'src')
try {
    $version = (git describe --tags --always --dirty 2>$null); if (-not $version) { $version = 'dev' }
    $ld = "-s -w -X main.version=$version"
    New-Item -ItemType Directory -Force ..\dist | Out-Null
    $env:CGO_ENABLED = '0'; $env:GOOS = 'linux'
    $env:GOARCH = 'arm'; $env:GOARM = '7'
    go vet .; if ($LASTEXITCODE) { throw 'go vet failed' }
    go build -trimpath -ldflags="$ld" -o ..\dist\watchdog-cloudkey-gen1 .; if ($LASTEXITCODE) { throw 'build failed' }
    $env:GOARCH = 'mips64'; $env:GOMIPS64 = 'softfloat'; Remove-Item Env:GOARM
    go build -trimpath -ldflags="$ld" -o ..\dist\watchdog-usg .; if ($LASTEXITCODE) { throw 'build failed' }
    Get-ChildItem ..\dist\watchdog-* | Select-Object Name, Length
} finally { Pop-Location; Remove-Item Env:GOARCH, Env:GOMIPS64, Env:GOOS, Env:CGO_ENABLED -ErrorAction SilentlyContinue }
