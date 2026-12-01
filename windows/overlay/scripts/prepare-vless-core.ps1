$ErrorActionPreference='Stop'
$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$output=Join-Path $root 'r013vless/payload/VPN013Engine.exe'
$go=(Get-Command go.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$oldToolchain=$env:GOTOOLCHAIN
$oldCgo=$env:CGO_ENABLED
Push-Location (Join-Path $root 'vless-core')
try {
    $env:GOTOOLCHAIN='go1.27.4'
    $env:CGO_ENABLED='0'
    & $go mod verify
    if($LASTEXITCODE -ne 0){throw 'VLESS module verification failed'}
    & $go build -mod=readonly -trimpath -buildvcs=false -ldflags '-s -w' -o $output .
    if($LASTEXITCODE -ne 0){throw 'VLESS core build failed'}
} finally {
    $env:GOTOOLCHAIN=$oldToolchain
    $env:CGO_ENABLED=$oldCgo
    Pop-Location
}
