# Build build\UserSSHD_<ver>_<arch>.qpkg on Windows (no Docker or QDK needed).
#   .\scripts\build.ps1                      # all architectures
#   .\scripts\build.ps1 -Archs x86_64        # just one
param(
    [string[]]$Archs = @("x86_64", "arm_64", "arm-x41")
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
$Ver = (Get-Content VERSION -Raw).Trim()
$Stage = Join-Path $Root "build\qpkg"

$archMap = @{
    "x86_64"  = @{ GOARCH = "amd64"; GOARM = "" }
    "arm_64"  = @{ GOARCH = "arm64"; GOARM = "" }
    "arm-x41" = @{ GOARCH = "arm";   GOARM = "7" }
}

Write-Host "==> go vet / go test"
go vet ./...
if ($LASTEXITCODE -ne 0) { throw "go vet failed" }
go test ./...
if ($LASTEXITCODE -ne 0) { throw "go test failed" }
$env:GOOS = "linux"; $env:GOARCH = "amd64"
go vet ./...
$vetExit = $LASTEXITCODE
Remove-Item Env:GOOS, Env:GOARCH
if ($vetExit -ne 0) { throw "go vet (linux) failed" }

if (Test-Path $Stage) { Remove-Item -Recurse -Force $Stage }
New-Item -ItemType Directory -Force -Path "$Stage\shared\web", "$Stage\icons" | Out-Null

Write-Host "==> stage package files"
(Get-Content packaging\qpkg\qpkg.cfg -Raw).Replace("@VERSION@", $Ver) | Set-Content -NoNewline -Encoding utf8NoBOM "$Stage\qpkg.cfg"
Copy-Item packaging\qpkg\package_routines "$Stage\"
Copy-Item packaging\qpkg\shared\UserSSHD.sh "$Stage\shared\"
Copy-Item packaging\qpkg\shared\web\api.cgi "$Stage\shared\web\"
Copy-Item web\index.html, web\app.js, web\style.css "$Stage\shared\web\"
go run ./tools/genicons "$Stage\icons"
if ($LASTEXITCODE -ne 0) { throw "genicons failed" }

foreach ($arch in $Archs) {
    if (-not $archMap.ContainsKey($arch)) { throw "Unsupported QPKG arch: $arch" }
    $meta = $archMap[$arch]
    $out = "$Stage\$arch\bin\usersshd"
    Write-Host "==> go build linux/$($meta.GOARCH) for $arch"
    $env:CGO_ENABLED = "0"; $env:GOOS = "linux"; $env:GOARCH = $meta.GOARCH
    if ($meta.GOARM) { $env:GOARM = $meta.GOARM } else { Remove-Item Env:GOARM -ErrorAction SilentlyContinue }
    go build -trimpath -ldflags "-s -w -X main.version=$Ver" -o $out ./cmd/usersshd
    $buildExit = $LASTEXITCODE
    Remove-Item Env:CGO_ENABLED, Env:GOOS, Env:GOARCH, Env:GOARM -ErrorAction SilentlyContinue
    if ($buildExit -ne 0) { throw "go build failed for $arch" }

    Write-Host "==> pack $arch"
    go run ./tools/qpkg-pack -qpkg-dir $Stage -qinstall packaging\qinstall.sh -out-dir build -arch $arch
    if ($LASTEXITCODE -ne 0) { throw "qpkg-pack failed for $arch" }
}

Get-ChildItem build -Filter "UserSSHD_${Ver}_*.qpkg" | ForEach-Object { "{0}  {1:N0} bytes" -f $_.Name, $_.Length }
