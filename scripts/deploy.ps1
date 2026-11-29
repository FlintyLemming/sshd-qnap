# Install the newest built package on a test NAS (needs passwordless sudo
# there). App Center's "install manually" does the same after the
# unsigned-package check; qpkg_cli refuses unsigned packages.
#   .\scripts\deploy.ps1 -NasHost hf-qts -Arch x86_64
param(
    [string]$NasHost = "hf-qts",
    [string]$Arch = "x86_64"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$pkg = Get-ChildItem (Join-Path $Root "build") -Filter "UserSSHD_*_$Arch.qpkg" | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $pkg) { throw "No UserSSHD_*_$Arch.qpkg in build\ - run scripts\build.ps1 first" }

$stage = "/share/Public/.usersshd-deploy"
ssh $NasHost "mkdir -p $stage"
scp -q $pkg.FullName "${NasHost}:$stage/$($pkg.Name)"
ssh $NasHost "cd $stage && sudo sh ./$($pkg.Name) 2>&1 | tail -5; cd /; rm -rf $stage; echo; for k in Version Enable Install_Path WebUI Visible; do printf '%s = ' `$k; /sbin/getcfg UserSSHD `$k -f /etc/config/qpkg.conf; done; sudo /etc/init.d/UserSSHD.sh status"
