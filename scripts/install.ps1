# PowerShell install script (Windows)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

cargo build --release --manifest-path crates\zmtd\Cargo.toml
cargo build --release --manifest-path crates\zmt-cli\Cargo.toml

Copy-Item -Path target\release\zmtd.exe -Destination C:\Windows\System32\zmtd.exe -Force
Copy-Item -Path target\release\zmt-cli.exe -Destination C:\Windows\System32\zmt-cli.exe -Force

Write-Host "Installed zmtd.exe and zmt-cli.exe to C:\Windows\System32" -ForegroundColor Green