# 打 Windows 发布包，并复制到 dist，文件名带版本号。
# 用法：在仓库根目录执行  .\scripts\build-win.ps1

$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

$version = (Select-String -Path Cargo.toml -Pattern '^version\s*=\s*"(.*)"' |
    Select-Object -First 1).Matches.Groups[1].Value
if (-not $version) {
    throw "读不到 Cargo.toml 里的 version"
}

$env:CARGO_TARGET_DIR = Join-Path (Get-Location) "target"
Write-Host "==> CleanPilot v$version · Windows release"
# GUI 不带 mcp，避免把 tokio/rmcp 拖进主程序体积。
cargo build --release --offline --bin cleanpilot
if ($LASTEXITCODE -ne 0) {
    throw "cargo build --release 失败"
}
Write-Host "==> CleanPilot MCP"
cargo build --release --offline --features mcp --bin cleanpilot-mcp
if ($LASTEXITCODE -ne 0) {
    throw "cargo build --release --features mcp 失败"
}

$src = Join-Path $env:CARGO_TARGET_DIR "release\cleanpilot.exe"
$mcp = Join-Path $env:CARGO_TARGET_DIR "release\cleanpilot-mcp.exe"
$dist = Join-Path (Get-Location) "dist"
New-Item -ItemType Directory -Force $dist | Out-Null
$named = Join-Path $dist "CleanPilot-v$version.exe"
$latest = Join-Path $dist "CleanPilot.exe"
Copy-Item $src $named -Force
Copy-Item $src $latest -Force
Copy-Item $mcp (Join-Path $dist "CleanPilot-MCP-v$version.exe") -Force
Copy-Item $mcp (Join-Path $dist "CleanPilot-MCP.exe") -Force

$info = Get-Item $named
Write-Host ("==> 已写入 {0}  ({1:N0} 字节 · {2})" -f $info.FullName, $info.Length, $info.LastWriteTime)
Write-Host ("==> 同步一份到 {0}" -f $latest)
Write-Host ("==> MCP 工具：{0}" -f (Join-Path $dist "CleanPilot-MCP-v$version.exe"))
