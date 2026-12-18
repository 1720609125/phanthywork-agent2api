# 构建与打包
# 用法：pwsh -File build.ps1 [-Package]
param([switch]$Package)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$target = "wasm32-unknown-unknown"
cargo build --target $target --release

$artifact = "target/$target/release/agent2api_wasm_phanthy.wasm"
if (-not (Test-Path $artifact)) { throw "未找到构建产物：$artifact" }
Copy-Item $artifact "./phanthy.wasm" -Force
Write-Host ("wasm: {0:N0} bytes" -f (Get-Item "./phanthy.wasm").Length)

if ($Package) {
    $version = (Get-Content pack.json -Raw | ConvertFrom-Json).version
    $dist = Join-Path $root "dist"
    New-Item -ItemType Directory -Force -Path $dist | Out-Null
    $zip = Join-Path $dist "agent2api-wasm-phanthy-$version.zip"
    if (Test-Path $zip) { Remove-Item $zip -Force }
    Compress-Archive -Path "pack.json", "wasm.json", "phanthy.wasm", "assets", "README.md", "LICENSE" -DestinationPath $zip
    Write-Host "package: $zip"

    # Agent2API 社区收录要求：{id}-{version}-wasm32-unknown-unknown.zip + 同名 .sha256
    $release = Join-Path $dist "agent2api-wasm-phanthy-$version-wasm32-unknown-unknown.zip"
    Copy-Item $zip $release -Force
    $hash = (Get-FileHash $release -Algorithm SHA256).Hash.ToLower()
    Set-Content -Path "$release.sha256" -Value "$hash  $(Split-Path $release -Leaf)" -NoNewline
    Write-Host "release: $release"
    Write-Host "sha256:  $hash"
}