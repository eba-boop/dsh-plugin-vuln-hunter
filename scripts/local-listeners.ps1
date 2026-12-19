# 本机监听端口与进程归属采集脚本（只读，不需要管理员权限）
# 用法：powershell -NoProfile -ExecutionPolicy Bypass -File scripts/local-listeners.ps1 -OutFile local-listeners.json
# 输出 JSON 对象：{ "os": {...}, "listeners": [ {port, address, bind, pid, processName, service, exePath, fileVersion, product, company}, ... ] }
# 也可以把 "listeners" 数组单独保存为文件；asset_scan 的 localListenersPath 同时接受纯数组与 {os, listeners} 两种格式。
param(
  [Parameter(Mandatory = $true)][string]$OutFile
)
$ErrorActionPreference = 'SilentlyContinue'

$osInfo = $null
try {
  $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
  $win = Get-CimInstance Win32_OperatingSystem
  $osInfo = [pscustomobject]@{
    family         = 'windows'
    name           = [string]$cv.ProductName
    caption        = [string]$win.Caption
    version        = [string]$win.Version
    build          = [string]$cv.CurrentBuild
    displayVersion = [string]$cv.DisplayVersion
  }
} catch { }

$serviceByPid = @{}
try {
  Get-CimInstance Win32_Service | ForEach-Object {
    if ($_.ProcessId -gt 0) { $serviceByPid[[int]$_.ProcessId] = [string]$_.Name }
  }
} catch { }

$best = @{}
try {
  foreach ($conn in @(Get-NetTCPConnection -State Listen)) {
    $port = 0
    try { $port = [int]$conn.LocalPort } catch { $port = 0 }
    if ($port -le 0) { continue }
    $addr = [string]$conn.LocalAddress
    if (-not $addr) { continue }
    $bind = 'specific'
    $rank = 2
    if ($addr -eq '0.0.0.0' -or $addr -eq '::' -or $addr -eq '[::]') { $bind = 'all'; $rank = 3 }
    elseif ($addr -like '127.*' -or $addr -eq '::1' -or $addr -eq '[::1]') { $bind = 'loopback'; $rank = 1 }
    if (-not $best.ContainsKey($port) -or $rank -gt $best[$port].rank) {
      $best[$port] = @{ rank = $rank; bind = $bind; addr = $addr; port = $port; pid = [int]$conn.OwningProcess }
    }
  }
} catch { }

$listeners = @()
foreach ($key in ($best.Keys | Sort-Object)) {
  $item = $best[$key]
  $pidValue = [int]$item.pid
  $processName = ''
  $exePath = $null
  $fileVersion = ''
  $product = ''
  $company = ''
  try {
    $proc = Get-Process -Id $pidValue -ErrorAction Stop
    $processName = [string]$proc.ProcessName
    if ($proc.Path) { $exePath = [string]$proc.Path }
  } catch { }
  if ($exePath) {
    try {
      $vi = (Get-Item -LiteralPath $exePath).VersionInfo
      if ($vi) {
        $fileVersion = [string]$vi.FileVersion
        $product = [string]$vi.ProductName
        $company = [string]$vi.CompanyName
      }
    } catch { }
  }
  $service = $null
  if ($serviceByPid.ContainsKey($pidValue)) { $service = [string]$serviceByPid[$pidValue] }
  $listeners += [pscustomobject]@{
    port        = [int]$item.port
    address     = [string]$item.addr
    bind        = [string]$item.bind
    pid         = $pidValue
    processName = $processName
    service     = $service
    exePath     = $exePath
    fileVersion = $fileVersion
    product     = $product
    company     = $company
  }
}

$payload = [pscustomobject]@{ os = $osInfo; listeners = $listeners }
$json = $payload | ConvertTo-Json -Depth 6 -Compress
$utf8 = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($OutFile, $json, $utf8)
