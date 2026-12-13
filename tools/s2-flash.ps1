# s2-flash.ps1 — 以 stage-2 loader（等效 Secure Boot）配置燒錄 Pico 2 W
#
# 用法（PowerShell，於專案根目錄）：
#   tools\s2-flash.ps1 -App firmware\v1\build\door_node_v1.bin -Header firmware\v1\build\door_node_v1.s2hdr.bin -Loader
#   tools\s2-flash.ps1 -App <竄改後.bin> -Header <標頭.bin>        # 只換主韌體 / 標頭（demo 攻擊情境）
#
# flash 配置見 firmware/common/s2_layout.h：loader @0x10000000、標頭 @0x1001F000、主韌體 @0x10020000。
# 注意：主韌體不可再用 .uf2 直接燒（會從 0x10000000 覆寫 loader）。
# 每次 picotool -f 燒完板子會重開機，下一次燒錄需等它重新出現，故內建重試。
param(
    [Parameter(Mandatory = $true)][string]$App,
    [Parameter(Mandatory = $true)][string]$Header,
    [switch]$Loader,
    [string]$LoaderBin = "firmware\stage2\build\stage2_loader.bin"
)
$ErrorActionPreference = "Stop"
$pt = Get-ChildItem "$env:USERPROFILE\.pico-sdk\picotool" -Recurse -Filter picotool.exe | Select-Object -First 1 -ExpandProperty FullName

function Invoke-PicoLoad([string]$file, [string]$addr) {
    for ($i = 0; $i -lt 10; $i++) {
        $o = & $pt load $file -o $addr -f 2>&1 | Out-String
        if ($o -match "application mode" -and $o -notmatch "ERROR") { Write-Output "已燒錄 $file → $addr"; return }
        Start-Sleep -Milliseconds 1500
    }
    throw "燒錄失敗：$file`n$o"
}

if ($Loader) { Invoke-PicoLoad $LoaderBin "0x10000000" }
Invoke-PicoLoad $App    "0x10020000"
Invoke-PicoLoad $Header "0x1001F000"
