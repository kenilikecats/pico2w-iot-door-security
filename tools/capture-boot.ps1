# 遠端重開 Pico 並擷取開機 log（序列埠重列舉時自動重連）
param([int]$Seconds = 45)
$picotool = "$env:USERPROFILE\.pico-sdk\picotool\2.3.1\picotool\picotool.exe"

"[host] 送出重開指令..."
& $picotool reboot -f 2>&1 | ForEach-Object { "[picotool] $_" }

$end = (Get-Date).AddSeconds($Seconds)
$sp = $null
while ((Get-Date) -lt $end) {
    if (-not $sp -or -not $sp.IsOpen) {
        $port = (Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue |
                 Where-Object { $_.InstanceId -match 'VID_2E8A' -and $_.Class -eq 'Ports' }).FriendlyName -replace '.*\((COM\d+)\).*','$1'
        if ($port) {
            try {
                $sp = New-Object System.IO.Ports.SerialPort $port,115200,None,8,One
                $sp.Encoding = [System.Text.Encoding]::UTF8
                $sp.ReadTimeout = 500
                $sp.DtrEnable = $true; $sp.Open()
                "[host] 已連上 $port"
            } catch { $sp = $null }
        }
        Start-Sleep -Milliseconds 200
        continue
    }
    try {
        $s = $sp.ReadExisting()
        if ($s) { $s -split "`r?`n" | Where-Object { $_ -ne '' } | ForEach-Object { "PICO> $_" } }
    } catch { "[host] 序列埠中斷，重連中"; try { $sp.Close() } catch {}; $sp = $null }
    Start-Sleep -Milliseconds 200
}
if ($sp -and $sp.IsOpen) { $sp.Close() }
"[host] 擷取結束"
