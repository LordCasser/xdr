# 卸载 XDR agent（Windows，管理员 PowerShell）。
param([switch]$Force)
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw '需要管理员权限，请用"以管理员身份运行"的 PowerShell 执行'
}

$dir = Join-Path $env:ProgramData 'XDR'
$bin = Join-Path $dir 'xdr-agent.exe'
$task = 'XDR Agent'

if (Test-Path $bin) {
    $left = @(& $bin uninstall-check 2>&1)
    if ($LASTEXITCODE -ne 0) {
        $left | ForEach-Object { Write-Host $_ }
        $stuck = $left | Where-Object { $_ -match '主机隔离|执行拦截' }
        if (-not $Force -or $stuck) {
            throw '先在控制面解除上述处置再卸载（主机隔离与执行拦截只能由 agent 撤销）'
        }
    }
}

Write-Host '停止 xdr-agent'
if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $task -Confirm:$false
}
Get-Process xdr-agent, xdr-tray -ErrorAction SilentlyContinue | Stop-Process -Force
if ($Force) {
    Get-NetFirewallRule -Group 'XDR Block' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
}

Write-Host '删除 xdr-agent 文件'
Remove-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'XDR' -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force (Join-Path $env:ProgramFiles 'XDR') -ErrorAction SilentlyContinue
if (Test-Path (Join-Path $dir 'sensor.env')) {
    Get-ChildItem $dir -Filter 'identity-*' -Directory | Where-Object { Test-Path (Join-Path $_.FullName 'agent.crt') } |
        Remove-Item -Recurse -Force
    'xdr-agent.exe', 'xdr-agent.exe.prev', 'xdr-agent.new.exe', 'agent.env', 'agent.env.new', 'agent.key.pending',
    'exec-block.xml', 'lsm-policy.dsse.json*', 'lsm-policy.dsse.tmp*', 'uninstall.ps1', 'xdr-agent-uninstall.ps1', 'state', 'logs\agent.log' | ForEach-Object { Join-Path $dir $_ } |
        Where-Object { Test-Path $_ } | Remove-Item -Recurse -Force
} elseif (Test-Path $dir) {
    Remove-Item -Recurse -Force $dir
}

$self = 'XDR Agent Uninstall'
if (Get-ScheduledTask -TaskName $self -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $self -Confirm:$false
}
if ($PSCommandPath -and ($PSCommandPath -like "$dir\xdr-agent-uninstall*" -or $PSCommandPath -like "$env:SystemRoot\Temp\xdr-agent-uninstall*")) {
    Remove-Item -Force $PSCommandPath -ErrorAction SilentlyContinue
}
Write-Host '完成：XDR agent 已卸载'
