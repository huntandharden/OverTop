param(
    [string]$Exe = "t:\taskmanager\dist\overtop-portable-windows-amd64\otop.exe",
    [int]$Seconds = 20
)
# Starts `otop govern run` (embedded engine, same hot path as the GUI) and samples its own CPU / memory.
$p = Start-Process -FilePath $Exe -ArgumentList "govern","run","--duration","$($Seconds + 20)s" -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 4
$p.Refresh()
$cpu0 = $p.TotalProcessorTime.TotalSeconds
$t0 = Get-Date
Start-Sleep -Seconds $Seconds
$p.Refresh()
$cpu1 = $p.TotalProcessorTime.TotalSeconds
$elapsed = ((Get-Date) - $t0).TotalSeconds
$cores = [Environment]::ProcessorCount
$cpuPct = (($cpu1 - $cpu0) / $elapsed) * 100.0
"CPU: {0:N2}% of one core ({1:N3}% of {2} cores) | WorkingSet: {3:N1} MiB | Private: {4:N1} MiB | Threads: {5} | Handles: {6}" -f `
    $cpuPct, ($cpuPct / $cores), $cores, ($p.WorkingSet64 / 1MB), ($p.PrivateMemorySize64 / 1MB), $p.Threads.Count, $p.HandleCount
Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
