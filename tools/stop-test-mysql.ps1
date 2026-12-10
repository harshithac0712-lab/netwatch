param(
    [int]$Port = 3307,
    [string]$DataDir = "$env:LOCALAPPDATA\NetWatch\mysql-test",
    [switch]$Reset
)

$ErrorActionPreference = "Stop"
$base = "C:\Program Files\MySQL\MySQL Server 8.0"
$admin = Join-Path $base "bin\mysqladmin.exe"
$pidFile = Join-Path $DataDir "mysqld.pid"

$serverPid = $null
if (Test-Path $pidFile) {
    $serverPid = Get-Content $pidFile -ErrorAction SilentlyContinue | Select-Object -First 1
}

if (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue) {
    Write-Host "Stopping MySQL test instance on port $Port ..."
    $shutdownErr = Join-Path $DataDir "shutdown.err"
    $shutdownOut = Join-Path $DataDir "shutdown.out"
    try {
        $adminProcess = Start-Process -FilePath $admin `
            -ArgumentList @("-h", "127.0.0.1", "-P", "$Port", "-u", "root", "--skip-password", "shutdown") `
            -RedirectStandardError $shutdownErr -RedirectStandardOutput $shutdownOut `
            -WindowStyle Hidden -Wait -PassThru
        Write-Host "mysqladmin exit code: $($adminProcess.ExitCode)"
    } catch {
        Write-Host "mysqladmin could not run: $($_.Exception.Message)"
    }
}

for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Milliseconds 500
    if (-not (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)) {
        break
    }
}

if ($serverPid) {
    $mysqlProcess = Get-Process -Id $serverPid -ErrorAction SilentlyContinue
    if ($mysqlProcess -and (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)) {
        Stop-Process -Id $serverPid -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
    }
}
Remove-Item -Force $pidFile -ErrorAction SilentlyContinue

if (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue) {
    Write-Host "Port $Port is still listening. Check the process manually."
    exit 1
}

Write-Host "MySQL test instance stopped."

if ($Reset) {
    if (Test-Path $DataDir) {
        Remove-Item -Recurse -Force $DataDir -ErrorAction SilentlyContinue
        Write-Host "Test data removed: $DataDir"
    }
}
