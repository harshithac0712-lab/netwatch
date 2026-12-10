param(
    [int]$Port = 3307,
    [string]$DataDir = "$env:LOCALAPPDATA\NetWatch\mysql-test"
)

$ErrorActionPreference = "Stop"
$base = "C:\Program Files\MySQL\MySQL Server 8.0"
$mysqld = Join-Path $base "bin\mysqld.exe"

if (-not (Test-Path $mysqld)) {
    throw "mysqld.exe not found at $mysqld"
}

$already = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
if ($already) {
    Write-Host "Port $Port is already in use. Nothing started."
    exit 0
}

New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
$systemTable = Join-Path $DataDir "mysql"
if (-not (Test-Path $systemTable)) {
    Get-ChildItem -Force $DataDir -ErrorAction SilentlyContinue | ForEach-Object {
        Remove-Item -Recurse -Force $_.FullName -ErrorAction SilentlyContinue
    }
    Write-Host "Initializing MySQL test data in $DataDir ..."
    $initErr = "$DataDir-init.err"
    $initOut = "$DataDir-init.out"
    $initProcess = Start-Process -FilePath $mysqld `
        -ArgumentList @("--no-defaults", "--initialize-insecure",
            "--basedir=`"$base`"", "--datadir=`"$DataDir`"") `
        -RedirectStandardError $initErr -RedirectStandardOutput $initOut `
        -WindowStyle Hidden -Wait -PassThru
    if ($initProcess.ExitCode -ne 0) {
        Write-Host "MySQL initialization failed. Last log lines:"
        Get-Content $initErr -ErrorAction SilentlyContinue | Select-Object -Last 20
        throw "MySQL initialization failed with exit code $($initProcess.ExitCode)"
    }
}

$errLog = Join-Path $DataDir "mysqld.err"
$outLog = Join-Path $DataDir "mysqld.out"
$mysqlArgs = @(
    "--no-defaults",
    "--basedir=`"$base`"",
    "--datadir=`"$DataDir`"",
    "--port=$Port",
    "--bind-address=127.0.0.1",
    "--mysqlx=0",
    "--skip-log-bin",
    "--console"
)

Write-Host "Starting MySQL test instance on 127.0.0.1:$Port ..."
$process = Start-Process -FilePath $mysqld -ArgumentList $mysqlArgs `
    -RedirectStandardError $errLog -RedirectStandardOutput $outLog `
    -WindowStyle Hidden -PassThru
$process.Id | Set-Content (Join-Path $DataDir "mysqld.pid")

$ready = $false
for ($i = 0; $i -lt 60; $i++) {
    Start-Sleep -Milliseconds 500
    if ($process.HasExited) { break }
    if ((Test-NetConnection -ComputerName 127.0.0.1 -Port $Port -WarningAction SilentlyContinue).TcpTestSucceeded) {
        $ready = $true
        break
    }
}

if (-not $ready) {
    Write-Host "MySQL did not start. Last log lines:"
    Get-Content $errLog -ErrorAction SilentlyContinue | Select-Object -Last 20
    exit 1
}

Write-Host ""
Write-Host "MySQL test instance ready."
Write-Host "  Host     : 127.0.0.1"
Write-Host "  Port     : $Port"
Write-Host "  User     : root"
Write-Host "  Password : (empty)"
Write-Host "  Data dir : $DataDir"
Write-Host ""
Write-Host "NetWatch creates the 'netwatch' database and its tables automatically."
Write-Host "Stop with: tools\stop-test-mysql.ps1"
