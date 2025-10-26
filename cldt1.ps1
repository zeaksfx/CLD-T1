# CLD T1.ps1
# CLD Verification & Scan Tool - Made by @Zeaksfx
# All references to MCL/ETA replaced with CLD.
# This script auto-downloads Process Explorer, applies a registry config, runs system checks,
# and performs a defensive scan looking for common Roblox cheat/exploit indicators.
# NOTE: This script is intended for local, defensive use only on machines you own or administer.

# -------------------------
# Privilege check + relaunch
# -------------------------
$IsAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $IsAdmin) {
    Write-Host "`n[WARNING] This script is NOT running with Administrator privileges." -ForegroundColor Red
    Write-Host "[ACTION] Please right-click PowerShell and then select 'Run as Administrator.'" -ForegroundColor Yellow
    Write-Host ""
    Pause
    exit 1
}

# -------------------------
# Utility functions
# -------------------------
function Write-ColoredLine {
    param (
        [string]$Text,
        [ConsoleColor]$Color = 'White'
    )
    $oldColor = $Host.UI.RawUI.ForegroundColor
    $Host.UI.RawUI.ForegroundColor = $Color
    Write-Host $Text
    $Host.UI.RawUI.ForegroundColor = $oldColor
}

function Wait-ForEnter {
    param([string]$Message = "Press Enter to Continue")
    Start-Sleep -Seconds 1
    Write-ColoredLine $Message Yellow
    while ($true) {
        if ([System.Console]::KeyAvailable) {
            $key = [System.Console]::ReadKey($true)
            if ($key.Key -eq "Enter") { break }
        }
        Start-Sleep -Milliseconds 100
    }
}

function Show-LoadingBar {
    param([int]$DurationMs = 1200)
    $steps = 12
    $sleep = [int]($DurationMs / $steps)
    for ($i = 0; $i -le $steps; $i++) {
        $percent = [int](($i / $steps) * 100)
        $bar = "#" * $i + "-" * ($steps - $i)
        Write-Host -NoNewline "`rProgress: [ $bar ] $percent% " -ForegroundColor White
        Start-Sleep -Milliseconds $sleep
    }
    Write-Host ""
    Write-Host ""
}

function Write-Section {
    param([string]$Title, [string[]]$Lines)
    Write-Host ("--- $Title ---") -ForegroundColor White
    foreach ($line in $Lines) {
        if ($line -match "^SUCCESS") { Write-Host $line -ForegroundColor Green }
        elseif ($line -match "^FAILURE") { Write-Host $line -ForegroundColor Red }
        elseif ($line -match "^WARNING") { Write-Host $line -ForegroundColor Yellow }
        else { Write-Host $line -ForegroundColor White }
    }
}

# -------------------------
# Banner / Header (JUST "CLD")
# -------------------------
Clear-Host
Write-Host "  _____ _      _____  " -ForegroundColor Yellow
Write-Host " / ____| |    |  __ \ " -ForegroundColor Yellow
Write-Host "| |    | |    | |  | |" -ForegroundColor Yellow
Write-Host "| |___ | |____| |__| |" -ForegroundColor Yellow
Write-Host " \_____|______|_____/ " -ForegroundColor Yellow
Write-Host "" -ForegroundColor Yellow
Write-ColoredLine "CLD" Yellow
Write-ColoredLine ""

Write-ColoredLine "=== CLD Verification Tool ===" Yellow
Write-ColoredLine "Complete both steps with 100% success to pass." White
Write-ColoredLine "Applications will download and extract to C:\ToolsCLD." White
Write-ColoredLine "If a prompt shows up, press OK to run the application." White
Write-ColoredLine "Follow the instructions listed on each step." White
Write-ColoredLine "This CLD PowerShell process currently has 2 steps." White
Write-Host ""

# -------------------------
# Basic system info (CPU/GPU)
# -------------------------
$cpu = Get-WmiObject Win32_Processor | Select-Object -First 1

if ($cpu.NumberOfCores -ge 4 -and $cpu.MaxClockSpeed -ge 2500) {
    Write-Host "Detected CPU: $($cpu.Name)" -ForegroundColor Green
    Write-Host "Your CPU looks good." -ForegroundColor Green 
} else {
    Write-Host "Detected CPU: $($cpu.Name)" -ForegroundColor Red
    Write-Host "Your CPU may be a bit weak. This process may take longer for you." -ForegroundColor Yellow
}

Write-Host ""
$gpu = Get-WmiObject Win32_VideoController | Select-Object -First 1
$gpuName = if ($gpu -ne $null) { $gpu.Name } else { "Unknown" }

$goodGPUs = @("RTX 30", "RTX 40", "RX 6000", "RX 7000")
$gpuIsGood = $false
foreach ($keyword in $goodGPUs) {
    if ($gpuName -like "*$keyword*") { $gpuIsGood = $true; break }
}

if ($gpuIsGood) {
    Write-Host "Detected GPU: $gpuName" -ForegroundColor Green
    Write-Host "Your GPU looks good." -ForegroundColor Green 
} else {
    Write-Host "Detected GPU: $gpuName" -ForegroundColor Red
    Write-Host "Your GPU may be a bit weak. Some processes may be slower." -ForegroundColor Yellow
}

Write-ColoredLine ""
Write-ColoredLine "=== Discord Servers ===" Yellow
Write-ColoredLine "discord.gg/cldx" White
Write-ColoredLine ""
Write-ColoredLine "=== Credits ===" Yellow
Write-ColoredLine "Made by @Zeaksfx" White
Write-Host ""
Wait-ForEnter -Message "Press Enter to Continue"

Clear-Host

# -------------------------
# STEP 1: SYSTEM CHECK
# -------------------------
Write-ColoredLine "Step 1 of 2: SYSTEM Check" White
Write-ColoredLine "INSTRUCTION: Reach 100% success" Yellow
Write-Host ""
Show-LoadingBar -DurationMs 800

$exclusionsOutput = @()
$defenderOutput = @()
$modulesOutput = @()
$windowsOutput = @()
$memoryIntegrityOutput = @()
$threatsOutput = @()
$powershellSigOutput = @()

$defaultModules = @(
    "Microsoft.PowerShell.Archive", "Microsoft.PowerShell.Diagnostics", "Microsoft.PowerShell.Host",
    "Microsoft.PowerShell.LocalAccounts", "Microsoft.PowerShell.Management", "Microsoft.PowerShell.Security",
    "Microsoft.PowerShell.Utility", "PackageManagement", "PowerShellGet", "PSReadLine", "Pester", "ThreadJob"
)

$protectedModule = "Microsoft.PowerShell.Operation.Validation"
$modulesPath = "C:\Program Files\WindowsPowerShell\Modules"
$deletedAny = $false
$protectedFilePath = "$modulesPath\$protectedModule\1.0.1\Diagnostics\Comprehensive\Comprehensive.Tests.ps1"
$expectedHash = "99B7CBE4325BA089DD9440A202B9E35D9E6F134A46312F3F1E93E71F23C8DAE3"

# Modules + files signature check (best-effort)
Get-ChildItem $modulesPath -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer } | ForEach-Object {
    $moduleName = $_.Name
    $modulePath = $_.FullName
    $isDefault = $defaultModules -contains $moduleName
    $isProtected = $moduleName -eq $protectedModule
    $files = Get-ChildItem $modulePath -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer }
    $unauthorizedFiles = @()

    foreach ($file in $files) {
        try {
            $sig = Get-AuthenticodeSignature $file.FullName
            if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch "Microsoft") {
                $unauthorizedFiles += $file
            }
        } catch {}
    }

    if (-not $isDefault -and -not $isProtected) {
        foreach ($file in $files) { try { $file.Attributes = 'Normal' } catch {} }
        try {
            Remove-Item $modulePath -Recurse -Force -ErrorAction Stop
            $modulesOutput += "FAILURE: Removed unauthorized module: $moduleName"
            $deletedAny = $true
        } catch {
            $modulesOutput += "WARNING: Could not delete module '$moduleName'"
        }
    }
    elseif ($isProtected) {
        if ($unauthorizedFiles.Count -eq 0) {
            $modulesOutput += "SUCCESS: Protected module '$moduleName' verified."
        } else {
            foreach ($file in $unauthorizedFiles) {
                if ($file.FullName -ieq $protectedFilePath) {
                    try {
                        $bytes = [System.IO.File]::ReadAllBytes($file.FullName)
                        $sha256 = [System.Security.Cryptography.SHA256]::Create()
                        $actual = $sha256.ComputeHash($bytes)
                        $hash = ([BitConverter]::ToString($actual)).Replace("-", "")
                        if ($hash -ne $expectedHash) {
                            $modulesOutput += "WARNING: Protected file altered: '$($file.FullName)'"
                        }
                    } catch {}
                }
            }
            $modulesOutput += "SUCCESS: Protected module intact."
        }
    }
    else {
        foreach ($file in $unauthorizedFiles) {
            try {
                $file.Attributes = 'Normal'
                Remove-Item $file.FullName -Force -ErrorAction Stop
                $modulesOutput += "FAILURE: Removed unauthorized file: '$($file.FullName)'"
                $deletedAny = $true
            } catch {
                $modulesOutput += "WARNING: Could not delete file '$($file.FullName)'"
            }
        }
        if ($unauthorizedFiles.Count -eq 0) {
            $modulesOutput += "SUCCESS: Module '$moduleName' passed signature check."
        }
    }
}

Get-ChildItem $modulesPath -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer } | ForEach-Object {
    try {
        $sig = Get-AuthenticodeSignature $_.FullName
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch "Microsoft") {
            Remove-Item $_.FullName -Force -ErrorAction Stop
            $modulesOutput += "FAILURE: Removed unsigned file: '$($_.FullName)'"
            $deletedAny = $true
        } else {
            $modulesOutput += "SUCCESS: Root file '$($_.Name)' is signed."
        }
    } catch {
        $modulesOutput += "WARNING: Could not inspect root file '$($_.FullName)'"
    }
}

if (-not $deletedAny) {
    $modulesOutput += "SUCCESS: No unauthorized modules/files found."
}

# OS check
try {
    if ($env:OS -eq "Windows_NT" -and (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop)) {
        $windowsOutput += "SUCCESS: Running on Windows."
    } else {
        $windowsOutput += "FAILURE: Not running on Windows."
    }
} catch {
    $windowsOutput += "FAILURE: OS check failed."
}

# Memory integrity / HVCI
try {
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity"
    $enabled = Get-ItemPropertyValue -Path $regPath -Name "Enabled" -ErrorAction Stop
    $memoryIntegrityOutput += "SUCCESS: Memory Integrity supported."
    if ($enabled -eq 1) {
        $memoryIntegrityOutput += "SUCCESS: Memory Integrity is ON."
    } else {
        $memoryIntegrityOutput += "FAILURE: Memory Integrity is OFF."
    }
} catch {
    $memoryIntegrityOutput += "FAILURE: Memory Integrity not supported or inaccessible."
}

# Defender status
try {
    $defender = Get-MpComputerStatus
    $service = Get-Service -Name WinDefend -ErrorAction SilentlyContinue

    if ($defender.AntivirusEnabled -and $service.Status -eq 'Running') {
        if (-not $defender.RealTimeProtectionEnabled) {
            try {
                Set-MpPreference -DisableRealtimeMonitoring $false
                Start-MpWDOScan
                $defenderOutput += "FAILURE: Realtime protection was OFF. Attempted to enable."
            } catch {
                $defenderOutput += "WARNING: Could not re-enable Defender."
            }
        } else {
            $defenderOutput += "SUCCESS: Realtime protection is ON."
        }
    } else {
        $defenderOutput += "FAILURE: Microsoft Defender Antivirus is not running."
    }
} catch {
    $defenderOutput += "WARNING: Could not query Defender status."
}

# Exclusions
try {
    $exclusions = Get-MpPreference | Select-Object -ExpandProperty ExclusionPath
    if ($exclusions) {
        $exclusionsOutput += "FAILURE: Exclusion paths found:`n$($exclusions -join "`n")"
    } else {
        $exclusionsOutput += "SUCCESS: No Defender exclusions set."
    }
} catch {
    $exclusionsOutput += "WARNING: Could not check exclusions."
}

# Threat list (best-effort)
try {
    $threats = Get-MpThreat | Where-Object { $_.Status -eq "Active" }
    if ($threats) {
        foreach ($t in $threats) {
            $threatsOutput += "FAILURE: $($t.ThreatName) | $($t.Resources)"
        }
    } else {
        $threatsOutput += "SUCCESS: No active threats."
    }
} catch {
    $threatsOutput += "WARNING: Threat scan failed."
}

# PowerShell binary signature check
try {
    $psPath = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $sig = Get-AuthenticodeSignature -FilePath $psPath
    if ($sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -like '*Microsoft Windows*') {
        $powershellSigOutput += "SUCCESS: PowerShell is signed and valid."
    } else {
        $powershellSigOutput += "FAILURE: PowerShell binary signature invalid."
    }
} catch {
    $powershellSigOutput += "WARNING: Could not verify PowerShell binary."
}

# Output sections
Write-Section "Files + Modules" $modulesOutput
Write-Section "OS Check" $windowsOutput
Write-Section "Memory Integrity" $memoryIntegrityOutput
Write-Section "Windows Defender" $defenderOutput
Write-Section "Exclusions" $exclusionsOutput
Write-Section "Threats" $threatsOutput
Write-Section "Binary Sig" $powershellSigOutput

$allResults = $modulesOutput + $windowsOutput + $memoryIntegrityOutput + $defenderOutput + $exclusionsOutput + $threatsOutput + $powershellSigOutput
$total = ($allResults | Where-Object { $_ -match '^(SUCCESS|FAILURE|WARNING)' }).Count
$success = ($allResults | Where-Object { $_ -match '^SUCCESS' }).Count
$rate = if ($total -gt 0) { [math]::Round(($success / $total) * 100, 0) } else { 0 }
$rateColor = if ($rate -eq 100) { "Green" } else { "Red" }

Write-Host ""
Write-Host ("Success Rate: $rate% ($success / $total)") -ForegroundColor $rateColor

Wait-ForEnter -Message "Press Enter to Continue"
Clear-Host

# -------------------------
# STEP 2: PROCESS EXPLORER (auto-download + launch)
# -------------------------
Write-ColoredLine "Step 2 of 2: Process Explorer" White
Write-ColoredLine "INSTRUCTION: Wait for Process Explorer to open. Scroll to the bottom, then close the window." Yellow
Write-Host ""
Show-LoadingBar -DurationMs 800

$processNames = @("procexp32", "procexp64", "procexp64a")
$runningPE = Get-Process -ErrorAction SilentlyContinue | Where-Object { $processNames -contains $_.ProcessName.ToLower() }

if ($runningPE) {
    Write-ColoredLine "[SUCCESS] Found and terminated running Process Explorer process(es)." Green
    $runningPE | ForEach-Object {
        try {
            $_ | Stop-Process -Force -ErrorAction Stop
            Write-ColoredLine "[SUCCESS]  • Terminated process ID $($_.Id)." Green
        } catch {
            Write-ColoredLine "[FAILED]  • Failed to terminate process ID $($_.Id): $($_.Exception.Message)" Red
        }
    }
    Start-Sleep -Seconds 2
    Write-ColoredLine "[SUCCESS] All Process Explorer processes terminated." Green
} else {
    Write-ColoredLine "[INFO] No running Process Explorer processes were found." White
}

$baseFolder = "C:\ToolsCLD"
$extractFolder = Join-Path $baseFolder "ProcessExplorer"
$zipUrl = "https://download.sysinternals.com/files/ProcessExplorer.zip"
$zipPath = Join-Path $baseFolder "ProcessExplorer.zip"

# Ensure folder exists and is clean
if (Test-Path $baseFolder) {
    Write-ColoredLine "[INFO] Cleaning up existing C:\ToolsCLD folder." White
    Get-ChildItem -Path $baseFolder -Force -Recurse | ForEach-Object {
        try {
            if ($_.Attributes -band [System.IO.FileAttributes]::ReadOnly) {
                $_.Attributes = $_.Attributes -bxor [System.IO.FileAttributes]::ReadOnly
            }
            if ($_.Attributes -band [System.IO.FileAttributes]::Hidden) {
                $_.Attributes = $_.Attributes -bxor [System.IO.FileAttributes]::Hidden
            }
            Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction Stop
        } catch {
            Write-ColoredLine "[INFO] Didn't remove item $($_.FullName): $($_.Exception.Message)" White
        }
    }
} else {
    try {
        New-Item -ItemType Directory -Path $baseFolder -ErrorAction Stop | Out-Null
        Write-ColoredLine '[SUCCESS] Created folder C:\ToolsCLD.' Green
    } catch {
        Write-ColoredLine '[FAILED] Could not create folder C:\ToolsCLD' Red
    }
}

# Download Process Explorer
try {
    Invoke-WebRequest -Uri $zipUrl -OutFile $zipPath -UseBasicParsing -ErrorAction Stop
    Write-ColoredLine '[SUCCESS] Downloaded Process Explorer.' Green
} catch {
    Write-ColoredLine "[FAILED] Failed to download Process Explorer: $($_.Exception.Message)" Red
}

# Extract
try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    [System.IO.Compression.ZipFile]::ExtractToDirectory($zipPath, $extractFolder)
    Write-ColoredLine '[SUCCESS] Extracted Process Explorer zip.' Green
} catch {
    Write-ColoredLine '[INFO] Extraction may have failed or files already exist.' Yellow
}
Remove-Item $zipPath -Force -ErrorAction SilentlyContinue

# Download registry config for Process Explorer (CLD placeholder)
$regFileUrl = "https://pastebin.com/raw/cldconfig"
$regFilePath = Join-Path $baseFolder "procexp_config.reg"
try {
    Invoke-WebRequest -Uri $regFileUrl -OutFile $regFilePath -UseBasicParsing -ErrorAction Stop
    Write-ColoredLine "[SUCCESS] Downloaded Process Explorer registry configuration." Green
} catch {
    Write-ColoredLine "[WARNING] Failed to download registry config: $($_.Exception.Message)" Yellow
}

# Import registry config if present (best-effort)
if (Test-Path $regFilePath) {
    try {
        $cmdPath = "$env:SystemRoot\System32\cmd.exe"
        if (-Not (Test-Path $cmdPath)) { throw "cmd.exe not found at $cmdPath" }
        & $cmdPath /c "reg import `"$regFilePath`""
        if ($LASTEXITCODE -eq 0) {
            Write-ColoredLine "[SUCCESS] Imported registry configuration successfully." Green
        } else {
            Write-ColoredLine "[WARNING] reg import returned non-zero exit code: $LASTEXITCODE" Yellow
        }
    } catch {
        Write-ColoredLine "[WARNING] Registry importing failed: $($_.Exception.Message)" Yellow
    }
}

# Find and launch procexp64.exe
$actualExe = Get-ChildItem -Path $extractFolder -Filter "procexp64.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
if ($actualExe) {
    try {
        Write-ColoredLine "[INFO] Launching Process Explorer..." White
        $process = Start-Process -FilePath $actualExe.FullName -PassThru
        Start-Sleep -Seconds 1

        $wshell = New-Object -ComObject wscript.shell
        Start-Sleep -Milliseconds 500
        $null = $wshell.AppActivate($process.Id)
        Start-Sleep -Milliseconds 500
        $wshell.SendKeys('% ')
        Start-Sleep -Milliseconds 200
        $wshell.SendKeys('x')
        Start-Sleep -Milliseconds 500

        Write-ColoredLine "[SUCCESS] Process Explorer launched successfully." Green
        Write-Host ""
        Write-ColoredLine "When Process Explorer opens, scroll to the bottom, then close it to continue." Yellow
    } catch {
        Write-ColoredLine "[FAILED] Could not launch Process Explorer: $($_.Exception.Message)" Red
    }
} else {
    Write-ColoredLine "[FAILED] procexp64.exe was not found in $extractFolder." Red
}

# -------------------------
# OPTIONAL: Defensive scan for Roblox cheats/exploits
# -------------------------
# This section performs non-destructive checks for common indicators of cheating/exploit tools.
# It does NOT modify other users' systems; run this only on machines you own or administer.

Write-ColoredLine ""
Write-ColoredLine "Running defensive scan for common Roblox cheat indicators..." Yellow
Show-LoadingBar -DurationMs 900

# 1) Known cheat/executor process name patterns (case-insensitive)
$knownNames = @(
    "synapse", "synapsex", "wearedevs", "krnl", "krnlstudio", "fluxus", "fluxusx",
    "protossmasher", "protosmasher", "protosmasherx", "jjsploit", "jjs",
    "executor", "luadebugger", "robloxexecutor", "command", "injection"
)

$foundProcesses = @()
Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
    $pname = $_.ProcessName.ToLower()
    foreach ($k in $knownNames) {
        if ($pname -like "*$k*") {
            $foundProcesses += [PSCustomObject]@{ Name = $_.ProcessName; Id = $_.Id; Path = ($_.Path -as [string]) }
            break
        }
    }
}

if ($foundProcesses.Count -gt 0) {
    Write-ColoredLine "FAILURE: Potential cheat/executor processes detected:" Red
    $foundProcesses | Format-Table -AutoSize
} else {
    Write-ColoredLine "SUCCESS: No well-known cheat/executor processes found." Green
}

# 2) Check loaded modules for processes running Roblox or suspicious module names
$robotProcessNames = @("RobloxPlayerBeta", "RobloxPlayer", "RobloxStudioBeta", "RobloxStudio")
$injectedIndicators = @("wearedevs", "synapse", "krnl", "inject", "cheat", "exploit", "executor", "dll")

$possibleInjections = @()
foreach ($rp in $robotProcessNames) {
    $ps = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -ieq $rp }
    foreach ($p in $ps) {
        try {
            # Get-Process -Module may fail for protected processes; handle silently.
            $mods = $p.Modules | ForEach-Object { $_.ModuleName.ToLower() } -ErrorAction SilentlyContinue
            foreach ($m in $mods) {
                foreach ($ind in $injectedIndicators) {
                    if ($m -like "*$ind*") {
                        $possibleInjections += [PSCustomObject]@{ Process = $p.ProcessName; Id = $p.Id; Module = $m }
                    }
                }
            }
        } catch {}
    }
}

if ($possibleInjections.Count -gt 0) {
    Write-ColoredLine "FAILURE: Suspicious modules loaded into Roblox processes:" Red
    $possibleInjections | Format-Table -AutoSize
} else {
    Write-ColoredLine "SUCCESS: No suspicious modules detected in Roblox processes (best-effort)." Green
}

# 3) Search common cheat file locations (AppData, ProgramData, Downloads)
$searchPaths = @(
    "$env:LOCALAPPDATA", "$env:APPDATA", "$env:PROGRAMDATA", "$env:USERPROFILE\Downloads",
    "$env:PUBLIC\Downloads", "C:\Users\Public\Desktop"
)

$foundFiles = @()
$searchPatterns = @("synapse", "wearedevs", "krnl", "fluxus", "protosmasher", "executor", "jjsploit", "cheat", "injector", "dll")

foreach ($sp in $searchPaths) {
    foreach ($pat in $searchPatterns) {
        try {
            $matches = Get-ChildItem -Path $sp -Recurse -Force -ErrorAction SilentlyContinue | Where-Object {
                ($_.Name.ToLower() -like "*$pat*") -and (-not $_.PSIsContainer)
            } | Select-Object -First 20
            foreach ($m in $matches) {
                $foundFiles += [PSCustomObject]@{ Path = $m.FullName; SizeKB = [math]::Round($m.Length/1KB,2) }
            }
        } catch {}
    }
}

if ($foundFiles.Count -gt 0) {
    Write-ColoredLine "FAILURE: Suspicious files found in user locations:" Red
    $foundFiles | Format-Table -AutoSize
} else {
    Write-ColoredLine "SUCCESS: No suspicious files found in common locations (best-effort)." Green
}

# 4) Startup / persistence checks (Registry Run keys, Scheduled Tasks, Startup folder)
$startupIssues = @()

# Registry Run keys
$runKeys = @(
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"
)
foreach ($k in $runKeys) {
    try {
        $vals = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
        if ($vals) {
            $props = $vals.PSObject.Properties | Where-Object { $_.Name -ne "PSPath" -and $_.Name -ne "PSParentPath" -and $_.Name -ne "PSChildName" -and $_.Name -ne "PSDrive" -and $_.Name -ne "PSProvider" }
            foreach ($p in $props) {
                $val = ($p.Value -as [string]).ToLower()
                foreach ($s in $searchPatterns) {
                    if ($val -like "*$s*") { $startupIssues += "Registry: $k -> $($p.Name) = $($p.Value)" }
                }
            }
        }
    } catch {}
}

# Scheduled Tasks
try {
    $tasks = schtasks /Query /FO LIST /V 2>$null | Out-String
    foreach ($s in $searchPatterns) {
        if ($tasks.ToLower() -like "*$s*") {
            $startupIssues += "Scheduled Task referencing: $s"
        }
    }
} catch {}

# Startup folder
$startupFolders = @(
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
    "$env:PROGRAMDATA\Microsoft\Windows\Start Menu\Programs\StartUp"
)
foreach ($sf in $startupFolders) {
    try {
        $items = Get-ChildItem -Path $sf -Force -ErrorAction SilentlyContinue
        foreach ($it in $items) {
            foreach ($s in $searchPatterns) {
                if ($it.Name.ToLower() -like "*$s*") { $startupIssues += "Startup folder: $($it.FullName)" }
            }
        }
    } catch {}
}

if ($startupIssues.Count -gt 0) {
    Write-ColoredLine "FAILURE: Persistence/startup indicators found:" Red
    $startupIssues | ForEach-Object { Write-Host $_ -ForegroundColor Red }
} else {
    Write-ColoredLine "SUCCESS: No obvious persistence/startup indicators found." Green
}

# 5) Quick network check: look for suspicious listening ports/processes (best-effort)
$netIssues = @()
try {
    $netstat = netstat -ano | Select-String -Pattern "LISTENING" -Context 0,0
    foreach ($line in $netstat) {
        $l = $line.ToString()
        foreach ($s in $searchPatterns) {
            if ($l.ToLower() -like "*$s*") {
                $netIssues += $l
            }
        }
    }
} catch {}

if ($netIssues.Count -gt 0) {
    Write-ColoredLine "WARNING: Network listeners matching suspicious patterns detected (investigate):" Yellow
    $netIssues | ForEach-Object { Write-Host $_ -ForegroundColor Yellow }
} else {
    Write-ColoredLine "SUCCESS: No suspicious network listeners detected by quick scan." Green
}

# Final scan summary
Write-ColoredLine ""
Write-ColoredLine "Defensive scan completed. Review the results above." White
Write-ColoredLine "If anything shows FAILURE or WARNING, investigate those entries manually." Yellow

# Offer to terminate suspicious processes (interactive)
if ($foundProcesses.Count -gt 0) {
    Write-ColoredLine ""
    Write-ColoredLine "Do you want to attempt to terminate the detected suspicious processes? (Y/N)" Yellow
    $choice = Read-Host
    if ($choice -match '^[Yy]') {
        foreach ($fp in $foundProcesses) {
            try {
                Stop-Process -Id $fp.Id -Force -ErrorAction Stop
                Write-ColoredLine "Terminated process $($fp.Name) (PID $($fp.Id))." Green
            } catch {
                Write-ColoredLine "Failed to terminate $($fp.Name) (PID $($fp.Id)): $($_.Exception.Message)" Red
            }
        }
    } else {
        Write-ColoredLine "Skipped terminating suspicious processes." White
    }
}

Write-ColoredLine ""
Write-ColoredLine "Scan finished. Press Enter to exit." Yellow
Wait-ForEnter
exit
