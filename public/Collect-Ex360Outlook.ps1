# Read-only Outlook collector for Exchange 360 (Troubleshoot > Outlook on this PC).
#
# Run it on the user's Windows PC, signed in AS THAT USER, in Windows PowerShell (not "Run as administrator").
# It reads that user's Outlook settings from the registry, file sizes, the Application event log, dsregcmd /status,
# DNS and four HTTPS endpoints. It changes nothing, installs nothing and needs no admin rights or modules.
#
# Output:
#   1. Always: a JSON file on the user's Desktop, Ex360-Outlook-<PC>-<yyyyMMdd-HHmm>.json.
#      Open it in Exchange 360 > Troubleshoot > Outlook on this PC > "Open a report file (.json)".
#   2. Also: it posts the same JSON to Exchange 360 at -Server when Exchange 360 runs on this PC (http://localhost:8360).
#      On any other PC the post is skipped and the script says so. That is expected.
#   3. With -Intune (public/intune/ex360-outlook/detect.ps1 is this file with -Intune on, built by tools/build-intune.mjs):
#      run by Intune Remediations as the signed-in user. It saves the full JSON under C:\ProgramData\Ex360\outlook,
#      prints one line, EX360OL1 <compact JSON under 2,000 characters>, that Intune keeps as the detection output,
#      and exits 0 so the (no-op) remediation never runs. Exchange 360 reads that line back through Microsoft Graph.
#
# The file holds the PC name, the user's sign-in name and work address, Outlook file paths and sizes, add-in names
# and network results. It holds no passwords, tokens or mail content.
[CmdletBinding()]
param(
    [string]$Server = 'http://localhost:8360',
    [string]$Domain = '',
    [string]$OutFolder = '',
    [switch]$NoPost,
    [switch]$Intune
)
$ErrorActionPreference = 'Stop'
# 32-bit PowerShell on 64-bit Windows sees the 32-bit registry and no dsregcmd.exe (tested 2026-11-29: Outlook version,
# channel and sign-in state came back empty). Run again in 64-bit Windows PowerShell and hand back its output and exit code.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $ps64 = Join-Path $env:windir 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path -LiteralPath $ps64) {
        # Windows PowerShell 5.1 drops empty arguments to a program, so pass only the values that are set.
        $again = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath, '-Server', $Server)
        if ($Domain) { $again += @('-Domain', $Domain) }
        if ($OutFolder) { $again += @('-OutFolder', $OutFolder) }
        if ($NoPost) { $again += '-NoPost' }
        if ($Intune) { $again += '-Intune' }
        & $ps64 @again
        exit $LASTEXITCODE
    }
}
$errors = New-Object System.Collections.ArrayList
# TLS 1.2 for this PowerShell process only (Windows PowerShell 5.1 on older .NET defaults lower). Not a PC setting.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

function Read-Reg($path, $name) {
    try { return (Get-ItemProperty -LiteralPath $path -Name $name -ErrorAction Stop).$name } catch { return $null }
}
function Note-Error($section, $err) {
    [void]$errors.Add([pscustomobject]@{ section = $section; message = [string]$err.Exception.Message })
}
function Step($text) { if (-not $Intune) { Write-Host "  $text" } }

if (-not $Intune) { Write-Host 'Exchange 360 Outlook collector (read-only)' }
$started = Get-Date

# ---------------------------------------------------------------- This PC
Step 'Reading this PC...'
$pc = [ordered]@{ os = $null; build = $null; uptimeHours = $null; systemDrive = $env:SystemDrive; freeBytes = $null; totalBytes = $null }
try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $pc.os = [string]$os.Caption
    $pc.build = [string]$os.Version
    $pc.uptimeHours = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)
    $disk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='$($env:SystemDrive)'"
    $pc.freeBytes = [int64]$disk.FreeSpace
    $pc.totalBytes = [int64]$disk.Size
} catch { Note-Error 'This PC (Win32_OperatingSystem)' $_ }

# ---------------------------------------------------------------- Outlook
Step 'Reading Outlook...'
$click = 'HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration'
$channels = @{
    '492350f6-3a01-4f97-b9c0-c7c6ddf67d60' = 'Current Channel'
    '55336b82-a18d-4dd6-b5f6-9e5095c314a6' = 'Monthly Enterprise Channel'
    '7ffbc6bf-bc32-4f92-8982-f9dd17fd3114' = 'Semi-Annual Enterprise Channel'
    'b8f9b850-328d-4355-9145-c59439a0c4cf' = 'Semi-Annual Enterprise Channel (Preview)'
    '64256afe-f5d9-4f86-8936-8840a6a4f5be' = 'Current Channel (Preview)'
    '5440fd1f-7ecb-4221-8110-145efaa6372f' = 'Beta Channel'
}
$channelUrl = Read-Reg $click 'UpdateChannel'
if (-not $channelUrl) { $channelUrl = Read-Reg $click 'CDNBaseUrl' }
$channel = $null
if ($channelUrl) {
    $guid = ([string]$channelUrl).TrimEnd('/').Split('/')[-1]
    if ($channels.ContainsKey($guid)) { $channel = $channels[$guid] } else { $channel = [string]$channelUrl }
}
$platform = Read-Reg $click 'Platform'
$bitness = $null
if ($platform -eq 'x64') { $bitness = '64-bit' } elseif ($platform -eq 'x86') { $bitness = '32-bit' } elseif ($platform) { $bitness = [string]$platform }
$updates = Read-Reg $click 'UpdatesEnabled'
$updatesEnabled = $null
if ($updates -ne $null) { $updatesEnabled = -not ([string]$updates -match '^(false|0)$') }
$classicPath = Read-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\OUTLOOK.EXE' '(default)'
$newOutlook = $false
try { $newOutlook = [bool](Get-AppxPackage -Name 'Microsoft.OutlookForWindows' -ErrorAction Stop) } catch { Note-Error 'New Outlook (Get-AppxPackage)' $_ }
$outlook = [ordered]@{
    version = Read-Reg $click 'VersionToReport'
    channel = $channel
    bitness = $bitness
    updatesEnabled = $updatesEnabled
    classicPath = $classicPath
    newOutlookInstalled = $newOutlook
    useNewOutlook = Read-Reg 'HKCU:\Software\Microsoft\Office\16.0\Outlook\Preferences' 'UseNewOutlook'
    running = [bool](Get-Process -Name OUTLOOK -ErrorAction SilentlyContinue)
}

# ---------------------------------------------------------------- Profiles and data files
Step 'Reading profiles and data files...'
$profiles = @()
$profileRoot = 'HKCU:\Software\Microsoft\Office\16.0\Outlook\Profiles'
if (Test-Path -LiteralPath $profileRoot) {
    foreach ($item in Get-ChildItem -LiteralPath $profileRoot) { $profiles += [pscustomobject]@{ name = $item.PSChildName } }
}
$defaultProfile = Read-Reg 'HKCU:\Software\Microsoft\Office\16.0\Outlook' 'DefaultProfile'
$dataFiles = @()
$folders = @((Join-Path $env:LOCALAPPDATA 'Microsoft\Outlook'), (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'Outlook Files'))
foreach ($folder in $folders) {
    if (-not (Test-Path -LiteralPath $folder)) { continue }
    try {
        foreach ($file in @(Get-ChildItem -LiteralPath $folder -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.ost', '.pst' } | Select-Object -First 30)) {
            $dataFiles += [pscustomobject]@{ name = $file.Name; type = $file.Extension.TrimStart('.').ToLower(); path = $file.FullName; bytes = [int64]$file.Length; lastWrite = $file.LastWriteTime.ToString('o') }
        }
    } catch { Note-Error "Data files in $folder" $_ }
}
$policyKey = 'HKCU:\Software\Policies\Microsoft\Office\16.0\Outlook'
$cachedPolicy = Read-Reg "$policyKey\Cached Mode" 'Enable'
$cachedModeEnabled = $null
if ($cachedPolicy -ne $null) { $cachedModeEnabled = ([int]$cachedPolicy -eq 1) }
$policies = [ordered]@{
    cachedModeEnabled = $cachedModeEnabled
    syncWindowMonths = Read-Reg "$policyKey\Cached Mode" 'SyncWindowSetting'
    maxLargeFileSizeMB = Read-Reg "$policyKey\PST" 'MaxLargeFileSize'
}
$maxUser = Read-Reg 'HKCU:\Software\Microsoft\Office\16.0\Outlook\PST' 'MaxLargeFileSize'
if (-not $policies.maxLargeFileSizeMB -and $maxUser) { $policies.maxLargeFileSizeMB = $maxUser }

# ---------------------------------------------------------------- Add-ins
Step 'Reading add-ins...'
$addins = @()
foreach ($key in @('HKCU:\Software\Microsoft\Office\Outlook\Addins', 'HKLM:\SOFTWARE\Microsoft\Office\Outlook\Addins', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Office\Outlook\Addins')) {
    if (-not (Test-Path -LiteralPath $key)) { continue }
    foreach ($item in Get-ChildItem -LiteralPath $key -ErrorAction SilentlyContinue) {
        $props = Get-ItemProperty -LiteralPath $item.PSPath -ErrorAction SilentlyContinue
        $addins += [pscustomobject]@{ name = $item.PSChildName; friendlyName = [string]$props.FriendlyName; loadBehavior = $props.LoadBehavior; location = ($key -replace ':\\.*', '') }
    }
}
$disabledItems = 0
$res = 'HKCU:\Software\Microsoft\Office\16.0\Outlook\Resiliency\DisabledItems'
if (Test-Path -LiteralPath $res) {
    try { $disabledItems = @((Get-Item -LiteralPath $res).Property).Count } catch { Note-Error 'Disabled items' $_ }
}

# ---------------------------------------------------------------- Sign-in and identity
Step 'Reading sign-in state (dsregcmd /status)...'
$identity = [ordered]@{ dsregOk = $false }
try {
    $lines = & "$env:windir\System32\dsregcmd.exe" /status 2>$null
    foreach ($line in $lines) {
        if ($line -match '^\s*(AzureAdJoined|DomainJoined|WorkplaceJoined|AzureAdPrt|TenantName|DeviceId)\s*:\s*(.+?)\s*$') {
            $identity[$Matches[1].Substring(0, 1).ToLower() + $Matches[1].Substring(1)] = $Matches[2]
        }
    }
    $identity.dsregOk = $true
} catch { Note-Error 'dsregcmd /status' $_ }
$officeAccounts = @()
$idRoot = 'HKCU:\Software\Microsoft\Office\16.0\Common\Identity\Identities'
if (Test-Path -LiteralPath $idRoot) {
    foreach ($item in Get-ChildItem -LiteralPath $idRoot -ErrorAction SilentlyContinue) {
        $props = Get-ItemProperty -LiteralPath $item.PSPath -ErrorAction SilentlyContinue
        $address = [string]$props.EmailAddress
        if (-not $address -and [string]$props.SignInName -match '@') { $address = [string]$props.SignInName }
        if ($address) { $officeAccounts += [pscustomobject]@{ email = $address; provider = [string]$props.ProviderId } }
    }
}

# ---------------------------------------------------------------- Autodiscover
Step 'Checking Autodiscover...'
# The work address to check: never a consumer mailbox (tested 2026-11-29: a Gmail account was picked and checked).
# Order: a work account signed in to Office, the Windows sign-in (whoami /upn), then OST files named after an address.
$consumer = '@(gmail|googlemail|outlook|hotmail|live|msn|yahoo|icloud|me|aol|proton|protonmail)\.'
$email = ''
$candidates = @($officeAccounts | ForEach-Object { $_.email })
try { $upn = [string](& "$env:windir\System32\whoami.exe" /upn 2>$null); if ($upn -match '^[^@\s]+@[^@\s]+$') { $candidates += $upn.Trim() } } catch { }
$candidates += @($dataFiles | Where-Object { $_.type -eq 'ost' -and $_.name -match '^[^@\s]+@[^@\s]+\.ost$' } | ForEach-Object { $_.name -replace '\.ost$', '' })
$work = @($candidates | Where-Object { $_ -and $_ -notmatch $consumer })
if ($work.Count) { $email = $work[0] }
if (-not $Domain -and $email) { $Domain = $email.Split('@')[-1] }
$auto = [ordered]@{ domain = $Domain; dnsHost = $null; dnsResult = 'No domain was found or passed (-Domain), so DNS was not checked.'; email = $email; jsonUrl = $null; jsonError = $null; registry = @{} }
if ($Domain) {
    try {
        $answer = Resolve-DnsName -Name "autodiscover.$Domain" -Type CNAME -ErrorAction Stop | Where-Object { $_.Type -eq 'CNAME' } | Select-Object -First 1
        if ($answer) { $auto.dnsHost = [string]$answer.NameHost; $auto.dnsResult = "CNAME autodiscover.$Domain -> $($answer.NameHost)" }
        else { $auto.dnsResult = "autodiscover.$Domain answered, but not with a CNAME." }
    } catch { $auto.dnsResult = "autodiscover.$Domain did not return a CNAME. $($_.Exception.Message)" }
}
if ($email) {
    try {
        $uri = "https://autodiscover-s.outlook.com/autodiscover/autodiscover.json/v1.0/$([uri]::EscapeDataString($email))?Protocol=Autodiscoverv1"
        $answer = Invoke-RestMethod -Uri $uri -UseBasicParsing -TimeoutSec 15
        $auto.jsonUrl = [string]$answer.Url
    } catch { $auto.jsonError = [string]$_.Exception.Message }
}
$adKey = 'HKCU:\Software\Microsoft\Office\16.0\Outlook\AutoDiscover'
if (Test-Path -LiteralPath $adKey) {
    $props = Get-ItemProperty -LiteralPath $adKey -ErrorAction SilentlyContinue
    foreach ($p in $props.PSObject.Properties) { if ($p.Name -notmatch '^PS') { $auto.registry[$p.Name] = [string]$p.Value } }
}

# ---------------------------------------------------------------- Network
Step 'Checking the network (about 20 seconds at most)...'
$tcp = @()
foreach ($target in @('outlook.office365.com', 'outlook.office.com', 'autodiscover-s.outlook.com', 'login.microsoftonline.com')) {
    $ok = $false
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $iar = $client.BeginConnect($target, 443, $null, $null)
        $ok = $iar.AsyncWaitHandle.WaitOne(5000, $false) -and $client.Connected
        $client.Close()
    } catch { $ok = $false }
    $tcp += [pscustomobject]@{ target = "${target}:443"; ok = [bool]$ok }
}
$https = @()
foreach ($url in @('https://outlook.office365.com/owa/healthcheck.htm', 'https://login.microsoftonline.com/common/discovery/keys')) {
    try {
        $r = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 15
        $https += [pscustomobject]@{ url = $url; ok = $true; status = [int]$r.StatusCode; error = $null }
    } catch {
        $code = $null
        if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
        # Any HTTP answer means TLS worked; only a connection or certificate failure counts as a failure.
        $https += [pscustomobject]@{ url = $url; ok = [bool]$code; status = $code; error = [string]$_.Exception.Message }
    }
}
$inet = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$proxy = [ordered]@{ userProxy = $null; autoConfigUrl = Read-Reg $inet 'AutoConfigURL'; winhttp = $null }
if ((Read-Reg $inet 'ProxyEnable') -eq 1) { $proxy.userProxy = Read-Reg $inet 'ProxyServer' }
try { $proxy.winhttp = ((& "$env:windir\System32\netsh.exe" winhttp show proxy) -join ' ' -replace '\s+', ' ').Trim() } catch { Note-Error 'netsh winhttp show proxy' $_ }

# ---------------------------------------------------------------- Crashes and hangs
Step 'Reading Outlook crashes from the Application log (last 7 days)...'
$crashes = [ordered]@{ days = 7; events = @(); error = $null }
try {
    # Only Windows Error Reporting's two providers: other apps' events with ids 1000/1002 can carry message resources
    # Windows cannot load, which made the whole read fail (tested 2026-11-29). Properties[0] is the application name.
    $events = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Application Error', 'Application Hang'; Id = 1000, 1002; StartTime = (Get-Date).AddDays(-7) } -ErrorAction Stop |
        Where-Object { ($_.Properties.Count -gt 0 -and [string]$_.Properties[0].Value -match '^outlook\.exe$') -or $_.Message -match 'OUTLOOK\.EXE' } | Select-Object -First 20
    foreach ($e in $events) {
        $module = $null
        if ($e.Id -eq 1000 -and $e.Properties.Count -gt 3) { $module = [string]$e.Properties[3].Value }
        $kind = 'Hang'
        if ($e.Id -eq 1000) { $kind = 'Crash' }
        $crashes.events += [pscustomobject]@{ time = $e.TimeCreated.ToString('o'); kind = $kind; id = $e.Id; module = $module }
    }
} catch {
    if ($_.Exception.Message -notmatch 'No events were found') { $crashes.error = [string]$_.Exception.Message; Note-Error 'Application event log' $_ }
}

# ---------------------------------------------------------------- Save and post
$report = [ordered]@{
    schema = 'ex360.outlook-client'
    version = 2
    collectedAt = (Get-Date).ToString('o')
    computer = $env:COMPUTERNAME
    user = "$env:USERDOMAIN\$env:USERNAME"
    pc = $pc
    outlook = $outlook
    profiles = $profiles
    defaultProfile = $defaultProfile
    dataFiles = $dataFiles
    policies = $policies
    addins = $addins
    resiliency = @{ disabledItems = $disabledItems }
    identity = $identity
    officeAccounts = $officeAccounts
    autodiscover = $auto
    network = [ordered]@{ tcp = $tcp; https = $https; proxy = $proxy }
    crashes = $crashes
    errors = $errors
}
$json = $report | ConvertTo-Json -Depth 6

if ($Intune) {
    # Full report on the device, for a technician who opens it later.
    try {
        $dir = Join-Path $env:ProgramData 'Ex360\outlook'
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        $file = Join-Path $dir ("Ex360-Outlook-{0}-{1}-{2}.json" -f $env:COMPUTERNAME, $env:USERNAME, (Get-Date -Format 'yyyyMMdd-HHmm'))
        [IO.File]::WriteAllText($file, $json, (New-Object System.Text.UTF8Encoding($false)))
    } catch { $file = $null }
    # Compact form for the Intune detection output (lib/outlook-findings.js expandCompact reads it back).
    $gbOf = { param($b) if ($b) { [math]::Round([double]$b / 1GB, 1) } else { $null } }
    $c = [ordered]@{
        s = 'ex360ol'; v = 1; at = $report.collectedAt; pc = $env:COMPUTERNAME; u = $report.user; file = $file
        os = $pc.os; up = $pc.uptimeHours; fr = (& $gbOf $pc.freeBytes); tot = (& $gbOf $pc.totalBytes)
        ol = [ordered]@{ v = $outlook.version; ch = $outlook.channel; b = $outlook.bitness; upd = $outlook.updatesEnabled; cl = [bool]$outlook.classicPath; nw = $outlook.newOutlookInstalled; un = $outlook.useNewOutlook; run = $outlook.running }
        pr = @($profiles | ForEach-Object { $_.name }); dp = $defaultProfile
        f = @($dataFiles | ForEach-Object { [pscustomobject]@{ n = $_.name; t = $_.type; g = (& $gbOf $_.bytes); unc = [bool]($_.path -like '\\*') } })
        cm = $policies.cachedModeEnabled; mx = $policies.maxLargeFileSizeMB
        # Only add-ins that do not load normally (LoadBehavior other than 3); an = how many are registered in all.
        a = @($addins | Where-Object { [string]$_.loadBehavior -ne '3' } | ForEach-Object { [pscustomobject]@{ n = $(if ($_.friendlyName) { $_.friendlyName } else { $_.name }); lb = $_.loadBehavior } })
        an = @($addins).Count
        di = $disabledItems
        id = [ordered]@{ ok = $identity.dsregOk; aj = $identity.azureAdJoined; dj = $identity.domainJoined; wj = $identity.workplaceJoined; prt = $identity.azureAdPrt; tn = $identity.tenantName }
        oa = @($officeAccounts | ForEach-Object { $_.email })
        ad = [ordered]@{ d = $auto.domain; h = $auto.dnsHost; e = $auto.email; u = $auto.jsonUrl; er = $auto.jsonError; r = @($auto.registry.Keys) }
        t = @($tcp | ForEach-Object { [pscustomobject]@{ n = $_.target; ok = $_.ok } })
        h = @($https | ForEach-Object { [pscustomobject]@{ n = $_.url; ok = $_.ok; st = $_.status } })
        px = [ordered]@{ u = $proxy.userProxy; pac = $proxy.autoConfigUrl; w = $proxy.winhttp }
        cr = [ordered]@{ n = @($crashes.events).Count; m = @($crashes.events | ForEach-Object { $_.module } | Where-Object { $_ } | Select-Object -Unique -First 3); er = $crashes.error }
        e = @($errors | ForEach-Object { [pscustomobject]@{ n = $_.section; m = $_.message } })
    }
    $line = $c | ConvertTo-Json -Depth 5 -Compress
    # Intune keeps about 2,048 characters of output. Trim the least useful parts until the line fits.
    $cuts = @(
        { $c.px.w = $null }, { $c.file = $null }, { foreach ($x in $c.e) { $x.m = '' } },
        { foreach ($x in $c.h) { $x.n = '' } }, { $c.a = @($c.a | Select-Object -First 8) },
        { $c.f = @($c.f | Select-Object -First 5) }, { $c.pr = @($c.pr | Select-Object -First 3) }, { $c.os = $null }
    )
    foreach ($cut in $cuts) {
        if ($line.Length -le 1990) { break }
        & $cut
        $line = $c | ConvertTo-Json -Depth 5 -Compress
    }
    Write-Output ("EX360OL1 " + $line)
    exit 0
}

if (-not $OutFolder) { $OutFolder = [Environment]::GetFolderPath('Desktop') }
if (-not (Test-Path -LiteralPath $OutFolder)) { $OutFolder = $HOME }
$path = Join-Path $OutFolder ("Ex360-Outlook-{0}-{1}.json" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmm'))
[IO.File]::WriteAllText($path, $json, (New-Object System.Text.UTF8Encoding($false)))

$posted = $false
if (-not $NoPost) {
    try {
        Invoke-RestMethod -Method Post -Uri ($Server.TrimEnd('/') + '/api/outlook-client') -ContentType 'application/json' -Body ([Text.Encoding]::UTF8.GetBytes($json)) -TimeoutSec 5 | Out-Null
        $posted = $true
    } catch { $posted = $false }
}

$secs = [math]::Round(((Get-Date) - $started).TotalSeconds)
Write-Host ''
Write-Host "Done in $secs seconds. Nothing on this PC was changed." -ForegroundColor Green
Write-Host "Saved: $path" -ForegroundColor Green
if ($posted) { Write-Host "Posted to $Server. In Exchange 360 open Troubleshoot > Outlook on this PC and click 'Show the last posted report'." }
else { Write-Host "Not posted: Exchange 360 is not running on this PC ($Server). That is expected on a user's PC. Copy the file above to the PC that runs Exchange 360 and click 'Open a report file (.json)'." -ForegroundColor Yellow }
if ($errors.Count) { Write-Host "$($errors.Count) part(s) could not be read; the report lists them under 'Could not read'." -ForegroundColor Yellow }
