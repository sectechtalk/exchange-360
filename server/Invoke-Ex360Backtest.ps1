# DLP backtest, Engine 2 (opt-in). The only Ex360 script that creates anything in the tenant: one compliance search
# per draft rule, named ex360-backtest-<yyyyMMdd-HHmmss>-a to -f (one letter per rule), scoped to one mailbox. It starts the search,
# reads a preview, then removes the preview action and the search. Every name is checked before any call, and
# removal only ever targets a name this run created. The token is read from a file, never from the command line.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$TokenPath,
    [Parameter(Mandatory)][string]$Organization,
    [Parameter()][string]$UserPrincipalName = '',
    [Parameter(Mandatory)][ValidateSet('backtest')][string]$Mode,
    [Parameter(Mandatory)][string]$ArgsPath
)

$ErrorActionPreference = 'Stop'
$namePattern = '^ex360-backtest-\d{8}-\d{6}-[a-f]$'
$created = New-Object System.Collections.Generic.List[string]

function Wait-Ex360 {
    param([scriptblock]$Read, [scriptblock]$Done, [int]$Seconds)
    $deadline = (Get-Date).AddSeconds($Seconds)
    do {
        $value = & $Read
        if (& $Done $value) { return $value }
        Start-Sleep -Seconds 5
    } while ((Get-Date) -lt $deadline)
    $value
}

function Remove-Ex360Backtest([string]$name) {
    # Only names this run created and that match the backtest pattern.
    if ($name -notmatch $namePattern -or -not $created.Contains($name)) { return 'skipped' }
    $errors = @()
    try { Remove-ComplianceSearchAction -Identity "$($name)_Preview" -Confirm:$false -ErrorAction Stop } catch { if ($_.Exception.Message -notmatch "couldn't be found|not found") { $errors += $_.Exception.Message } }
    try { Remove-ComplianceSearch -Identity $name -Confirm:$false -ErrorAction Stop } catch { $errors += $_.Exception.Message }
    if ($errors.Count) { "not removed: $($errors -join ' ')" } else { [void]$created.Remove($name); 'removed' }
}

$token = ''
try {
    if (-not (Get-Module -ListAvailable ExchangeOnlineManagement)) {
        @{ ok = $false; available = $false; message = 'The ExchangeOnlineManagement module is not installed. The Ex360 container image installs it.' } | ConvertTo-Json -Compress
        exit 2
    }
    $token = (Get-Content -LiteralPath $TokenPath -Raw).Trim()
    $request = Get-Content -LiteralPath $ArgsPath -Raw | ConvertFrom-Json
    $mailbox = [string]$request.mailbox
    if ($mailbox -notmatch '^[^@\s''"]+@[^@\s''"]+$') { throw 'The mailbox must be one email address.' }
    $searches = @($request.searches)
    if (-not $searches.Count -or $searches.Count -gt 6) { throw 'Send one to six searches.' }
    foreach ($s in $searches) {
        if ([string]$s.name -notmatch $namePattern) { throw "Refused: '$($s.name)' is not an ex360-backtest-* name." }
        if (-not [string]$s.query -or ([string]$s.query).Length -gt 4000) { throw 'Each search needs a query of at most 4000 characters.' }
    }
    Import-Module ExchangeOnlineManagement -ErrorAction Stop
    $upn = [string]$UserPrincipalName
    if ($upn -match '^[^@\s]+@[^@\s]+$') { Connect-IPPSSession -AccessToken $token -UserPrincipalName $upn | Out-Null }
    else { Connect-IPPSSession -AccessToken $token -Organization $Organization | Out-Null }

    $out = [ordered]@{ ok = $true; mode = $Mode; mailbox = $mailbox; searches = @() }
    foreach ($s in $searches) {
        $name = [string]$s.name
        $row = [ordered]@{ name = $name; query = [string]$s.query; ok = $true }
        try {
            New-ComplianceSearch -Name $name -ExchangeLocation $mailbox -ContentMatchQuery ([string]$s.query) -Description 'Ex360 DLP backtest. Removed by Ex360 when the preview is read.' | Out-Null
            $created.Add($name)
            Start-ComplianceSearch -Identity $name | Out-Null
            $search = Wait-Ex360 -Seconds 240 -Read { Get-ComplianceSearch -Identity $name } -Done { param($v) "$($v.Status)" -eq 'Completed' }
            $row.status = [string]$search.Status
            $row.items = [int]$search.Items
            $row.errors = [string]$search.Errors
            if ($row.status -eq 'Completed' -and $row.items -gt 0) {
                New-ComplianceSearchAction -SearchName $name -Preview -Confirm:$false | Out-Null
                $action = Wait-Ex360 -Seconds 180 -Read { Get-ComplianceSearchAction -Identity "$($name)_Preview" } -Done { param($v) "$($v.Status)" -eq 'Completed' }
                $row.previewStatus = [string]$action.Status
                $text = [string]$action.Results
                $row.preview = if ($text.Length -gt 200000) { $text.Substring(0, 200000) } else { $text }
            } else { $row.preview = '' }
        } catch {
            $row.ok = $false
            $row.error = $_.Exception.Message
        } finally {
            $row.cleanup = Remove-Ex360Backtest $name
        }
        $out.searches += [pscustomobject]$row
    }
    $out | ConvertTo-Json -Depth 5 -Compress
} catch {
    $msg = @($_.Exception.Message, $_.FullyQualifiedErrorId) -join ' '
    if ($token) { $msg = $msg.Replace($token, '[redacted]') }
    $msg = [regex]::Replace($msg, 'eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+', '[redacted]')
    $msg = ($msg -replace '\s+', ' ').Trim()
    if ($msg.Length -gt 300) { $msg = $msg.Substring(0, 300) }
    $left = @($created | ForEach-Object { [pscustomobject]@{ name = $_; cleanup = (Remove-Ex360Backtest $_) } })
    @{ ok = $false; message = $msg; detail = $msg; authorized = ($msg -notmatch 'not authorized|Access Denied|Forbidden|UnAuthorized|not recognized'); cleanup = $left } | ConvertTo-Json -Depth 4 -Compress
    exit 1
} finally {
    Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
}
