# Single recipient > Group and DL Memberships > Wizard: the one script that changes group membership and group
# settings in Exchange Online. Owner request, 2026-12-02: "I want to be able to perform this end to end in the UI".
# Kept apart from Invoke-Ex360Command.ps1, which stays read-only.
#
# It runs as the signed-in person (their delegated Exchange Online token), so Exchange applies their own roles: if
# their role does not allow a change, Exchange refuses it and the wizard says so. Every operation is on a fixed list
# below, values are passed as parameters (never built into a command string), and the result lists the exact command
# that ran (with the group's Guid as -Identity) next to the same command by name that the wizard showed first.
#
# Guard: when -Prefix is set (default LAB- from EX360_GROUP_WRITE_PREFIX), the group and the member must both have
# display names starting with it. Groups synced from on-premises AD are refused: their cloud copy is read-only.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$TokenPath,
    [Parameter(Mandatory)][string]$Organization,
    [Parameter()][string]$UserPrincipalName = '',
    [Parameter(Mandatory)][ValidateSet('apply')][string]$Mode,
    [Parameter(Mandatory)][string]$ArgsPath
)

$ErrorActionPreference = 'Stop'
$ops = 'add-member', 'remove-member', 'm365-add-member', 'm365-remove-member', 'add-owner', 'remove-owner', 'm365-add-owner', 'm365-remove-owner', 'ddl-owner', 'ddl-preview', 'ddl-filter', 'hide', 'join', 'depart', 'privacy', 'remove-all', 'copy'
$groupDetails = 'MailUniversalDistributionGroup', 'MailNonUniversalGroup', 'MailUniversalSecurityGroup', 'GroupMailbox'

function Write-Result($obj) { $obj | ConvertTo-Json -Depth 6 -Compress }
function Get-Ex360GroupType($r) {
    if ($r.IsDirSynced) { return 'synced' }
    switch ([string]$r.RecipientTypeDetails) {
        'DynamicDistributionGroup' { 'ddl' }
        'GroupMailbox' { 'm365' }
        'MailUniversalSecurityGroup' { 'mesg' }
        { $_ -in 'MailUniversalDistributionGroup', 'MailNonUniversalGroup' } { 'dl' }
        default { '' }
    }
}
function Test-Ex360Prefix([string]$name, [string]$prefix) { -not $prefix -or $name.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) }
function Get-Ex360Pick($r) { if ($r) { [pscustomobject]@{ DisplayName = [string]$r.DisplayName; PrimarySmtpAddress = [string]$r.PrimarySmtpAddress; RecipientTypeDetails = [string]$r.RecipientTypeDetails } } }
function Get-Ex360GroupState($g) {
    $id = [string]$g.Guid
    switch (Get-Ex360GroupType $g) {
        'm365' {
            $u = Get-UnifiedGroup -Identity $g.ExternalDirectoryObjectId
            [pscustomobject]@{ Members = @(Get-UnifiedGroupLinks -Identity $g.ExternalDirectoryObjectId -LinkType Members -ResultSize 500 | ForEach-Object { Get-Ex360Pick $_ }); Owners = @(Get-UnifiedGroupLinks -Identity $g.ExternalDirectoryObjectId -LinkType Owners -ResultSize 500 | ForEach-Object { Get-Ex360Pick $_ }); HiddenFromAddressListsEnabled = [bool]$u.HiddenFromAddressListsEnabled; AccessType = [string]$u.AccessType }
        }
        'ddl' {
            $d = Get-DynamicDistributionGroup -Identity $id
            [pscustomobject]@{ RecipientFilter = [string]$d.RecipientFilter; Owners = @($d.ManagedBy | ForEach-Object { [string]$_ }); HiddenFromAddressListsEnabled = [bool]$d.HiddenFromAddressListsEnabled }
        }
        default {
            $d = Get-DistributionGroup -Identity $id
            [pscustomobject]@{ Members = @(Get-DistributionGroupMember -Identity $id -ResultSize 500 | ForEach-Object { Get-Ex360Pick $_ }); Owners = @($d.ManagedBy | ForEach-Object { [string]$_ }); HiddenFromAddressListsEnabled = [bool]$d.HiddenFromAddressListsEnabled; MemberJoinRestriction = [string]$d.MemberJoinRestriction; MemberDepartRestriction = [string]$d.MemberDepartRestriction }
        }
    }
}
# Is the signed-in person an owner (ManagedBy) of this group? Then no bypass is needed.
function Test-Ex360Owner($g, $me) {
    if (-not $me) { return $false }
    $d = if ((Get-Ex360GroupType $g) -eq 'ddl') { Get-DynamicDistributionGroup -Identity ([string]$g.Guid) } else { Get-DistributionGroup -Identity ([string]$g.Guid) }
    foreach ($o in @($d.ManagedBy)) { $r = Get-Recipient -Identity ([string]$o) -ErrorAction SilentlyContinue; if ($r -and [string]$r.Guid -eq [string]$me.Guid) { return $true } }
    $false
}
# Use -BypassSecurityGroupManagerCheck only when the person is not an owner and their role includes the switch.
function Get-Ex360Bypass($g, $me, [string]$cmdlet) {
    if (Test-Ex360Owner $g $me) { return $false }
    $c = Get-Command $cmdlet -ErrorAction SilentlyContinue
    [bool]($c -and $c.Parameters.ContainsKey('BypassSecurityGroupManagerCheck'))
}
function Format-Ex360Command([string]$cmdlet, [System.Collections.IDictionary]$p) {
    $parts = foreach ($k in $p.Keys) {
        $v = $p[$k]
        if ($v -is [switch] -or ($v -is [bool] -and $k -eq 'BypassSecurityGroupManagerCheck')) { if ($v) { "-$k" } }
        elseif ($v -is [bool]) { "-$k `$$($v.ToString().ToLower())" }
        elseif ($v -is [System.Collections.IDictionary]) { "-$k @{$(@($v.Keys | ForEach-Object { "$_='$(([string]$v[$_]) -replace "'", "''")'" }) -join '; ')}" }
        elseif ($k -eq 'RecipientFilter') { "-$k `"$(([string]$v) -replace '"', '`"' -replace '\$', '`$')`"" }
        else { "-$k '$(([string]$v) -replace "'", "''")'" }
    }
    "$cmdlet $($parts -join ' ')"
}
function Invoke-Ex360Step([string]$cmdlet, [System.Collections.IDictionary]$p) {
    $text = Format-Ex360Command $cmdlet $p
    $splat = @{}; foreach ($k in $p.Keys) { $splat[$k] = $p[$k] }
    if ($cmdlet -match '^(Remove|Update)-') { $splat.Confirm = $false }
    & $cmdlet @splat -ErrorAction Stop | Out-Null
    $text
}

try {
    if (-not (Get-Module -ListAvailable ExchangeOnlineManagement)) {
        Write-Result @{ ok = $false; available = $false; message = 'The ExchangeOnlineManagement module is not installed. The Ex360 container image installs it.' }
        exit 2
    }
    $token = (Get-Content -LiteralPath $TokenPath -Raw).Trim()
    $req = Get-Content -LiteralPath $ArgsPath -Raw | ConvertFrom-Json
    $op = [string]$req.op
    if ($op -notin $ops) { throw "Ex360 does not know the change '$op'." }
    $prefix = [string]$req.prefix
    $allowed = @($req.types | ForEach-Object { [string]$_ })
    Import-Module ExchangeOnlineManagement -ErrorAction Stop
    $upn = [string]$UserPrincipalName
    if ($upn -match '^[^@\s]+@[^@\s]+$') { Connect-ExchangeOnline -AccessToken $token -UserPrincipalName $upn -ShowBanner:$false -DisableWAM | Out-Null }
    else { Connect-ExchangeOnline -AccessToken $token -Organization $Organization -ShowBanner:$false -DisableWAM | Out-Null }
    $me = if ($upn) { Get-Recipient -Identity $upn -ErrorAction SilentlyContinue } else { $null }
    $out = [ordered]@{ ok = $true; op = $op; ran = @(); results = @() }

    # ---- Bulk: remove from every direct group, or copy someone else's direct groups ----
    if ($op -in 'remove-all', 'copy') {
        $member = Get-Recipient -Identity ([string]$req.member)
        if (-not (Test-Ex360Prefix $member.DisplayName $prefix)) { throw "Ex360 only changes objects whose names start with $prefix. Not '$($member.DisplayName)'." }
        $source = if ($op -eq 'copy') { Get-Recipient -Identity ([string]$req.from) } else { $member }
        $dn = ([string]$source.DistinguishedName) -replace "'", "''"
        $groups = @(Get-Recipient -Filter "Members -eq '$dn'" -RecipientTypeDetails $groupDetails -ResultSize Unlimited)
        foreach ($g in $groups) {
            $type = Get-Ex360GroupType $g
            $row = [ordered]@{ group = [string]$g.DisplayName; type = $type; ok = $false; command = ''; message = '' }
            if ($type -eq 'synced') { $row.message = 'Synced from on-premises AD: change it in sec.local.' }
            elseif (-not (Test-Ex360Prefix $g.DisplayName $prefix)) { $row.message = "Skipped: the name does not start with $prefix." }
            else {
                try {
                    if ($type -eq 'm365') {
                        $cmd = if ($op -eq 'copy') { 'Add-UnifiedGroupLinks' } else { 'Remove-UnifiedGroupLinks' }
                        $row.command = Invoke-Ex360Step $cmd ([ordered]@{ Identity = [string]$g.ExternalDirectoryObjectId; LinkType = 'Members'; Links = [string]$member.PrimarySmtpAddress })
                    } else {
                        $cmd = if ($op -eq 'copy') { 'Add-DistributionGroupMember' } else { 'Remove-DistributionGroupMember' }
                        $p = [ordered]@{ Identity = [string]$g.Guid; Member = [string]$member.PrimarySmtpAddress }
                        if (Get-Ex360Bypass $g $me $cmd) { $p.BypassSecurityGroupManagerCheck = $true }
                        $row.command = Invoke-Ex360Step $cmd $p
                    }
                    $row.ok = $true; $row.message = if ($op -eq 'copy') { 'Added' } else { 'Removed' }
                } catch {
                    if ($_.Exception.Message -match 'managed automatically by using a rule') { $row.message = 'Skipped: its members follow a dynamic rule.'; $row.command = '' }
                    else { $row.message = $_.Exception.Message }
                }
            }
            $out.results += [pscustomobject]$row
            if ($row.command) { $out.ran += $row.command }
        }
        $out.ok = -not @($out.results | Where-Object { -not $_.ok -and $_.command }).Count
        Write-Result $out
        return
    }

    # ---- One group ----
    $g = Get-Recipient -Identity ([string]$req.group)
    $type = Get-Ex360GroupType $g
    if ($type -eq 'synced') { throw "$($g.DisplayName) is synced from on-premises AD (sec.local). Its cloud copy is read-only: change it on premises." }
    if ($allowed.Count -and $type -notin $allowed) { throw "This change does not apply to $($g.DisplayName), a $($g.RecipientTypeDetails)." }
    if (-not (Test-Ex360Prefix $g.DisplayName $prefix)) { throw "Ex360 only changes objects whose names start with $prefix. Not the group '$($g.DisplayName)'." }
    $m = $null
    if ($req.member) {
        $m = Get-Recipient -Identity ([string]$req.member)
        if ($op -ne 'ddl-preview' -and -not (Test-Ex360Prefix $m.DisplayName $prefix)) { throw "Ex360 only changes objects whose names start with $prefix. Not '$($m.DisplayName)'." }
    }
    $gid = [string]$g.Guid; $uid = [string]$g.ExternalDirectoryObjectId; $who = if ($m) { [string]$m.PrimarySmtpAddress } else { '' }
    $out.group = Get-Ex360Pick $g; $out.member = Get-Ex360Pick $m; $out.type = $type
    if ($op -eq 'ddl-preview') {
        $d = Get-DynamicDistributionGroup -Identity $gid
        $addr = $who -replace "'", "''"
        $hit = Get-Recipient -RecipientPreviewFilter "($($d.RecipientFilter)) -and (PrimarySmtpAddress -eq '$addr')" -OrganizationalUnit $d.RecipientContainer -ResultSize 1 -ErrorAction SilentlyContinue
        $out.inList = [bool]$hit; $out.filter = [string]$d.RecipientFilter
        $out.preview = @(Get-Recipient -RecipientPreviewFilter $d.RecipientFilter -OrganizationalUnit $d.RecipientContainer -ResultSize 50 | ForEach-Object { Get-Ex360Pick $_ })
        Write-Result $out
        return
    }
    $out.before = Get-Ex360GroupState $g
    $p = [ordered]@{}
    switch ($op) {
        'add-member' { $cmd = 'Add-DistributionGroupMember'; $p.Identity = $gid; $p.Member = $who }
        'remove-member' { $cmd = 'Remove-DistributionGroupMember'; $p.Identity = $gid; $p.Member = $who }
        'add-owner' { $cmd = 'Set-DistributionGroup'; $p.Identity = $gid; $p.ManagedBy = @{ Add = $who } }
        'remove-owner' { $cmd = 'Set-DistributionGroup'; $p.Identity = $gid; $p.ManagedBy = @{ Remove = $who } }
        'm365-add-member' { $cmd = 'Add-UnifiedGroupLinks'; $p.Identity = $uid; $p.LinkType = 'Members'; $p.Links = $who }
        'm365-remove-member' { $cmd = 'Remove-UnifiedGroupLinks'; $p.Identity = $uid; $p.LinkType = 'Members'; $p.Links = $who }
        'm365-add-owner' {
            # An owner must be a member first.
            # A dynamic group refuses the member add ("managed automatically by using a rule"); its owner is still added.
            if (-not @($out.before.Members | Where-Object { $_.PrimarySmtpAddress -eq $who }).Count) {
                try { $out.ran += Invoke-Ex360Step 'Add-UnifiedGroupLinks' ([ordered]@{ Identity = $uid; LinkType = 'Members'; Links = $who }) }
                catch { if ($_.Exception.Message -notmatch 'managed automatically by using a rule') { throw } }
            }
            $cmd = 'Add-UnifiedGroupLinks'; $p.Identity = $uid; $p.LinkType = 'Owners'; $p.Links = $who
        }
        'm365-remove-owner' { $cmd = 'Remove-UnifiedGroupLinks'; $p.Identity = $uid; $p.LinkType = 'Owners'; $p.Links = $who }
        'ddl-owner' { $cmd = 'Set-DynamicDistributionGroup'; $p.Identity = $gid; $p.ManagedBy = $who }
        'ddl-filter' { $cmd = 'Set-DynamicDistributionGroup'; $p.Identity = $gid; $p.RecipientFilter = [string]$req.filter }
        'hide' {
            $cmd = switch ($type) { 'm365' { 'Set-UnifiedGroup' } 'ddl' { 'Set-DynamicDistributionGroup' } default { 'Set-DistributionGroup' } }
            $p.Identity = if ($type -eq 'm365') { $uid } else { $gid }; $p.HiddenFromAddressListsEnabled = [bool]$req.value
        }
        'join' { $cmd = 'Set-DistributionGroup'; $p.Identity = $gid; $p.MemberJoinRestriction = [string]$req.value }
        'depart' { $cmd = 'Set-DistributionGroup'; $p.Identity = $gid; $p.MemberDepartRestriction = [string]$req.value }
        'privacy' { $cmd = 'Set-UnifiedGroup'; $p.Identity = $uid; $p.AccessType = [string]$req.value }
    }
    if ($cmd -in 'Add-DistributionGroupMember', 'Remove-DistributionGroupMember', 'Set-DistributionGroup' -and (Get-Ex360Bypass $g $me $cmd)) { $p.BypassSecurityGroupManagerCheck = $true }
    $out.ran += Invoke-Ex360Step $cmd $p
    Start-Sleep -Seconds 2
    $out.after = Get-Ex360GroupState $g
    Write-Result $out
} catch {
    $msg = @($_.Exception.Message, $_.Exception.InnerException.Message) -join ' '
    if ($token) { $msg = $msg.Replace($token, '[redacted]') }
    $msg = [regex]::Replace($msg, 'eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+', '[redacted]')
    $msg = ($msg -replace '\s+', ' ').Trim()
    if ($msg.Length -gt 400) { $msg = $msg.Substring(0, 400) }
    $denied = $msg -match "isn't within your current write scopes|not authorized|Access Denied|insufficient permissions|You don't have sufficient permissions|can only be performed by a manager"
    Write-Result @{ ok = $false; message = $msg; detail = $msg; authorized = -not $denied; ran = @($out.ran) }
    exit 1
} finally {
    Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
}
