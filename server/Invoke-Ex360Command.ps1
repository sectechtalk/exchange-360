# Read-only Exchange Online calls for Ex360. The token is read from a file, never from the command line.
# Every mode is a read. Cmdlets are Get- or Search-, plus Test-DataClassification (DLP backtest: classifies text
# it is given and stores nothing). Nothing in this script writes to the tenant.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$TokenPath,
    [Parameter(Mandatory)][string]$Organization,
    [Parameter()][string]$UserPrincipalName = '',
    [Parameter(Mandatory)][ValidateSet('ping', 'org', 'mailbox', 'report', 'trace', 'migrations', 'exoroles', 'adminaudit', 'ipps', 'govern', 'recipients', 'quarantine', 'search', 'rights', 'recipientextra', 'ops', 'alerts', 'queue', 'connectors', 'threat', 'dlpclassify', 'dlptypes', 'ruletest', 'holds', 'holdsipps', 'retentionmap', 'retentionmapipps', 'memberships', 'groupdetail', 'quotas')][string]$Mode,
    [Parameter(Mandatory)][string]$ArgsPath
)

$ErrorActionPreference = 'Stop'
function Write-Result($obj) {
    # Some Exchange objects carry dictionaries with non-string keys, which ConvertTo-Json cannot write.
    # If the whole result fails, flatten only the reads that fail to plain strings and try again,
    # so one awkward property never hides every other read on the page.
    try {
        $obj | ConvertTo-Json -Depth 6 -Compress -ErrorAction Stop
        return
    } catch {
        if (-not $obj.commands) { throw }
    }
    foreach ($c in @($obj.commands)) {
        if (-not $c.ok -or $null -eq $c.value) { continue }
        try { $null = $c.value | ConvertTo-Json -Depth 6 -Compress -ErrorAction Stop }
        catch {
            try { $c.value = @($c.value | ForEach-Object { ConvertTo-Ex360Flat $_ }); $null = $c.value | ConvertTo-Json -Depth 6 -Compress -ErrorAction Stop }
            catch { $c.ok = $false; $c.value = $null; $c | Add-Member -NotePropertyName error -NotePropertyValue "Ex360 could not convert this read to JSON: $($_.Exception.Message)" -Force }
        }
    }
    $obj | ConvertTo-Json -Depth 6 -Compress -ErrorAction Stop
}

# Get-ApplicationAccessPolicy fails with "object '<org DN>\*' couldn't be found" when the tenant has no
# application access policies. That error means none, so it returns an empty list instead.
function Get-Ex360AppAccessPolicies {
    try { Get-ApplicationAccessPolicy -ErrorAction Stop }
    catch { if ($_.Exception.Message -match "\\\*' couldn't be found") { @() } else { throw } }
}

# Exchange admin changes from the unified audit log. Search-AdminAuditLog is retired in Exchange Online (the
# cmdlet is no longer in the session), so this reads the same records with Search-UnifiedAuditLog -RecordType
# ExchangeAdmin and returns the old shape: RunDate, Caller, CmdletName, ObjectModified, Succeeded, Parameters.
function Search-Ex360AdminChanges {
    param([string[]]$Operations, [string[]]$ObjectIds, [int]$Days = 90, [int]$ResultSize = 500, [switch]$ParameterList)
    $end = [DateTime]::UtcNow
    $p = @{ RecordType = 'ExchangeAdmin'; StartDate = $end.AddDays(-$Days); EndDate = $end; ResultSize = $ResultSize; ErrorAction = 'Stop' }
    if ($Operations) { $p.Operations = $Operations }
    if ($ObjectIds) { $p.ObjectIds = $ObjectIds }
    @(Search-UnifiedAuditLog @p) | Where-Object { $_ } | ForEach-Object {
        $d = $null
        try { $d = [string]$_.AuditData | ConvertFrom-Json -ErrorAction Stop } catch { }
        $pairs = @(if ($d -and $d.Parameters) { $d.Parameters | ForEach-Object { "$($_.Name)=$($_.Value)" } })
        $when = if ($d -and $d.CreationTime) { [datetime]$d.CreationTime } else { [datetime]$_.CreationDate }
        if ($when.Kind -eq [DateTimeKind]::Local) { $when = $when.ToUniversalTime() }
        [pscustomobject]@{
            RunDate        = $when.ToString('yyyy-MM-ddTHH:mm:ssZ')
            Caller         = if ($d -and $d.UserId) { [string]$d.UserId } else { [string]$_.UserIds }
            CmdletName     = if ($d -and $d.Operation) { [string]$d.Operation } else { [string]$_.Operations }
            ObjectModified = if ($d) { [string]$d.ObjectId } else { '' }
            Succeeded      = if ($d -and "$($d.ResultStatus)" -ne '') { "$($d.ResultStatus)" -eq 'True' } else { $true }
            Parameters     = if ($ParameterList) { $pairs } else { $pairs -join '; ' }
        }
    } | Sort-Object RunDate -Descending
}

function Invoke-Read($name, $script) {
    try {
        $value = & $script
        [pscustomobject]@{ ok = $true; name = $name; value = @($value) }
    } catch {
        [pscustomobject]@{ ok = $false; name = $name; error = $_.Exception.Message }
    }
}

# Fallback for Write-Result: every property flattened to plain strings. Byte arrays and long text are shortened.
$flatSkip = 'PSComputerName', 'PSShowComputerName', 'RunspaceId', 'ObjectState', 'IsValid', 'OrganizationId', 'OriginatingServer', 'ExchangeVersion', 'DistinguishedName', 'ObjectCategory', 'ObjectClass', 'Id', 'ExchangeObjectId', 'WhenChangedUTC', 'WhenCreatedUTC', 'OrganizationalUnitRoot', 'PSStandardMembers'
function ConvertTo-Ex360Flat($obj) {
    $h = [ordered]@{}
    foreach ($p in @($obj.PSObject.Properties)) {
        if ($p.Name -in $flatSkip) { continue }
        $v = $p.Value
        if ($null -eq $v) { $h[$p.Name] = $null }
        elseif ($v -is [byte[]]) { $h[$p.Name] = "(binary, $($v.Length) bytes)" }
        elseif ($v -is [bool] -or $v -is [int] -or $v -is [long]) { $h[$p.Name] = $v }
        elseif ($v -is [string]) { $h[$p.Name] = if ($v.Length -gt 2000) { $v.Substring(0, 2000) + '...' } else { $v } }
        elseif ($v -is [System.Collections.IDictionary]) { $h[$p.Name] = @($v.Keys | Select-Object -First 100 | ForEach-Object { "$_=$($v[$_])" }) }
        elseif ($v -is [System.Collections.IEnumerable]) { $h[$p.Name] = @($v | Select-Object -First 100 | ForEach-Object { $t = [string]$_; if ($t.Length -gt 500) { $t.Substring(0, 500) + '...' } else { $t } }) }
        else { $t = [string]$v; $h[$p.Name] = if ($t.Length -gt 2000) { $t.Substring(0, 2000) + '...' } else { $t } }
    }
    [pscustomobject]$h
}

try {
    if (-not (Get-Module -ListAvailable ExchangeOnlineManagement)) {
        Write-Result @{ ok = $false; available = $false; message = 'The ExchangeOnlineManagement module is not installed. The Ex360 container image installs it.' }
        exit 2
    }
    $token = (Get-Content -LiteralPath $TokenPath -Raw).Trim()
    Import-Module ExchangeOnlineManagement -ErrorAction Stop
    # Learn (exchange-ps, current module page): -AccessToken is paired with -Organization for certificate
    # and managed-identity (app-only) connections. A delegated user token uses -UserPrincipalName.
    $upn = [string]$UserPrincipalName
    $delegated = $upn -match '^[^@\s]+@[^@\s]+$'
    if ($Mode -in 'ipps', 'govern', 'alerts', 'dlpclassify', 'dlptypes', 'holdsipps', 'retentionmapipps') {
        if ($delegated) { Connect-IPPSSession -AccessToken $token -UserPrincipalName $upn | Out-Null }
        else { Connect-IPPSSession -AccessToken $token -Organization $Organization | Out-Null }
    } elseif ($delegated) {
        Connect-ExchangeOnline -AccessToken $token -UserPrincipalName $upn -ShowBanner:$false -DisableWAM | Out-Null
    } else {
        Connect-ExchangeOnline -AccessToken $token -Organization $Organization -ShowBanner:$false -DisableWAM | Out-Null
    }
    $request = Get-Content -LiteralPath $ArgsPath -Raw | ConvertFrom-Json
    $out = [ordered]@{ ok = $true; mode = $Mode }

    if ($Mode -eq 'ping') {
        # Setup steps: prove the connection works with the smallest possible read.
        $out.commands = @(
            (Invoke-Read 'connection' { Get-ConnectionInformation | Select-Object -First 1 UserPrincipalName, TenantID, State }),
            (Invoke-Read 'org' { Get-OrganizationConfig | Select-Object Name, DisplayName })
        )
        $failed = @($out.commands | Where-Object { -not $_.ok })
        if ($failed.Count) { throw (($failed | ForEach-Object { "$($_.name): $($_.error)" }) -join ' ') }
    } elseif ($Mode -eq 'org') {
        # Organization configuration for the org pages and Config review. Reads only, with picked properties
        # so the JSON stays small and the shape is the same as the demo data.
        $str = { param($v) @($v | Where-Object { $_ } | ForEach-Object { [string]$_ } | Select-Object -Unique) }
        $recipientScope = 'Name', 'Identity', 'Priority', 'State', 'Comments', 'SentTo', 'SentToMemberOf', 'RecipientDomainIs', 'ExceptIfSentTo', 'ExceptIfSentToMemberOf', 'ExceptIfRecipientDomainIs'
        $senderScope = 'Name', 'Identity', 'Priority', 'State', 'From', 'FromMemberOf', 'SenderDomainIs', 'ExceptIfFrom', 'ExceptIfFromMemberOf', 'ExceptIfSenderDomainIs'
        # Mail flow rules list columns the Exchange admin center shows (Size, Last execution, Configuration supported,
        # Unsupported reason). Property names differ between module versions, so take the first one present and
        # leave it empty when none is; the page then shows a dash instead of a guess.
        $pick = { param($o, [string[]]$names) foreach ($n in $names) { $p = $o.PSObject.Properties[$n]; if ($p -and $null -ne $p.Value -and "$($p.Value)" -ne '') { if ($p.Value -is [bool] -or $p.Value -is [int] -or $p.Value -is [long]) { return $p.Value }; return [string]$p.Value } }; $null }
        $out.commands = @(
            (Invoke-Read 'org' { Get-OrganizationConfig | Select-Object Name, DisplayName, OAuth2ClientProfileEnabled, DefaultAuthenticationPolicy, AuditDisabled, MailTipsExternalRecipientsTipsEnabled, AutoExpandingArchiveEnabled }),
            (Invoke-Read 'transport' { Get-TransportConfig | Select-Object SmtpClientAuthenticationDisabled, MaxSendSize, MaxReceiveSize, MaxRecipientEnvelopeLimit, ReplyAllStormProtectionEnabled, ExternalPostmasterAddress }),
            (Invoke-Read 'externalTag' { Get-ExternalInOutlook | Select-Object Enabled, AllowList }),
            (Invoke-Read 'auditConfig' { Get-AdminAuditLogConfig | Select-Object UnifiedAuditLogIngestionEnabled, AdminAuditLogEnabled }),
            (Invoke-Read 'accepted' { Get-AcceptedDomain | Select-Object Name, DomainName, DomainType, Default, MatchSubDomains }),
            (Invoke-Read 'remote' { Get-RemoteDomain | Select-Object Name, DomainName, AutoForwardEnabled, AutoReplyEnabled, AllowedOOFType, DeliveryReportEnabled, NDREnabled, TNEFEnabled }),
            (Invoke-Read 'dkim' { Get-DkimSigningConfig | Select-Object Domain, Enabled, Status, Selector1CNAME, Selector2CNAME, RotateOnDate }),
            (Invoke-Read 'arc' { Get-ArcConfig | Select-Object @{n = 'ArcTrustedSealers'; e = { & $str $_.ArcTrustedSealers } } }),
            (Invoke-Read 'inbound' { Get-InboundConnector | Select-Object Name, Enabled, ConnectorType, ConnectorSource, @{n = 'SenderDomains'; e = { & $str $_.SenderDomains } }, @{n = 'SenderIPAddresses'; e = { & $str $_.SenderIPAddresses } }, RequireTls, RestrictDomainsToCertificate, RestrictDomainsToIPAddresses, TlsSenderCertificateName, EFSkipLastIP, @{n = 'EFSkipIPs'; e = { & $str $_.EFSkipIPs } }, Comment }),
            (Invoke-Read 'outbound' { Get-OutboundConnector | Select-Object Name, Enabled, ConnectorType, ConnectorSource, @{n = 'RecipientDomains'; e = { & $str $_.RecipientDomains } }, @{n = 'SmartHosts'; e = { & $str $_.SmartHosts } }, TlsSettings, TlsDomain, UseMXRecord, IsTransportRuleScoped, RouteAllMessagesViaOnPremises, AllAcceptedDomains, Comment }),
            (Invoke-Read 'rules' { Get-TransportRule | Select-Object Name, @{n = 'Guid'; e = { [string]$_.Guid } }, Priority, State, Mode, Description, Comments, StopRuleProcessing, SubjectContainsWords, SubjectOrBodyContainsWords, SentTo, SentToMemberOf, SentToScope, RecipientDomainIs, From, FromMemberOf, FromScope, SenderDomainIs, ExceptIfSentTo, ExceptIfSentToMemberOf, ExceptIfRecipientDomainIs, ExceptIfFrom, ExceptIfFromMemberOf, ExceptIfSenderDomainIs, @{n = 'SenderIpRanges'; e = { & $str $_.SenderIpRanges } }, SetSCL, SetHeaderName, SetHeaderValue, PrependSubject, RejectMessageReasonText, RejectMessageEnhancedStatusCode, DeleteMessage, Quarantine, RedirectMessageTo, BlindCopyTo, AddToRecipients, CopyTo, ModerateMessageByUser, ModerateMessageByManager, RouteMessageOutboundConnector, ApplyOME, ApplyRightsProtectionTemplate, GenerateIncidentReport, SetAuditSeverity, ActivationDate, ExpiryDate, WhenChanged, RuleErrorAction, SenderAddressLocation, @{n = 'Size'; e = { & $pick $_ 'Size', 'RuleSize' } }, @{n = 'LastExecution'; e = { & $pick $_ 'LastExecutionTime', 'LastExecutedTime', 'LastExecuted', 'LastExecution' } }, @{n = 'ConfigurationSupported'; e = { & $pick $_ 'IsRuleConfigurationSupported', 'IsConfigurationSupported', 'ConfigurationSupported' } }, @{n = 'UnsupportedReason'; e = { & $pick $_ 'RuleConfigurationUnsupportedReason', 'UnsupportedReason', 'ConfigurationUnsupportedReason' } } }),
            (Invoke-Read 'presetEop' { Get-EOPProtectionPolicyRule | Select-Object ($recipientScope + 'HostedContentFilterPolicy', 'MalwareFilterPolicy', 'AntiPhishPolicy') }),
            (Invoke-Read 'presetAtp' { Get-ATPProtectionPolicyRule | Select-Object ($recipientScope + 'SafeLinksPolicy', 'SafeAttachmentPolicy', 'AntiPhishPolicy') }),
            (Invoke-Read 'builtIn' { Get-ATPBuiltInProtectionRule | Select-Object ($recipientScope + 'SafeLinksPolicy', 'SafeAttachmentPolicy') }),
            (Invoke-Read 'connectionPolicy' { Get-HostedConnectionFilterPolicy | Select-Object Name, IsDefault, EnableSafeList, @{n = 'IPAllowList'; e = { & $str $_.IPAllowList } }, @{n = 'IPBlockList'; e = { & $str $_.IPBlockList } } }),
            (Invoke-Read 'spamRule' { Get-HostedContentFilterRule | Select-Object ($recipientScope + 'HostedContentFilterPolicy') }),
            (Invoke-Read 'spamPolicy' { Get-HostedContentFilterPolicy | Select-Object Name, IsDefault, RecommendedPolicyType, SpamAction, HighConfidenceSpamAction, PhishSpamAction, HighConfidencePhishAction, BulkSpamAction, BulkThreshold, QuarantineRetentionPeriod, SpamQuarantineTag, HighConfidenceSpamQuarantineTag, PhishQuarantineTag, HighConfidencePhishQuarantineTag, BulkQuarantineTag, InlineSafetyTipsEnabled, SpamZapEnabled, PhishZapEnabled, @{n = 'AllowedSenderCount'; e = { @($_.AllowedSenders).Count + @($_.AllowedSenderDomains).Count } }, @{n = 'AllowedSenderDomains'; e = { & $str $_.AllowedSenderDomains } }, @{n = 'BlockedSenderCount'; e = { @($_.BlockedSenders).Count + @($_.BlockedSenderDomains).Count } } }),
            (Invoke-Read 'malwareRule' { Get-MalwareFilterRule | Select-Object ($recipientScope + 'MalwareFilterPolicy') }),
            (Invoke-Read 'malwarePolicy' { Get-MalwareFilterPolicy | Select-Object Name, IsDefault, RecommendedPolicyType, EnableFileFilter, FileTypeAction, ZapEnabled, QuarantineTag, EnableInternalSenderAdminNotifications, @{n = 'FileTypeCount'; e = { @($_.FileTypes).Count } } }),
            (Invoke-Read 'phishRule' { Get-AntiPhishRule | Select-Object ($recipientScope + 'AntiPhishPolicy') }),
            (Invoke-Read 'phishPolicy' { Get-AntiPhishPolicy | Select-Object Name, IsDefault, RecommendedPolicyType, Enabled, PhishThresholdLevel, EnableSpoofIntelligence, AuthenticationFailAction, HonorDmarcPolicy, DmarcQuarantineAction, DmarcRejectAction, EnableFirstContactSafetyTips, EnableUnauthenticatedSender, EnableViaTag, EnableMailboxIntelligence, EnableMailboxIntelligenceProtection, MailboxIntelligenceProtectionAction, EnableTargetedUserProtection, TargetedUserProtectionAction, @{n = 'TargetedUsersCount'; e = { @($_.TargetedUsersToProtect).Count } }, EnableOrganizationDomainsProtection, EnableTargetedDomainsProtection, TargetedDomainProtectionAction, EnableSimilarUsersSafetyTips, EnableSimilarDomainsSafetyTips, EnableUnusualCharactersSafetyTips }),
            (Invoke-Read 'safeLinksRule' { Get-SafeLinksRule | Select-Object ($recipientScope + 'SafeLinksPolicy') }),
            (Invoke-Read 'safeLinksPolicy' { Get-SafeLinksPolicy | Select-Object Name, IsBuiltInProtection, RecommendedPolicyType, EnableSafeLinksForEmail, EnableSafeLinksForTeams, EnableSafeLinksForOffice, ScanUrls, DeliverMessageAfterScan, EnableForInternalSenders, TrackClicks, AllowClickThrough, DisableUrlRewrite }),
            (Invoke-Read 'safeAttachRule' { Get-SafeAttachmentRule | Select-Object ($recipientScope + 'SafeAttachmentPolicy') }),
            (Invoke-Read 'safeAttachPolicy' { Get-SafeAttachmentPolicy | Select-Object Name, IsBuiltInProtection, RecommendedPolicyType, Enable, Action, Redirect, RedirectAddress, QuarantineTag }),
            (Invoke-Read 'atpGlobal' { Get-AtpPolicyForO365 | Select-Object EnableATPForSPOTeamsODB, EnableSafeDocs, AllowSafeDocsOpen }),
            (Invoke-Read 'outboundRule' { Get-HostedOutboundSpamFilterRule | Select-Object ($senderScope + 'HostedOutboundSpamFilterPolicy') }),
            (Invoke-Read 'outboundPolicy' { Get-HostedOutboundSpamFilterPolicy | Select-Object Name, IsDefault, AutoForwardingMode, RecipientLimitExternalPerHour, RecipientLimitInternalPerHour, RecipientLimitPerDay, ActionWhenThresholdReached }),
            (Invoke-Read 'allowSenders' { Get-TenantAllowBlockListItems -ListType Sender -Allow | Select-Object Value, Action, ExpirationDate, Notes, LastModifiedDateTime, ModifiedBy, LastUsedDate }),
            (Invoke-Read 'quarantine' { Get-QuarantinePolicy | Select-Object Name, QuarantinePolicyType, EndUserQuarantinePermissionsValue, ESNEnabled, WhenChanged }),
            (Invoke-Read 'auth' { Get-AuthenticationPolicy | Select-Object Name, AllowBasicAuthSmtp, AllowBasicAuthPop, AllowBasicAuthImap, AllowBasicAuthActiveSync, AllowBasicAuthWebServices, AllowBasicAuthAutodiscover }),
            (Invoke-Read 'retention' { Get-RetentionPolicy | Select-Object Name, IsDefault, @{n = 'RetentionPolicyTagLinks'; e = { & $str $_.RetentionPolicyTagLinks } } }),
            (Invoke-Read 'retentionTags' { Get-RetentionPolicyTag | Select-Object Name, Type, RetentionEnabled, AgeLimitForRetention, RetentionAction }),
            (Invoke-Read 'owa' { Get-OwaMailboxPolicy | Select-Object Name, IsDefault, ExternalImageProxyEnabled, DirectFileAccessOnPublicComputersEnabled, AdditionalStorageProvidersAvailable }),
            (Invoke-Read 'mobile' { Get-MobileDeviceMailboxPolicy | Select-Object Name, IsDefault, PasswordEnabled, AllowNonProvisionableDevices }),
            (Invoke-Read 'sharing' { Get-SharingPolicy | Select-Object Name, Default, Enabled, @{n = 'Domains'; e = { & $str $_.Domains } } })
        )
        foreach ($c in $out.commands) {
            if ($c.ok -and $c.name -in 'rules', 'presetEop', 'presetAtp', 'builtIn', 'spamRule', 'malwareRule', 'phishRule', 'safeLinksRule', 'safeAttachRule', 'outboundRule') {
                foreach ($row in $c.value) {
                    foreach ($p in @($row.PSObject.Properties | Where-Object { $_.Name -match '^(ExceptIf)?(SentTo|SentToMemberOf|From|FromMemberOf|RecipientDomainIs|SenderDomainIs)$|^(RedirectMessageTo|BlindCopyTo|AddToRecipients|CopyTo|ModerateMessageByUser|RouteMessageOutboundConnector)$' })) { $p.Value = & $str $p.Value }
                }
            }
        }
    } elseif ($Mode -eq 'recipients') {
        # Shared, room and equipment mailboxes, groups, and mailboxes that forward. Capped so a large tenant still answers.
        $str = { param($v) @($v | Where-Object { $_ } | ForEach-Object { [string]$_ } | Select-Object -Unique) }
        $out.commands = @(
            (Invoke-Read 'shared' {
                $rows = @(Get-Mailbox -RecipientTypeDetails SharedMailbox -ResultSize 500 | Select-Object DisplayName, PrimarySmtpAddress, ExternalDirectoryObjectId, RecipientTypeDetails, ArchiveStatus, @{n = 'WhenChanged'; e = { if ($_.WhenChangedUTC) { $_.WhenChangedUTC.ToString('o') } else { [string]$_.WhenChanged } } }, ForwardingSmtpAddress, @{n = 'ForwardingAddress'; e = { [string]$_.ForwardingAddress } }, MessageCopyForSentAsEnabled, MessageCopyForSendOnBehalfEnabled, HiddenFromAddressListsEnabled, LitigationHoldEnabled, @{n = 'GrantSendOnBehalfTo'; e = { & $str $_.GrantSendOnBehalfTo } })
                $i = 0
                foreach ($row in $rows) {
                    $i++
                    $count = $null
                    if ($i -le 50) { try { $count = @(Get-MailboxPermission -Identity $row.PrimarySmtpAddress -ErrorAction Stop | Where-Object { -not $_.IsInherited -and $_.User -notmatch 'NT AUTHORITY|S-1-5' }).Count } catch { $count = $null } }
                    $row | Add-Member -NotePropertyName FullAccessCount -NotePropertyValue $count
                }
                $rows
            }),
            (Invoke-Read 'resources' {
                $rows = @(Get-Mailbox -RecipientTypeDetails RoomMailbox, EquipmentMailbox -ResultSize 500 | Select-Object DisplayName, PrimarySmtpAddress, ExternalDirectoryObjectId, RecipientTypeDetails, ResourceCapacity, Office)
                $i = 0
                foreach ($row in $rows) {
                    $i++
                    $cal = $null
                    if ($i -le 100) { try { $cal = Get-CalendarProcessing -Identity $row.PrimarySmtpAddress -ErrorAction Stop | Select-Object AutomateProcessing, AllBookInPolicy, AllRequestInPolicy, @{n = 'BookInPolicy'; e = { & $str $_.BookInPolicy } }, @{n = 'ResourceDelegates'; e = { & $str $_.ResourceDelegates } }, AllowConflicts, BookingWindowInDays, MaximumDurationInMinutes, AllowRecurringMeetings, DeleteSubject, AddOrganizerToSubject, ProcessExternalMeetingMessages, ScheduleOnlyDuringWorkHours } catch { $cal = $null } }
                    $row | Add-Member -NotePropertyName Calendar -NotePropertyValue $cal
                }
                $rows
            }),
            (Invoke-Read 'forwarding' { Get-Mailbox -ResultSize 5000 -Filter "ForwardingSmtpAddress -ne `$null -or ForwardingAddress -ne `$null" | Select-Object DisplayName, PrimarySmtpAddress, ExternalDirectoryObjectId, RecipientTypeDetails, ArchiveStatus, ForwardingSmtpAddress, @{n = 'ForwardingAddress'; e = { [string]$_.ForwardingAddress } }, DeliverToMailboxAndForward }),
            (Invoke-Read 'counts' { Get-Mailbox -ResultSize 5000 | Group-Object RecipientTypeDetails | Select-Object Name, Count }),
            (Invoke-Read 'groups' {
                $rows = @(Get-DistributionGroup -ResultSize 1000 | Select-Object DisplayName, PrimarySmtpAddress, ExternalDirectoryObjectId, RecipientTypeDetails, @{n = 'ManagedBy'; e = { & $str $_.ManagedBy } }, RequireSenderAuthenticationEnabled, @{n = 'AcceptOnlyFromCount'; e = { @($_.AcceptMessagesOnlyFromSendersOrMembers).Count } }, ModerationEnabled, @{n = 'ModeratedBy'; e = { & $str $_.ModeratedBy } }, MemberJoinRestriction, MemberDepartRestriction, HiddenFromAddressListsEnabled, IsDirSynced, @{n = 'WhenCreated'; e = { if ($_.WhenCreatedUTC) { $_.WhenCreatedUTC.ToString('o') } else { [string]$_.WhenCreated } } })
                $i = 0
                foreach ($row in $rows) {
                    $i++
                    $count = $null
                    if ($i -le 100) { try { $count = @(Get-DistributionGroupMember -Identity $row.PrimarySmtpAddress -ResultSize 1001 -ErrorAction Stop).Count } catch { $count = $null } }
                    $row | Add-Member -NotePropertyName MemberCount -NotePropertyValue $count
                }
                $rows
            }),
            (Invoke-Read 'dynamic' { Get-DynamicDistributionGroup -ResultSize 500 | Select-Object DisplayName, PrimarySmtpAddress, @{n = 'Guid'; e = { [string]$_.Guid } }, IsDirSynced, @{n = 'WhenCreated'; e = { if ($_.WhenCreatedUTC) { $_.WhenCreatedUTC.ToString('o') } else { [string]$_.WhenCreated } } }, RecipientFilter, RequireSenderAuthenticationEnabled, @{n = 'ManagedBy'; e = { & $str $_.ManagedBy } } }),
            (Invoke-Read 'm365' { Get-UnifiedGroup -ResultSize 1000 | Select-Object DisplayName, PrimarySmtpAddress, ExternalDirectoryObjectId, AccessType, IsDirSynced, IsMembershipDynamic, @{n = 'ResourceProvisioningOptions'; e = { & $str $_.ResourceProvisioningOptions } }, @{n = 'WhenCreated'; e = { if ($_.WhenCreatedUTC) { $_.WhenCreatedUTC.ToString('o') } else { [string]$_.WhenCreated } } }, @{n = 'ManagedBy'; e = { & $str $_.ManagedBy } }, GroupMemberCount, GroupExternalMemberCount, RequireSenderAuthenticationEnabled, HiddenFromExchangeClientsEnabled, HiddenFromAddressListsEnabled, AutoSubscribeNewMembers })
        )
    } elseif ($Mode -eq 'search') {
        # Single recipient search: every recipient type that can receive inbound mail, including the ones
        # Microsoft Graph does not list (dynamic distribution lists, mail-enabled public folders, room lists).
        $q = ([string]$request.q).Trim()
        if (-not $q) { throw 'A name or address is required.' }
        $types = 'UserMailbox', 'SharedMailbox', 'RoomMailbox', 'EquipmentMailbox', 'LinkedMailbox', 'GroupMailbox', 'MailUniversalDistributionGroup', 'MailUniversalSecurityGroup', 'MailNonUniversalGroup', 'RoomList', 'DynamicDistributionGroup', 'MailContact', 'MailUser', 'GuestMailUser', 'PublicFolder'
        $out.commands = @(
            (Invoke-Read 'recipients' { Get-Recipient -Anr $q -RecipientTypeDetails $types -ResultSize 25 | Select-Object DisplayName, @{n = 'PrimarySmtpAddress'; e = { [string]$_.PrimarySmtpAddress } }, @{n = 'RecipientTypeDetails'; e = { [string]$_.RecipientTypeDetails } }, @{n = 'ExternalDirectoryObjectId'; e = { [string]$_.ExternalDirectoryObjectId } }, @{n = 'Guid'; e = { [string]$_.Guid } } })
        )
    } elseif ($Mode -eq 'memberships') {
        # Single recipient > Group and DL Memberships: every group this recipient is in (direct, nested through other
        # groups, dynamic distribution lists whose filter includes it) and the groups it owns. Reads only.
        $r = Get-Recipient -Identity ([string]$request.identity) -ErrorAction Stop
        $groupTypes = 'MailUniversalDistributionGroup', 'MailNonUniversalGroup', 'MailUniversalSecurityGroup', 'GroupMailbox'
        $shape = { $_ | Select-Object DisplayName, Name, @{n = 'PrimarySmtpAddress'; e = { [string]$_.PrimarySmtpAddress } }, @{n = 'RecipientTypeDetails'; e = { [string]$_.RecipientTypeDetails } }, HiddenFromAddressListsEnabled, IsDirSynced, @{n = 'ExternalDirectoryObjectId'; e = { [string]$_.ExternalDirectoryObjectId } }, @{n = 'Guid'; e = { [string]$_.Guid } }, @{n = 'DistinguishedName'; e = { [string]$_.DistinguishedName } } }
        $q = { param($dn) $v = ([string]$dn) -replace "'", "''"; @(Get-Recipient -Filter "Members -eq '$v'" -RecipientTypeDetails $groupTypes -ResultSize Unlimited) }
        $direct = Invoke-Read 'direct' { & $q $r.DistinguishedName | ForEach-Object $shape }
        $nested = Invoke-Read 'nested' {
            $seen = @{}; foreach ($g in @($direct.value)) { $seen[[string]$g.Guid] = $true }
            $queue = [System.Collections.Queue]::new()
            foreach ($g in @($direct.value)) { $queue.Enqueue(@{ Dn = $g.DistinguishedName; Path = @([string]$g.DisplayName) }) }
            $n = 0
            while ($queue.Count -and $n -lt 200) {
                $item = $queue.Dequeue()
                foreach ($g in (& $q $item.Dn)) {
                    $id = [string]$g.Guid
                    if ($seen.ContainsKey($id)) { continue }
                    $seen[$id] = $true; $n++
                    $g | ForEach-Object $shape | Select-Object *, @{n = 'via'; e = { @($item.Path) } }
                    $queue.Enqueue(@{ Dn = $g.DistinguishedName; Path = @($item.Path) + [string]$g.DisplayName })
                }
            }
        }
        $owned = Invoke-Read 'owned' { $v = ([string]$r.DistinguishedName) -replace "'", "''"; @(Get-Recipient -Filter "ManagedBy -eq '$v'" -RecipientTypeDetails ($groupTypes + 'DynamicDistributionGroup') -ResultSize Unlimited) | ForEach-Object $shape }
        $ddl = Invoke-Read 'ddl' {
            $addr = ([string]$r.PrimarySmtpAddress) -replace "'", "''"
            foreach ($d in @(Get-DynamicDistributionGroup -ResultSize 500)) {
                $hit = $null
                try { $hit = Get-Recipient -RecipientPreviewFilter "($($d.RecipientFilter)) -and (PrimarySmtpAddress -eq '$addr')" -OrganizationalUnit $d.RecipientContainer -ResultSize 1 -ErrorAction Stop } catch { }
                if ($hit) { $d | Select-Object DisplayName, Name, @{n = 'PrimarySmtpAddress'; e = { [string]$_.PrimarySmtpAddress } }, @{n = 'RecipientTypeDetails'; e = { 'DynamicDistributionGroup' } }, HiddenFromAddressListsEnabled, IsDirSynced, @{n = 'ExternalDirectoryObjectId'; e = { [string]$_.ExternalDirectoryObjectId } }, @{n = 'Guid'; e = { [string]$_.Guid } }, RecipientFilter }
            }
        }
        $self = [pscustomobject]@{ ok = $true; name = 'recipient'; value = @($r | Select-Object DisplayName, @{n = 'PrimarySmtpAddress'; e = { [string]$_.PrimarySmtpAddress } }, @{n = 'RecipientTypeDetails'; e = { [string]$_.RecipientTypeDetails } }, @{n = 'ExternalDirectoryObjectId'; e = { [string]$_.ExternalDirectoryObjectId } }, IsDirSynced) }
        foreach ($c in $direct, $nested, $owned) { if ($c.ok) { $c.value = @($c.value | Select-Object * -ExcludeProperty DistinguishedName) } }
        $out.commands = @($self, $direct, $nested, $owned, $ddl)
    } elseif ($Mode -eq 'groupdetail') {
        # The wizard's group step: what kind of group it is, its members, owners and settings. Reads only.
        $g = Get-Recipient -Identity ([string]$request.identity) -ErrorAction Stop
        $t = [string]$g.RecipientTypeDetails
        $base = [ordered]@{ DisplayName = [string]$g.DisplayName; PrimarySmtpAddress = [string]$g.PrimarySmtpAddress; RecipientTypeDetails = $t; ExternalDirectoryObjectId = [string]$g.ExternalDirectoryObjectId; Guid = [string]$g.Guid; IsDirSynced = [bool]$g.IsDirSynced; HiddenFromAddressListsEnabled = [bool]$g.HiddenFromAddressListsEnabled }
        $members = @(); $owners = @()
        if ($t -eq 'GroupMailbox') {
            $u = Get-UnifiedGroup -Identity $g.ExternalDirectoryObjectId
            $base.AccessType = [string]$u.AccessType
            $members = @(Get-UnifiedGroupLinks -Identity $g.ExternalDirectoryObjectId -LinkType Members -ResultSize 500)
            $owners = @(Get-UnifiedGroupLinks -Identity $g.ExternalDirectoryObjectId -LinkType Owners -ResultSize 500)
        } elseif ($t -eq 'DynamicDistributionGroup') {
            $d = Get-DynamicDistributionGroup -Identity $g.Guid.ToString()
            $base.RecipientFilter = [string]$d.RecipientFilter
            $owners = @($d.ManagedBy | Where-Object { $_ } | ForEach-Object { Get-Recipient -Identity ([string]$_) -ErrorAction SilentlyContinue })
        } elseif ($t -match '^Mail(Universal|NonUniversal)') {
            $d = Get-DistributionGroup -Identity $g.Guid.ToString()
            $base.MemberJoinRestriction = [string]$d.MemberJoinRestriction
            $base.MemberDepartRestriction = [string]$d.MemberDepartRestriction
            $members = @(Get-DistributionGroupMember -Identity $g.Guid.ToString() -ResultSize 500)
            $owners = @($d.ManagedBy | Where-Object { $_ } | ForEach-Object { Get-Recipient -Identity ([string]$_) -ErrorAction SilentlyContinue })
        } else { throw "$($g.DisplayName) is a $t, not a group." }
        $pick = { $_ | Select-Object DisplayName, @{n = 'PrimarySmtpAddress'; e = { [string]$_.PrimarySmtpAddress } }, @{n = 'RecipientTypeDetails'; e = { [string]$_.RecipientTypeDetails } } }
        $base.Members = @($members | ForEach-Object $pick)
        $base.Owners = @($owners | ForEach-Object $pick)
        $out.commands = @([pscustomobject]@{ ok = $true; name = 'group'; value = @([pscustomobject]$base) })
    } elseif ($Mode -eq 'rights') {
        # Which change cmdlets and parameters the signed-in person's Exchange role includes. Connect-ExchangeOnline
        # loads only the cmdlets and parameters their RBAC roles allow, so Get-Command answers this. Nothing is run.
        $rows = foreach ($c in @($request.checks)) {
            $name = [string]$c.cmdlet
            if ($name -notmatch '^(Set|New|Add|Remove|Enable|Disable)-[A-Za-z]+$') { continue }
            $found = Get-Command -Name $name -CommandType Function, Cmdlet -ErrorAction SilentlyContinue | Select-Object -First 1
            $missing = @(@($c.params) | Where-Object { $_ -and (-not $found -or -not $found.Parameters.ContainsKey([string]$_)) } | ForEach-Object { [string]$_ })
            [pscustomobject]@{ cmdlet = $name; available = [bool]$found; missing = $missing }
        }
        $out.commands = @([pscustomobject]@{ ok = $true; name = 'rights'; value = @($rows) })
    } elseif ($Mode -eq 'quarantine') {
        # Quarantined messages from the last few days. Reading does not release, preview or delete anything.
        $days = [int]$request.days
        if ($days -lt 1 -or $days -gt 30) { $days = 14 }
        $out.commands = @(
            (Invoke-Read 'messages' {
                $p = @{ StartReceivedDate = (Get-Date).AddDays(-$days); EndReceivedDate = (Get-Date); PageSize = 200 }
                if ($request.recipient) { $p.RecipientAddress = [string]$request.recipient }
                if ($request.sender) { $p.SenderAddress = [string]$request.sender }
                Get-QuarantineMessage @p | Select-Object ReceivedTime, SenderAddress, @{n = 'RecipientAddress'; e = { @($_.RecipientAddress | ForEach-Object { [string]$_ }) } }, Subject, Type, @{n = 'QuarantineTypes'; e = { [string]$_.QuarantineTypes } }, PolicyType, PolicyName, ReleaseStatus, Expires, Direction, MessageId, @{n = 'ReleasedUser'; e = { @($_.ReleasedUser | ForEach-Object { [string]$_ }) } }, @{n = 'OverrideReason'; e = { foreach ($n in 'OverrideReason', 'SenderAddressOverrideReason') { $p = $_.PSObject.Properties[$n]; if ($p -and "$($p.Value)" -ne '') { [string]$p.Value; break } } } }
            })
        )
        # Single recipient > Quarantine also reads the Teams messages and Files tabs (Get-QuarantineMessage -EntityType).
        # Files have no recipient filter, so the last 200 are read and the page keeps the ones that name this person.
        if ($request.all -and $request.recipient) {
            $pick = { $input | Select-Object ReceivedTime, SenderAddress, @{n = 'RecipientAddress'; e = { @($_.RecipientAddress | ForEach-Object { [string]$_ }) } }, Subject, Type, @{n = 'QuarantineTypes'; e = { [string]$_.QuarantineTypes } }, PolicyType, PolicyName, ReleaseStatus, Expires, @{n = 'EntityType'; e = { [string]$_.EntityType } }, @{n = 'UserName'; e = { [string]$_.UserName } }, @{n = 'FileName'; e = { [string]$_.FileName } }, @{n = 'FileUrl'; e = { [string]$_.FileUrl } }, @{n = 'Location'; e = { [string]$_.Location } }, @{n = 'ReleasedUser'; e = { @($_.ReleasedUser | ForEach-Object { [string]$_ }) } } }
            $out.commands += Invoke-Read 'teams' {
                Get-QuarantineMessage -EntityType Teams -RecipientAddress ([string]$request.recipient) -StartReceivedDate (Get-Date).AddDays(-$days) -EndReceivedDate (Get-Date) -PageSize 200 | & $pick
            }
            $out.commands += Invoke-Read 'files' {
                Get-QuarantineMessage -EntityType SharePointOnline -StartReceivedDate (Get-Date).AddDays(-$days) -EndReceivedDate (Get-Date) -PageSize 200 | & $pick
            }
        }
    } elseif ($Mode -eq 'mailbox') {
        $id = [string]$request.identity
        if (-not $id) { throw 'A recipient identity is required.' }
        # Properties are picked and identity values turned into strings, so the JSON is small and always serializable.
        $str = { param($v) @($v | Where-Object { $_ } | ForEach-Object { [string]$_ } | Select-Object -Unique) }
        $member = { $input | Select-Object @{n = 'Name'; e = { [string]$_.DisplayName } }, @{n = 'PrimarySmtpAddress'; e = { [string]$_.PrimarySmtpAddress } }, @{n = 'RecipientTypeDetails'; e = { [string]$_.RecipientTypeDetails } } }
        # Single recipient: any mail-enabled recipient. Get-Recipient says what it is; only the reads that
        # apply to that type run, so a group or a contact never fails on mailbox-only cmdlets.
        $recipient = $null
        $recipientRead = Invoke-Read 'recipient' { $script:recipient = Get-Recipient -Identity $id; $script:recipient | Select-Object DisplayName, @{n = 'PrimarySmtpAddress'; e = { [string]$_.PrimarySmtpAddress } }, @{n = 'RecipientTypeDetails'; e = { [string]$_.RecipientTypeDetails } }, @{n = 'EmailAddresses'; e = { & $str $_.EmailAddresses } }, @{n = 'ExternalEmailAddress'; e = { [string]$_.ExternalEmailAddress } }, HiddenFromAddressListsEnabled }
        $rtype = [string]$script:recipient.RecipientTypeDetails
        $mailboxTypes = 'UserMailbox', 'SharedMailbox', 'RoomMailbox', 'EquipmentMailbox', 'SchedulingMailbox', 'LinkedMailbox'
        $box = $null
        if ($rtype -and $rtype -notin $mailboxTypes) {
            $sendAs = Invoke-Read 'sendas' { Get-RecipientPermission -Identity $id | Where-Object { $_.AccessControlType -ne 'Deny' } | Select-Object @{n = 'Trustee'; e = { [string]$_.Trustee } }, @{n = 'AccessRights'; e = { & $str $_.AccessRights } } }
            $delivery = @{n = 'AcceptMessagesOnlyFromSendersOrMembers'; e = { & $str $_.AcceptMessagesOnlyFromSendersOrMembers } }, 'RequireSenderAuthenticationEnabled', 'HiddenFromAddressListsEnabled', @{n = 'GrantSendOnBehalfTo'; e = { & $str $_.GrantSendOnBehalfTo } }, @{n = 'ManagedBy'; e = { & $str $_.ManagedBy } }
            if ($rtype -eq 'GroupMailbox') {
                $out.commands = @($recipientRead, $sendAs,
                    (Invoke-Read 'group' { Get-UnifiedGroup -Identity $id | Select-Object (@('AccessType', 'AutoSubscribeNewMembers') + $delivery) }),
                    (Invoke-Read 'members' { Get-UnifiedGroupLinks -Identity $id -LinkType Members -ResultSize 1000 | & $member }),
                    (Invoke-Read 'owners' { Get-UnifiedGroupLinks -Identity $id -LinkType Owners -ResultSize 1000 | & $member }),
                    (Invoke-Read 'stats' { Get-MailboxStatistics -Identity $id | Select-Object @{n = 'TotalItemSize'; e = { [string]$_.TotalItemSize } }, ItemCount }))
            } elseif ($rtype -eq 'DynamicDistributionGroup') {
                $out.commands = @($recipientRead, $sendAs,
                    (Invoke-Read 'group' { Get-DynamicDistributionGroup -Identity $id | Select-Object (@('RecipientFilter') + $delivery) }),
                    (Invoke-Read 'members' { Get-DynamicDistributionGroupMember -Identity $id -ResultSize 1000 | & $member }))
            } elseif ($rtype -like '*Group' -or $rtype -eq 'RoomList') {
                $out.commands = @($recipientRead, $sendAs,
                    (Invoke-Read 'group' { Get-DistributionGroup -Identity $id | Select-Object (@('MemberJoinRestriction', 'MemberDepartRestriction') + $delivery) }),
                    (Invoke-Read 'members' { Get-DistributionGroupMember -Identity $id -ResultSize 1000 | & $member }))
            } elseif ($rtype -eq 'MailContact') {
                $out.commands = @($recipientRead)
            } elseif ($rtype -eq 'PublicFolder') {
                # Mail-enabled public folder: mail lands in the folder. Who may send to it, and where it forwards.
                $out.commands = @($recipientRead, $sendAs,
                    (Invoke-Read 'group' { Get-MailPublicFolder -Identity $id | Select-Object (@(@{n = 'ForwardingAddress'; e = { [string]$_.ForwardingAddress } }, 'DeliverToMailboxAndForward', @{n = 'EntryId'; e = { [string]$_.EntryId } }) + $delivery) }))
            } else {
                # MailUser and GuestMailUser: an Entra account whose mailbox is somewhere else.
                $out.commands = @($recipientRead, $sendAs,
                    (Invoke-Read 'mailuser' { Get-MailUser -Identity $id | Select-Object @{n = 'GrantSendOnBehalfTo'; e = { & $str $_.GrantSendOnBehalfTo } } }),
                    (Invoke-Read 'userAuth' { Get-User -Identity $id | Select-Object @{n = 'AuthenticationPolicy'; e = { [string]$_.AuthenticationPolicy } } }))
            }
        } else {
        $out.commands = @($recipientRead,
            (Invoke-Read 'mailbox' { $script:box = Get-Mailbox -Identity $id; $script:box | Select-Object DisplayName, @{n = 'PrimarySmtpAddress'; e = { [string]$_.PrimarySmtpAddress } }, UserPrincipalName, RecipientTypeDetails, @{n = 'ProhibitSendQuota'; e = { [string]$_.ProhibitSendQuota } }, ForwardingSmtpAddress, @{n = 'ForwardingAddress'; e = { [string]$_.ForwardingAddress } }, DeliverToMailboxAndForward, @{n = 'GrantSendOnBehalfTo'; e = { & $str $_.GrantSendOnBehalfTo } }, LitigationHoldEnabled, RetentionHoldEnabled, @{n = 'RetentionPolicy'; e = { [string]$_.RetentionPolicy } } }),
            (Invoke-Read 'userAuth' { Get-User -Identity $id | Select-Object @{n = 'AuthenticationPolicy'; e = { [string]$_.AuthenticationPolicy } } }),
            # A blank per-user policy means the organization default applies (or none, when there is no default).
            (Invoke-Read 'orgAuth' { Get-OrganizationConfig | Select-Object @{n = 'DefaultAuthenticationPolicy'; e = { [string]$_.DefaultAuthenticationPolicy } } }),
            (Invoke-Read 'stats' { Get-MailboxStatistics -Identity $id | Select-Object @{n = 'TotalItemSize'; e = { [string]$_.TotalItemSize } }, ItemCount }),
            (Invoke-Read 'cas' { Get-CASMailbox -Identity $id | Select-Object OWAEnabled, MAPIEnabled, EwsEnabled, ActiveSyncEnabled, PopEnabled, ImapEnabled, SmtpClientAuthenticationDisabled }),
            (Invoke-Read 'inbox' { Get-InboxRule -Mailbox $id | Select-Object Name, Enabled, Priority, Description }),
            (Invoke-Read 'full' { Get-MailboxPermission -Identity $id | Where-Object { -not $_.IsInherited -and -not $_.Deny } | Select-Object @{n = 'User'; e = { [string]$_.User } }, @{n = 'AccessRights'; e = { & $str $_.AccessRights } } }),
            (Invoke-Read 'sendas' { Get-RecipientPermission -Identity $id | Where-Object { $_.AccessControlType -ne 'Deny' } | Select-Object @{n = 'Trustee'; e = { [string]$_.Trustee } }, @{n = 'AccessRights'; e = { & $str $_.AccessRights } } }),
            # The other direction: mailboxes this person can open, send as, or send on behalf of.
            (Invoke-Read 'grantedSendAs' { Get-RecipientPermission -Trustee $id -ResultSize 1000 | Where-Object { $_.AccessControlType -ne 'Deny' } | Select-Object @{n = 'Identity'; e = { [string]$_.Identity } }, @{n = 'AccessRights'; e = { & $str $_.AccessRights } } }),
            (Invoke-Read 'grantedSendOnBehalf' {
                if (-not $script:box) { throw 'The mailbox was not read, so Send on Behalf for other mailboxes could not be checked.' }
                $dn = ([string]$script:box.DistinguishedName).Replace("'", "''")
                Get-Mailbox -ResultSize 1000 -Filter "GrantSendOnBehalfTo -eq '$dn'" | Select-Object DisplayName, @{n = 'PrimarySmtpAddress'; e = { [string]$_.PrimarySmtpAddress } }
            }),
            (Invoke-Read 'grantedFull' {
                # Exchange has no reverse lookup for Full Access, so every mailbox is checked (first 500).
                $all = @(Get-Mailbox -ResultSize 500 | Select-Object DisplayName, @{n = 'PrimarySmtpAddress'; e = { [string]$_.PrimarySmtpAddress } })
                foreach ($m in $all) {
                    if ($m.PrimarySmtpAddress -eq [string]$script:box.PrimarySmtpAddress) { continue }
                    $hit = @(Get-MailboxPermission -Identity $m.PrimarySmtpAddress -User $id -ErrorAction SilentlyContinue | Where-Object { -not $_.IsInherited -and -not $_.Deny })
                    if ($hit.Count) { [pscustomobject]@{ DisplayName = $m.DisplayName; PrimarySmtpAddress = $m.PrimarySmtpAddress; AccessRights = @(& $str $hit[0].AccessRights) } }
                }
            })
        )
        }
    } elseif ($Mode -eq 'report') {
        # Everything for one user: the mailbox itself plus every organization setting that can act on its mail.
        # One connection, reads only. Properties are picked so the JSON stays small and predictable.
        $id = [string]$request.identity
        if (-not $id) { throw 'A mailbox identity is required.' }
        $start = (Get-Date).AddDays(-10)
        $end = Get-Date
        $loc = { param($v) @($v | ForEach-Object { if ($_ -is [string]) { $_ } else { $_.Name; $_.DisplayName; $_.PrimarySmtpAddress; "$_" } } | Where-Object { $_ } | ForEach-Object { [string]$_ } | Select-Object -Unique) }
        $recipientScope = 'Name', 'Identity', 'Priority', 'State', 'Comments', 'SentTo', 'SentToMemberOf', 'RecipientDomainIs', 'ExceptIfSentTo', 'ExceptIfSentToMemberOf', 'ExceptIfRecipientDomainIs'
        $senderScope = 'Name', 'Identity', 'Priority', 'State', 'From', 'FromMemberOf', 'SenderDomainIs', 'ExceptIfFrom', 'ExceptIfFromMemberOf', 'ExceptIfSenderDomainIs'
        $out.commands = @(
            (Invoke-Read 'mailbox' { Get-Mailbox -Identity $id | Select-Object Name, Alias, DisplayName, PrimarySmtpAddress, UserPrincipalName, ExternalDirectoryObjectId, Guid, RecipientTypeDetails, EmailAddresses, HiddenFromAddressListsEnabled, ForwardingAddress, ForwardingSmtpAddress, DeliverToMailboxAndForward, GrantSendOnBehalfTo, LitigationHoldEnabled, LitigationHoldDate, LitigationHoldDuration, LitigationHoldOwner, InPlaceHolds, ComplianceTagHoldApplied, DelayHoldApplied, RetentionHoldEnabled, RetentionPolicy, SingleItemRecoveryEnabled, RetainDeletedItemsFor, ArchiveStatus, ArchiveName, AutoExpandingArchiveEnabled, ProhibitSendQuota, ProhibitSendReceiveQuota, IssueWarningQuota, MaxSendSize, MaxReceiveSize, RecipientLimits, AuditEnabled, MessageCopyForSentAsEnabled, MessageCopyForSendOnBehalfEnabled, AcceptMessagesOnlyFrom, AcceptMessagesOnlyFromDLMembers, RejectMessagesFrom, RejectMessagesFromDLMembers, RequireSenderAuthenticationEnabled, AddressBookPolicy, RoleAssignmentPolicy, SharingPolicy, MailTip, WhenMailboxCreated, UsageLocation, IsDirSynced }),
            (Invoke-Read 'userAuth' { Get-User -Identity $id | Select-Object AuthenticationPolicy }),
            (Invoke-Read 'stats' { Get-MailboxStatistics -Identity $id | Select-Object TotalItemSize, TotalDeletedItemSize, ItemCount, LastLogonTime }),
            (Invoke-Read 'archiveStats' { Get-MailboxStatistics -Identity $id -Archive -ErrorAction Stop | Select-Object TotalItemSize, ItemCount }),
            (Invoke-Read 'cas' { Get-CASMailbox -Identity $id | Select-Object OWAEnabled, MAPIEnabled, EwsEnabled, ActiveSyncEnabled, PopEnabled, ImapEnabled, SmtpClientAuthenticationDisabled, OwaMailboxPolicy, ActiveSyncMailboxPolicy, UniversalOutlookEnabled, OutlookMobileEnabled }),
            (Invoke-Read 'inbox' { Get-InboxRule -Mailbox $id | Select-Object Name, Enabled, Priority, Description, ForwardTo, ForwardAsAttachmentTo, RedirectTo, DeleteMessage, MoveToFolder }),
            (Invoke-Read 'full' { Get-MailboxPermission -Identity $id | Where-Object { -not $_.IsInherited } | Select-Object User, AccessRights, Deny }),
            (Invoke-Read 'sendas' { Get-RecipientPermission -Identity $id | Select-Object Trustee, AccessRights }),
            (Invoke-Read 'autoReply' { Get-MailboxAutoReplyConfiguration -Identity $id | Select-Object AutoReplyState, StartTime, EndTime, ExternalAudience, InternalMessage, ExternalMessage }),
            (Invoke-Read 'junk' { Get-MailboxJunkEmailConfiguration -Identity $id | Select-Object Enabled, ContactsTrusted, TrustedListsOnly, @{n = 'TrustedCount'; e = { @($_.TrustedSendersAndDomains).Count } }, @{n = 'BlockedCount'; e = { @($_.BlockedSendersAndDomains).Count } } }),
            (Invoke-Read 'devices' { Get-MobileDevice -Mailbox $id | Select-Object FriendlyName, DeviceModel, DeviceOS, ClientType, DeviceAccessState, FirstSyncTime, WhenChanged }),
            (Invoke-Read 'org' { Get-OrganizationConfig | Select-Object Name, DisplayName, OAuth2ClientProfileEnabled, DefaultAuthenticationPolicy, AuditDisabled, InPlaceHolds }),
            (Invoke-Read 'transport' { Get-TransportConfig | Select-Object SmtpClientAuthenticationDisabled, MaxSendSize, MaxReceiveSize, MaxRecipientEnvelopeLimit }),
            (Invoke-Read 'externalTag' { Get-ExternalInOutlook | Select-Object Enabled, AllowList }),
            (Invoke-Read 'accepted' { Get-AcceptedDomain | Select-Object DomainName, DomainType, Default }),
            (Invoke-Read 'remote' { Get-RemoteDomain | Select-Object Name, DomainName, AutoForwardEnabled, AutoReplyEnabled, AllowedOOFType }),
            (Invoke-Read 'dkim' { Get-DkimSigningConfig | Select-Object Domain, Enabled, Status }),
            (Invoke-Read 'inbound' { Get-InboundConnector | Select-Object Name, Enabled, ConnectorType, SenderDomains, RequireTls, RestrictDomainsToCertificate, RestrictDomainsToIPAddresses }),
            (Invoke-Read 'outbound' { Get-OutboundConnector | Select-Object Name, Enabled, ConnectorType, RecipientDomains, SmartHosts, TlsSettings, UseMXRecord, IsTransportRuleScoped }),
            (Invoke-Read 'rules' { Get-TransportRule | Select-Object Name, @{n = 'Guid'; e = { [string]$_.Guid } }, Priority, State, Mode, Description, StopRuleProcessing, SentTo, SentToMemberOf, SentToScope, RecipientDomainIs, AnyOfRecipientAddressContainsWords, From, FromMemberOf, FromScope, SenderDomainIs, ExceptIfSentTo, ExceptIfSentToMemberOf, ExceptIfRecipientDomainIs, ExceptIfFrom, ExceptIfFromMemberOf, ExceptIfSenderDomainIs, ActivationDate, ExpiryDate }),
            (Invoke-Read 'presetEop' { Get-EOPProtectionPolicyRule | Select-Object ($recipientScope + 'HostedContentFilterPolicy', 'MalwareFilterPolicy', 'AntiPhishPolicy') }),
            (Invoke-Read 'presetAtp' { Get-ATPProtectionPolicyRule | Select-Object ($recipientScope + 'SafeLinksPolicy', 'SafeAttachmentPolicy', 'AntiPhishPolicy') }),
            (Invoke-Read 'builtIn' { Get-ATPBuiltInProtectionRule | Select-Object ($recipientScope + 'SafeLinksPolicy', 'SafeAttachmentPolicy') }),
            (Invoke-Read 'spamRule' { Get-HostedContentFilterRule | Select-Object ($recipientScope + 'HostedContentFilterPolicy') }),
            (Invoke-Read 'spamPolicy' { Get-HostedContentFilterPolicy | Select-Object Name, IsDefault, RecommendedPolicyType, SpamAction, HighConfidenceSpamAction, PhishSpamAction, HighConfidencePhishAction, BulkSpamAction, BulkThreshold, QuarantineRetentionPeriod, SpamQuarantineTag, HighConfidenceSpamQuarantineTag, PhishQuarantineTag, HighConfidencePhishQuarantineTag, BulkQuarantineTag, InlineSafetyTipsEnabled, SpamZapEnabled, PhishZapEnabled, @{n = 'AllowedSenderCount'; e = { @($_.AllowedSenders).Count + @($_.AllowedSenderDomains).Count } }, @{n = 'BlockedSenderCount'; e = { @($_.BlockedSenders).Count + @($_.BlockedSenderDomains).Count } } }),
            (Invoke-Read 'malwareRule' { Get-MalwareFilterRule | Select-Object ($recipientScope + 'MalwareFilterPolicy') }),
            (Invoke-Read 'malwarePolicy' { Get-MalwareFilterPolicy | Select-Object Name, IsDefault, RecommendedPolicyType, EnableFileFilter, FileTypeAction, ZapEnabled, QuarantineTag, @{n = 'FileTypeCount'; e = { @($_.FileTypes).Count } } }),
            (Invoke-Read 'phishRule' { Get-AntiPhishRule | Select-Object ($recipientScope + 'AntiPhishPolicy') }),
            (Invoke-Read 'phishPolicy' { Get-AntiPhishPolicy | Select-Object Name, IsDefault, RecommendedPolicyType, Enabled, PhishThresholdLevel, EnableSpoofIntelligence, AuthenticationFailAction, HonorDmarcPolicy, EnableFirstContactSafetyTips, EnableUnauthenticatedSender, EnableViaTag, EnableMailboxIntelligence, EnableMailboxIntelligenceProtection, EnableTargetedUserProtection, EnableOrganizationDomainsProtection, EnableTargetedDomainsProtection, TargetedUserProtectionAction }),
            (Invoke-Read 'safeLinksRule' { Get-SafeLinksRule | Select-Object ($recipientScope + 'SafeLinksPolicy') }),
            (Invoke-Read 'safeLinksPolicy' { Get-SafeLinksPolicy | Select-Object Name, IsBuiltInProtection, RecommendedPolicyType, EnableSafeLinksForEmail, EnableSafeLinksForTeams, EnableSafeLinksForOffice, ScanUrls, DeliverMessageAfterScan, EnableForInternalSenders, TrackClicks, AllowClickThrough, DisableUrlRewrite }),
            (Invoke-Read 'safeAttachRule' { Get-SafeAttachmentRule | Select-Object ($recipientScope + 'SafeAttachmentPolicy') }),
            (Invoke-Read 'safeAttachPolicy' { Get-SafeAttachmentPolicy | Select-Object Name, IsBuiltInProtection, RecommendedPolicyType, Enable, Action, Redirect, RedirectAddress, QuarantineTag }),
            (Invoke-Read 'outboundRule' { Get-HostedOutboundSpamFilterRule | Select-Object ($senderScope + 'HostedOutboundSpamFilterPolicy') }),
            (Invoke-Read 'outboundPolicy' { Get-HostedOutboundSpamFilterPolicy | Select-Object Name, IsDefault, AutoForwardingMode, RecipientLimitExternalPerHour, RecipientLimitInternalPerHour, RecipientLimitPerDay, ActionWhenThresholdReached }),
            (Invoke-Read 'retention' { Get-RetentionPolicy | Select-Object Name, IsDefault, RetentionPolicyTagLinks }),
            (Invoke-Read 'retentionTags' { Get-RetentionPolicyTag | Select-Object Name, Type, RetentionEnabled, AgeLimitForRetention, RetentionAction }),
            (Invoke-Read 'owa' { Get-OwaMailboxPolicy | Select-Object Name, IsDefault, ExternalImageProxyEnabled, DirectFileAccessOnPublicComputersEnabled, AdditionalStorageProvidersAvailable }),
            (Invoke-Read 'mobile' { Get-MobileDeviceMailboxPolicy | Select-Object Name, IsDefault, PasswordEnabled, AllowNonProvisionableDevices }),
            (Invoke-Read 'auth' { Get-AuthenticationPolicy | Select-Object Name, AllowBasicAuthSmtp, AllowBasicAuthPop, AllowBasicAuthImap, AllowBasicAuthActiveSync }),
            (Invoke-Read 'traceIn' { Get-MessageTraceV2 -RecipientAddress $request.address -StartDate $start -EndDate $end -ResultSize 25 | Select-Object Received, SenderAddress, RecipientAddress, Subject, Status }),
            (Invoke-Read 'traceOut' { Get-MessageTraceV2 -SenderAddress $request.address -StartDate $start -EndDate $end -ResultSize 25 | Select-Object Received, SenderAddress, RecipientAddress, Subject, Status })
        )
        foreach ($c in $out.commands) {
            if ($c.ok -and $c.name -in 'rules', 'presetEop', 'presetAtp', 'builtIn', 'spamRule', 'malwareRule', 'phishRule', 'safeLinksRule', 'safeAttachRule', 'outboundRule') {
                foreach ($row in $c.value) {
                    foreach ($p in @($row.PSObject.Properties | Where-Object { $_.Name -match '^(ExceptIf)?(SentTo|SentToMemberOf|From|FromMemberOf)$' })) { $p.Value = & $loc $p.Value }
                }
            }
        }
    } elseif ($Mode -eq 'govern') {
        # Purview reads for one user's governance: which DLP, retention, label and hold policies name Exchange.
        $loc = { param($v) @($v | ForEach-Object { if ($_ -is [string]) { $_ } else { $_.Name; $_.DisplayName; $_.ImmutableIdentity; "$_" } } | Where-Object { $_ } | ForEach-Object { [string]$_ } | Select-Object -Unique) }
        $out.commands = @(
            (Invoke-Read 'dlp' { Get-DlpCompliancePolicy | Select-Object Name, Mode, Enabled, Workload, @{n = 'ExchangeLocation'; e = { & $loc $_.ExchangeLocation } }, @{n = 'ExchangeLocationException'; e = { & $loc $_.ExchangeLocationException } }, @{n = 'ExchangeSenderMemberOf'; e = { & $loc $_.ExchangeSenderMemberOf } }, @{n = 'ExchangeSenderMemberOfException'; e = { & $loc $_.ExchangeSenderMemberOfException } } }),
            (Invoke-Read 'retention' { Get-RetentionCompliancePolicy | Select-Object Name, Guid, Enabled, Mode, @{n = 'ExchangeLocation'; e = { & $loc $_.ExchangeLocation } }, @{n = 'ExchangeLocationException'; e = { & $loc $_.ExchangeLocationException } } }),
            (Invoke-Read 'retentionRules' { Get-RetentionComplianceRule | Select-Object Name, Policy, RetentionDuration, RetentionDurationDisplayHint, RetentionComplianceAction, ExpirationDateOption }),
            (Invoke-Read 'labelPolicies' { Get-LabelPolicy | Select-Object Name, Enabled, Mode, Labels, @{n = 'ExchangeLocation'; e = { & $loc $_.ExchangeLocation } }, @{n = 'ExchangeLocationException'; e = { & $loc $_.ExchangeLocationException } } }),
            (Invoke-Read 'holds' { Get-CaseHoldPolicy | Select-Object Name, Guid, CaseId, Enabled, @{n = 'ExchangeLocation'; e = { & $loc $_.ExchangeLocation } } }),
            (Invoke-Read 'cases' { Get-ComplianceCase | Select-Object Name, Identity, Status, CaseType })
        )
    } elseif ($Mode -eq 'migrations') {
        $out.commands = @(
            (Invoke-Read 'endpoints' { Get-MigrationEndpoint }),
            (Invoke-Read 'batches' { Get-MigrationBatch }),
            (Invoke-Read 'moves' { Get-MoveRequest -ResultSize 50 })
        )
    } elseif ($Mode -eq 'exoroles') {
        # Exchange Admin Roles, User Roles, Role assignments and scopes, and App Access. Every read is a Get-.
        $str = { param($v) @($v | Where-Object { $_ } | ForEach-Object { [string]$_ } | Select-Object -Unique) }
        $out.commands = @(
            (Invoke-Read 'groups' { Get-RoleGroup -ResultSize Unlimited | Select-Object Name, DisplayName, Description, @{n = 'Roles'; e = { & $str $_.Roles } }, @{n = 'Members'; e = { & $str $_.Members } }, @{n = 'ManagedBy'; e = { & $str $_.ManagedBy } }, WhenChanged }),
            (Invoke-Read 'userRoles' { Get-RoleAssignmentPolicy | Select-Object Name, @{n = 'Guid'; e = { [string]$_.Guid } }, Description, IsDefault, @{n = 'AssignedRoles'; e = { & $str $_.AssignedRoles } }, WhenChanged }),
            (Invoke-Read 'assignments' { Get-ManagementRoleAssignment -ResultSize 2000 | Select-Object Name, @{n = 'Role'; e = { [string]$_.Role } }, @{n = 'RoleAssignee'; e = { [string]$_.RoleAssigneeName } }, @{n = 'RoleAssigneeType'; e = { [string]$_.RoleAssigneeType } }, @{n = 'AssignmentMethod'; e = { [string]$_.AssignmentMethod } }, @{n = 'RecipientWriteScope'; e = { [string]$_.RecipientWriteScope } }, @{n = 'CustomRecipientWriteScope'; e = { [string]$_.CustomRecipientWriteScope } }, @{n = 'CustomResourceScope'; e = { [string]$_.CustomResourceScope } }, Enabled }),
            (Invoke-Read 'scopes' { Get-ManagementScope | Select-Object Name, @{n = 'ScopeRestrictionType'; e = { [string]$_.ScopeRestrictionType } }, RecipientFilter, @{n = 'RecipientRoot'; e = { [string]$_.RecipientRoot } }, Exclusive }),
            (Invoke-Read 'servicePrincipals' { Get-ServicePrincipal | Select-Object DisplayName, @{n = 'AppId'; e = { [string]$_.AppId } }, @{n = 'ObjectId'; e = { [string]$_.ObjectId } } }),
            (Invoke-Read 'appAccessPolicies' { Get-Ex360AppAccessPolicies | Select-Object @{n = 'AppId'; e = { [string]$_.AppId } }, @{n = 'ScopeName'; e = { [string]$_.ScopeName } }, @{n = 'AccessRight'; e = { [string]$_.AccessRight } }, Description })
        )
    } elseif ($Mode -eq 'connectors') {
        # Connectors page enrichment. Reads only (Get-, Search-, Select-, Where-). The audit search names the
        # connector change cmdlets as text built from parts, so it only searches for them; nothing here runs them.
        # Reads:
        # every connector setting PowerShell has (more than the portal shows), who changed connectors in the
        # admin audit log (90 days), and 7 days of message trace for traffic counts per connector.
        $str = { param($v) @($v | ForEach-Object { [string]$_ }) }
        $utc = { param($d) if ($null -eq $d -or "$d" -eq '') { '' } else { $t = [datetime]$d; if ($t.Kind -eq [DateTimeKind]::Local) { $t = $t.ToUniversalTime() }; $t.ToString('yyyy-MM-ddTHH:mm:ssZ') } }
        $days = [int]$request.days
        if ($days -lt 1 -or $days -gt 10) { $days = 7 }
        $end = [DateTime]::UtcNow
        $out.window = [ordered]@{ start = $end.AddDays(-$days).ToString('yyyy-MM-ddTHH:mm:ssZ'); end = $end.ToString('yyyy-MM-ddTHH:mm:ssZ'); days = $days }
        $out.commands = @(
            (Invoke-Read 'inbound' { Get-InboundConnector | Select-Object Name, Enabled, ConnectorType, ConnectorSource, Comment, @{n = 'SenderDomains'; e = { & $str $_.SenderDomains } }, @{n = 'SenderIPAddresses'; e = { & $str $_.SenderIPAddresses } }, RequireTls, RestrictDomainsToCertificate, RestrictDomainsToIPAddresses, TlsSenderCertificateName, CloudServicesMailEnabled, TreatMessagesAsInternal, EFSkipLastIP, @{n = 'EFSkipIPs'; e = { & $str $_.EFSkipIPs } }, EFTestMode, @{n = 'EFUsers'; e = { & $str $_.EFUsers } }, @{n = 'TrustedOrganizations'; e = { & $str $_.TrustedOrganizations } }, ScanAndDropRecipients, @{n = 'AssociatedAcceptedDomains'; e = { & $str $_.AssociatedAcceptedDomains } }, @{n = 'WhenCreated'; e = { & $utc $_.WhenCreated } }, @{n = 'WhenChanged'; e = { & $utc $_.WhenChanged } } }),
            (Invoke-Read 'outbound' { Get-OutboundConnector | Select-Object Name, Enabled, ConnectorType, ConnectorSource, Comment, @{n = 'RecipientDomains'; e = { & $str $_.RecipientDomains } }, @{n = 'SmartHosts'; e = { & $str $_.SmartHosts } }, UseMXRecord, TlsSettings, TlsDomain, IsTransportRuleScoped, RouteAllMessagesViaOnPremises, AllAcceptedDomains, CloudServicesMailEnabled, SenderRewritingEnabled, TestMode, IsValidated, @{n = 'LastValidationTimestamp'; e = { & $utc $_.LastValidationTimestamp } }, @{n = 'ValidationRecipients'; e = { & $str $_.ValidationRecipients } }, @{n = 'WhenCreated'; e = { & $utc $_.WhenCreated } }, @{n = 'WhenChanged'; e = { & $utc $_.WhenChanged } } }),
            (Invoke-Read 'audit' { $changeCmdlets = foreach ($verb in 'New', 'Set', 'Remove') { foreach ($noun in 'InboundConnector', 'OutboundConnector') { "$verb-$noun" } }; Search-Ex360AdminChanges -Operations $changeCmdlets -Days 90 -ResultSize 200 }),
            (Invoke-Read 'traffic' { Get-MessageTraceV2 -StartDate $end.AddDays(-$days) -EndDate $end -ResultSize 5000 | Select-Object SenderAddress, RecipientAddress, @{n = 'Status'; e = { [string]$_.Status } }, FromIP, ToIP })
        )
    } elseif ($Mode -eq 'threat') {
        # Organization > Threat policies. Reads only (Get-, Search-, Select-, Where-). Every object comes back with every
        # property (ConvertTo-Ex360Flat), so a flyout can show what the Defender portal shows and what only PowerShell
        # has. The audit search names the change cmdlets as text built from parts, so it only searches for them.
        $area = [string]$request.area
        $utc = { param($d) if ($null -eq $d -or "$d" -eq '') { '' } else { try { $t = [datetime]$d; if ($t.Kind -eq [DateTimeKind]::Local) { $t = $t.ToUniversalTime() }; $t.ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { [string]$d } } }
        $flat = { param($o) $f = ConvertTo-Ex360Flat $o; foreach ($n in 'WhenChanged', 'WhenCreated', 'LastModifiedDateTime', 'ExpirationDate', 'LastUsedDate', 'CreatedDateTime', 'LastChecked', 'RotateOnDate', 'KeyCreationTime') { if ($f.PSObject.Properties[$n]) { $f.$n = & $utc $o.$n } }; $f }
        $all = { param($cmd) @(& $cmd | ForEach-Object { & $flat $_ }) }
        $end = [DateTime]::UtcNow
        $audit = { param([string[]]$nouns, [string[]]$extra) $changeCmdlets = @(foreach ($verb in 'New', 'Set', 'Remove') { foreach ($noun in $nouns) { "$verb-$noun" } }) + @($extra | Where-Object { $_ }); Search-Ex360AdminChanges -Operations $changeCmdlets -Days 90 -ResultSize 500 }
        $tabl = { param($type) & $all { Get-TenantAllowBlockListItems -ListType $type } }
        if ($area -eq 'antiphish') {
            $out.commands = @(
                (Invoke-Read 'policies' { & $all { Get-AntiPhishPolicy } }),
                (Invoke-Read 'rules' { & $all { Get-AntiPhishRule } }),
                (Invoke-Read 'presetEop' { & $all { Get-EOPProtectionPolicyRule } }),
                (Invoke-Read 'presetAtp' { & $all { Get-ATPProtectionPolicyRule } }),
                (Invoke-Read 'audit' { & $audit 'AntiPhishPolicy', 'AntiPhishRule' })
            )
        } elseif ($area -eq 'antispam') {
            $out.commands = @(
                (Invoke-Read 'policies' { & $all { Get-HostedContentFilterPolicy } }),
                (Invoke-Read 'rules' { & $all { Get-HostedContentFilterRule } }),
                (Invoke-Read 'connection' { & $all { Get-HostedConnectionFilterPolicy } }),
                (Invoke-Read 'outPolicies' { & $all { Get-HostedOutboundSpamFilterPolicy } }),
                (Invoke-Read 'outRules' { & $all { Get-HostedOutboundSpamFilterRule } }),
                (Invoke-Read 'presetEop' { & $all { Get-EOPProtectionPolicyRule } }),
                (Invoke-Read 'audit' { & $audit 'HostedContentFilterPolicy', 'HostedContentFilterRule', 'HostedConnectionFilterPolicy', 'HostedOutboundSpamFilterPolicy', 'HostedOutboundSpamFilterRule' })
            )
        } elseif ($area -eq 'antimalware') {
            $out.commands = @(
                (Invoke-Read 'policies' { & $all { Get-MalwareFilterPolicy } }),
                (Invoke-Read 'rules' { & $all { Get-MalwareFilterRule } }),
                (Invoke-Read 'presetEop' { & $all { Get-EOPProtectionPolicyRule } }),
                (Invoke-Read 'audit' { & $audit 'MalwareFilterPolicy', 'MalwareFilterRule' })
            )
        } elseif ($area -eq 'safeattach') {
            $out.commands = @(
                (Invoke-Read 'policies' { & $all { Get-SafeAttachmentPolicy } }),
                (Invoke-Read 'rules' { & $all { Get-SafeAttachmentRule } }),
                (Invoke-Read 'presetAtp' { & $all { Get-ATPProtectionPolicyRule } }),
                (Invoke-Read 'global' { & $all { Get-AtpPolicyForO365 } }),
                (Invoke-Read 'audit' { & $audit 'SafeAttachmentPolicy', 'SafeAttachmentRule', 'AtpPolicyForO365' })
            )
        } elseif ($area -eq 'safelinks') {
            $out.commands = @(
                (Invoke-Read 'policies' { & $all { Get-SafeLinksPolicy } }),
                (Invoke-Read 'rules' { & $all { Get-SafeLinksRule } }),
                (Invoke-Read 'presetAtp' { & $all { Get-ATPProtectionPolicyRule } }),
                (Invoke-Read 'audit' { & $audit 'SafeLinksPolicy', 'SafeLinksRule' })
            )
        } elseif ($area -eq 'tabl') {
            $out.commands = @(
                (Invoke-Read 'senders' { & $tabl 'Sender' }),
                (Invoke-Read 'urls' { & $tabl 'Url' }),
                (Invoke-Read 'files' { & $tabl 'FileHash' }),
                (Invoke-Read 'ips' { & $tabl 'IP' }),
                (Invoke-Read 'spoof' { & $all { Get-TenantAllowBlockListSpoofItems } }),
                (Invoke-Read 'audit' { & $audit 'TenantAllowBlockListItems', 'TenantAllowBlockListSpoofItems' })
            )
        } elseif ($area -eq 'emailauth') {
            $out.commands = @(
                (Invoke-Read 'dkim' { & $all { Get-DkimSigningConfig } }),
                (Invoke-Read 'arc' { & $all { Get-ArcConfig } }),
                (Invoke-Read 'accepted' { Get-AcceptedDomain | Select-Object Name, DomainName, @{n = 'DomainType'; e = { [string]$_.DomainType } }, Default, InitialDomain }),
                (Invoke-Read 'audit' { & $audit @('DkimSigningConfig', 'ArcConfig') @(('Rotate', 'DkimSigningConfig') -join '-') })
            )
        } elseif ($area -eq 'advdelivery') {
            $out.commands = @(
                (Invoke-Read 'secOpsPolicy' { & $all { Get-SecOpsOverridePolicy } }),
                (Invoke-Read 'secOpsRule' { & $all { Get-ExoSecOpsOverrideRule } }),
                (Invoke-Read 'secOpsNames' { foreach ($a in @((Get-SecOpsOverridePolicy).SentTo)) { if ($a) { Get-Recipient -Identity ([string]$a) -ErrorAction SilentlyContinue | Select-Object DisplayName, @{n = 'PrimarySmtpAddress'; e = { [string]$_.PrimarySmtpAddress } } } } }),
                (Invoke-Read 'phishPolicy' { & $all { Get-PhishSimOverridePolicy } }),
                (Invoke-Read 'phishRule' { & $all { Get-ExoPhishSimOverrideRule } }),
                (Invoke-Read 'phishUrls' { & $all { Get-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery } }),
                (Invoke-Read 'audit' { & $audit 'SecOpsOverridePolicy', 'ExoSecOpsOverrideRule', 'PhishSimOverridePolicy', 'ExoPhishSimOverrideRule' })
            )
        } elseif ($area -eq 'enhanced') {
            $out.commands = @(
                (Invoke-Read 'inbound' { & $all { Get-InboundConnector } }),
                (Invoke-Read 'audit' { & $audit 'InboundConnector' })
            )
        } elseif ($area -eq 'sender') {
            # Troubleshoot > Sender check: how this tenant judges one sender's mail. Reads only, no audit search.
            $out.commands = @(
                (Invoke-Read 'antiphish' { & $all { Get-AntiPhishPolicy } }),
                (Invoke-Read 'antispam' { $s = { param($v) @($v | ForEach-Object { [string]$_ }) }; Get-HostedContentFilterPolicy | Select-Object Name, IsDefault, @{n = 'AllowedSenderDomains'; e = { & $s $_.AllowedSenderDomains } }, @{n = 'AllowedSenders'; e = { & $s $_.AllowedSenders } }, @{n = 'BlockedSenderDomains'; e = { & $s $_.BlockedSenderDomains } }, @{n = 'BlockedSenders'; e = { & $s $_.BlockedSenders } } }),
                (Invoke-Read 'connection' { $s = { param($v) @($v | ForEach-Object { [string]$_ }) }; Get-HostedConnectionFilterPolicy | Select-Object Name, IsDefault, @{n = 'IPAllowList'; e = { & $s $_.IPAllowList } }, @{n = 'IPBlockList'; e = { & $s $_.IPBlockList } }, EnableSafeList }),
                (Invoke-Read 'tablSenders' { & $tabl 'Sender' }),
                (Invoke-Read 'tablIps' { & $tabl 'IP' }),
                (Invoke-Read 'tablSpoof' { & $all { Get-TenantAllowBlockListSpoofItems } }),
                (Invoke-Read 'inbound' { & $all { Get-InboundConnector } }),
                (Invoke-Read 'outbound' { & $all { Get-OutboundConnector } }),
                (Invoke-Read 'accepted' { Get-AcceptedDomain | Select-Object Name, DomainName, @{n = 'DomainType'; e = { [string]$_.DomainType } }, Default, InitialDomain }),
                (Invoke-Read 'arc' { & $all { Get-ArcConfig } }),
                (Invoke-Read 'dkim' { Get-DkimSigningConfig | Select-Object Name, Domain, Enabled, Status, Selector1KeySize, Selector2KeySize }),
                (Invoke-Read 'remote' { Get-RemoteDomain | Select-Object Name, DomainName, AutoForwardEnabled, AutoReplyEnabled, TNEFEnabled })
            )
        } elseif ($area -eq 'quarantine') {
            $out.commands = @(
                (Invoke-Read 'policies' { & $all { Get-QuarantinePolicy } }),
                (Invoke-Read 'global' { & $all { Get-QuarantinePolicy -QuarantinePolicyType GlobalQuarantinePolicy } }),
                (Invoke-Read 'spamTags' { Get-HostedContentFilterPolicy | Select-Object Name, *QuarantineTag }),
                (Invoke-Read 'phishTags' { Get-AntiPhishPolicy | Select-Object Name, *QuarantineTag }),
                (Invoke-Read 'malwareTags' { Get-MalwareFilterPolicy | Select-Object Name, QuarantineTag }),
                (Invoke-Read 'safeAttachTags' { Get-SafeAttachmentPolicy | Select-Object Name, QuarantineTag }),
                (Invoke-Read 'audit' { & $audit 'QuarantinePolicy' })
            )
        } else {
            throw "Unknown threat policies area '$area'."
        }
    } elseif ($Mode -eq 'adminaudit') {
        $start = (Get-Date).AddDays(-7)
        $end = Get-Date
        $out.commands = @(
            (Invoke-Read 'config' { Get-AdminAuditLogConfig }),
            (Invoke-Read 'changes' { Search-Ex360AdminChanges -Days 7 -ResultSize 50 })
        )
    } elseif ($Mode -eq 'recipientextra') {
        # Single recipient: Mobile devices, Calendar and folder permissions, Admin changes. Reads only.
        $id = [string]$request.identity
        if (-not $id) { throw 'A recipient identity is required.' }
        $what = [string]$request.what
        $str = { param($v) @($v | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
        if ($what -eq 'devices') {
            $out.commands = @(
                (Invoke-Read 'devices' { Get-MobileDevice -Mailbox $id | Select-Object FriendlyName, DeviceId, DeviceModel, DeviceOS, DeviceType, ClientType, @{n = 'DeviceAccessState'; e = { [string]$_.DeviceAccessState } }, @{n = 'DeviceAccessStateReason'; e = { [string]$_.DeviceAccessStateReason } }, @{n = 'FirstSyncTime'; e = { if ($_.FirstSyncTime) { ([datetime]$_.FirstSyncTime).ToUniversalTime().ToString('o') } else { '' } } }, @{n = 'WhenChanged'; e = { if ($_.WhenChanged) { ([datetime]$_.WhenChanged).ToUniversalTime().ToString('o') } else { '' } } } })
            )
        } elseif ($what -eq 'lockout' -or $what -eq 'lockoutOrg') {
            # Lockouts and quarantine. 'lockout': everything Exchange Online can say about this recipient being blocked
            # from mail. 'lockoutOrg': the organization-wide lists an admin is responsible for, as a second run so the
            # first stays fast. Reads only: every command is a Get- cmdlet.
            $utc = { param($v) if ($null -eq $v -or "$v" -eq '') { '' } else { try { $t = [datetime]$v; if ($t.Kind -eq [DateTimeKind]::Local) { $t = $t.ToUniversalTime() }; $t.ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { [string]$v } } }
            $pick = { param($o, [string[]]$names) foreach ($n in $names) { $p = $o.PSObject.Properties[$n]; if ($p -and $null -ne $p.Value -and "$($p.Value)" -ne '') { if ($p.Value -is [bool] -or $p.Value -is [int] -or $p.Value -is [long]) { return $p.Value }; if ($p.Value -is [System.Collections.IEnumerable] -and $p.Value -isnot [string]) { return @(& $str $p.Value) }; return [string]$p.Value } }; $null }
            $dev = { param($d) [pscustomobject]@{ FriendlyName = [string]$d.FriendlyName; DeviceId = [string]$d.DeviceId; DeviceModel = [string]$d.DeviceModel; DeviceOS = [string]$d.DeviceOS; DeviceType = [string]$d.DeviceType; DeviceUserAgent = [string]$d.DeviceUserAgent; ClientType = [string]$d.ClientType; DeviceAccessState = [string]$d.DeviceAccessState; DeviceAccessStateReason = [string]$d.DeviceAccessStateReason; DeviceAccessControlRule = [string]$d.DeviceAccessControlRule; UserDisplayName = [string]$d.UserDisplayName; FirstSyncTime = (& $utc $d.FirstSyncTime); WhenChanged = (& $utc $d.WhenChanged) } }
            # Learn documents only the Reason property of Get-BlockedSenderAddress, so the other names are read with fallbacks.
            $blocked = { param($b) [pscustomobject]@{ SenderAddress = [string](& $pick $b 'SenderAddress', 'Sender', 'Identity'); Reason = [string]$b.Reason; CreatedDatetime = (& $utc (& $pick $b 'CreatedDatetime', 'CreatedDateTime', 'WhenCreated')) } }
            if ($what -eq 'lockoutOrg') {
                # At most 201 rows each, so the page can say "more than 200". Get-MobileDevice filters on the server.
                $out.commands = @(
                    (Invoke-Read 'orgRestricted' { @(Get-BlockedSenderAddress -ErrorAction Stop) | Select-Object -First 201 | ForEach-Object { & $blocked $_ } }),
                    (Invoke-Read 'orgDevices' { Get-MobileDevice -ResultSize 201 -Filter "DeviceAccessState -eq 'Quarantined' -or DeviceAccessState -eq 'Blocked'" -ErrorAction Stop | ForEach-Object { & $dev $_ } })
                )
            } else {
                $upn = if ($request.upn) { [string]$request.upn } else { try { [string](Get-User -Identity $id -ErrorAction Stop).UserPrincipalName } catch { $id } }
                if (-not $upn) { $upn = $id }
                $script:rtype = ''
                $script:primary = ''
                $commands = [System.Collections.Generic.List[object]]::new()
                $commands.Add((Invoke-Read 'recipient' { $r = Get-Recipient -Identity $id -ErrorAction Stop; $script:rtype = [string]$r.RecipientTypeDetails; $script:primary = [string]$r.PrimarySmtpAddress; [pscustomobject]@{ RecipientTypeDetails = $script:rtype; PrimarySmtpAddress = $script:primary } }))
                # Mail users and guests have no mailbox here, so the mailbox cmdlets would only fail. When the recipient
                # read itself failed, try them anyway.
                # Learn (the restricted entities and blocked sender pages): a mailbox in this organization is listed by its UPN, a sender outside
                # it by its SMTP address. Ex360 checks the UPN, the primary address and the identity it was given.
                $senders = @($upn, $script:primary, $id) | Where-Object { $_ -and "$_" -match '@' } | ForEach-Object { ([string]$_).ToLowerInvariant() } | Select-Object -Unique
                $hasMailbox = -not $script:rtype -or $script:rtype -match '^(User|Shared|Room|Equipment|Scheduling|Linked)Mailbox$'
                if (-not $hasMailbox -and $script:rtype -eq 'MailUser') {
                    # A mail user sends through this organization too, so it can land on the restricted list.
                    $commands.Add((Invoke-Read 'restricted' { foreach ($s in $senders) { try { @(Get-BlockedSenderAddress -SenderAddress $s -ErrorAction Stop) | ForEach-Object { & $blocked $_ } } catch { if ("$_" -notmatch "couldn't be found|could not be found|wasn't found|was not found") { throw } } } }))
                }
                if ($hasMailbox) {
                    # -RetrieveEwsOperationAccessPolicy adds EwsAllowedAppIDs (one comma-separated string of app IDs), which
                    # plain Get-OrganizationConfig leaves out. EwsAllowList and EwsBlockList are user agent strings.
                    $commands.Add((Invoke-Read 'orgConfig' { $idsRead = $true; $o = try { Get-OrganizationConfig -RetrieveEwsOperationAccessPolicy -ErrorAction Stop } catch { $idsRead = $false; Get-OrganizationConfig -ErrorAction Stop }; [pscustomobject]@{ EwsAllowedAppIDsRead = $idsRead; EwsEnabled = (& $pick $o 'EwsEnabled'); EwsApplicationAccessPolicy = (& $pick $o 'EwsApplicationAccessPolicy'); EwsAllowList = @(& $pick $o 'EwsAllowList' | Where-Object { $_ }); EwsBlockList = @(& $pick $o 'EwsBlockList' | Where-Object { $_ }); EwsAllowedAppIDs = @(([string](& $pick $o 'EwsAllowedAppIDs')) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }); AutoExpandingArchiveEnabled = (& $pick $o 'AutoExpandingArchiveEnabled') } }))
                    # An address that is not restricted is not an error; anything else (a missing role) is.
                    $commands.Add((Invoke-Read 'restricted' { foreach ($s in $senders) { try { @(Get-BlockedSenderAddress -SenderAddress $s -ErrorAction Stop) | ForEach-Object { & $blocked $_ } } catch { if ("$_" -notmatch "couldn't be found|could not be found|wasn't found|was not found") { throw } } } }))
                    $commands.Add((Invoke-Read 'cas' { Get-CASMailbox -Identity $id -ErrorAction Stop | Select-Object OWAEnabled, MAPIEnabled, OneWinNativeOutlookEnabled, MacOutlookEnabled, ActiveSyncEnabled, OutlookMobileEnabled, EwsEnabled, @{n = 'EwsApplicationAccessPolicy'; e = { [string]$_.EwsApplicationAccessPolicy } }, @{n = 'EwsAllowList'; e = { & $str $_.EwsAllowList } }, @{n = 'EwsBlockList'; e = { & $str $_.EwsBlockList } }, PopEnabled, ImapEnabled, SmtpClientAuthenticationDisabled, @{n = 'ActiveSyncAllowedDeviceIDs'; e = { & $str $_.ActiveSyncAllowedDeviceIDs } }, @{n = 'ActiveSyncBlockedDeviceIDs'; e = { & $str $_.ActiveSyncBlockedDeviceIDs } }, @{n = 'ActiveSyncMailboxPolicy'; e = { [string]$_.ActiveSyncMailboxPolicy } }, @{n = 'OwaMailboxPolicy'; e = { [string]$_.OwaMailboxPolicy } } }))
                    # The Outlook on the web policy can turn the new Outlook for Windows off for everyone it applies to.
                    $commands.Add((Invoke-Read 'owaPolicy' { $name = [string](Get-CASMailbox -Identity $id -ErrorAction Stop).OwaMailboxPolicy; $p = if ($name) { Get-OwaMailboxPolicy -Identity $name -ErrorAction Stop } else { @(Get-OwaMailboxPolicy -ErrorAction Stop | Where-Object { $_.IsDefault }) | Select-Object -First 1 }; if ($p) { [pscustomobject]@{ Name = [string]$p.Name; OneWinNativeOutlookEnabled = (& $pick $p 'OneWinNativeOutlookEnabled') } } }))
                    $commands.Add((Invoke-Read 'transport' { $t = Get-TransportConfig -ErrorAction Stop; [pscustomobject]@{ SmtpClientAuthenticationDisabled = (& $pick $t 'SmtpClientAuthenticationDisabled') } }))
                    $commands.Add((Invoke-Read 'quota' {
                        $m = Get-Mailbox -Identity $id -ErrorAction Stop
                        $st = Get-MailboxStatistics -Identity $id -ErrorAction Stop
                        # Learn: ArchiveStatus can read None for an active archive; ArchiveGuid and ArchiveDatabase are reliable.
                        $hasArchive = ([string]$m.ArchiveStatus -eq 'Active') -or ([string]$m.ArchiveDatabase -ne '') -or (([string]$m.ArchiveGuid -ne '') -and ([string]$m.ArchiveGuid -ne '00000000-0000-0000-0000-000000000000'))
                        $row = [ordered]@{ TotalItemSize = [string]$st.TotalItemSize; TotalDeletedItemSize = [string]$st.TotalDeletedItemSize; ProhibitSendQuota = [string]$m.ProhibitSendQuota; ProhibitSendReceiveQuota = [string]$m.ProhibitSendReceiveQuota; RecoverableItemsQuota = [string]$m.RecoverableItemsQuota; ArchiveStatus = [string]$m.ArchiveStatus; HasArchive = [bool]$hasArchive; ArchiveQuota = [string]$m.ArchiveQuota; AutoExpandingArchiveEnabled = [bool]$m.AutoExpandingArchiveEnabled; ArchiveSize = '' }
                        if ($hasArchive) { try { $row.ArchiveSize = [string](Get-MailboxStatistics -Identity $id -Archive -ErrorAction Stop).TotalItemSize } catch { } }
                        [pscustomobject]$row
                    }))
                    $commands.Add((Invoke-Read 'devices' { Get-MobileDevice -Mailbox $id -ErrorAction Stop | ForEach-Object { & $dev $_ } }))
                    $commands.Add((Invoke-Read 'stats' { Get-MobileDeviceStatistics -Mailbox $id -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ DeviceId = [string]$_.DeviceId; DeviceFriendlyName = [string]$_.DeviceFriendlyName; DeviceModel = [string]$_.DeviceModel; Status = [string]$_.Status; LastSuccessSync = (& $utc $_.LastSuccessSync); LastSyncAttemptTime = (& $utc $_.LastSyncAttemptTime); DeviceWipeRequestTime = (& $utc $_.DeviceWipeRequestTime); DeviceWipeSentTime = (& $utc $_.DeviceWipeSentTime); DeviceWipeAckTime = (& $utc $_.DeviceWipeAckTime); AccountOnlyDeviceWipeRequestTime = (& $utc $_.AccountOnlyDeviceWipeRequestTime); AccountOnlyDeviceWipeSentTime = (& $utc $_.AccountOnlyDeviceWipeSentTime); AccountOnlyDeviceWipeAckTime = (& $utc $_.AccountOnlyDeviceWipeAckTime) } } }))
                    $commands.Add((Invoke-Read 'abq' { Get-ActiveSyncOrganizationSettings -ErrorAction Stop | Select-Object @{n = 'DefaultAccessLevel'; e = { [string]$_.DefaultAccessLevel } }, @{n = 'AdminMailRecipients'; e = { & $str $_.AdminMailRecipients } } }))
                    $commands.Add((Invoke-Read 'rules' { Get-ActiveSyncDeviceAccessRule -ErrorAction Stop | Select-Object Name, @{n = 'Characteristic'; e = { [string]$_.Characteristic } }, QueryString, @{n = 'AccessLevel'; e = { [string]$_.AccessLevel } } }))
                    # When the recipient read failed there is no primary address, so trace the identity Ex360 was given.
                    $traceFrom = if ($script:primary) { $script:primary } elseif ($id -match '@') { $id } else { '' }
                    if ($traceFrom) {
                        $commands.Add((Invoke-Read 'failedOut' { Get-MessageTraceV2 -SenderAddress $traceFrom -Status Failed -StartDate (Get-Date).AddDays(-2) -EndDate (Get-Date) -ResultSize 50 -ErrorAction Stop | Select-Object @{n = 'Received'; e = { & $utc $_.Received } }, RecipientAddress, Subject, Status }))
                    }
                }
                $out.commands = @($commands)
            }
        } elseif ($what -eq 'folders') {
            # The mailbox's own folders (not Recoverable Items or sync folders), at most 60, then each folder's permissions.
            $out.commands = @(
                (Invoke-Read 'folders' {
                    $types = 'Root', 'Calendar', 'Inbox', 'Contacts', 'SentItems', 'Drafts', 'DeletedItems', 'Tasks', 'Notes', 'JunkEmail', 'Archive', 'User Created'
                    $folders = @(Get-MailboxFolderStatistics -Identity $id -FolderScope All | Where-Object { $_.FolderType -in $types -and $_.FolderPath -notmatch '^/(Recoverable Items|Sync Issues|Conversation History|Yammer Root|ExternalContacts|PersonMetadata|Files|Social Activity Notifications|Calendar Logging)' } | Select-Object -First 60)
                    foreach ($f in $folders) {
                        $path = ([string]$f.FolderPath).Replace([string][char]0xF8FF, '/')
                        $top = $path -eq '/Top of Information Store' -or $path -eq '/'
                        $target = if ($top) { "${id}:\" } else { "${id}:" + $path.Replace('/', '\') }
                        $label = if ($top) { 'Top of Information Store' } else { $path.TrimStart('/').Replace('/', '\') }
                        try {
                            Get-MailboxFolderPermission -Identity $target -ErrorAction Stop | Select-Object @{n = 'Folder'; e = { $label } }, @{n = 'FolderType'; e = { [string]$f.FolderType } }, @{n = 'User'; e = { [string]$_.User } }, @{n = 'AccessRights'; e = { & $str $_.AccessRights } }, @{n = 'SharingPermissionFlags'; e = { & $str $_.SharingPermissionFlags } }
                        } catch { }
                    }
                })
            )
        } elseif ($what -eq 'audit') {
            $start = (Get-Date).AddDays(-90)
            $end = Get-Date
            $out.commands = @(
                (Invoke-Read 'changes' { Search-Ex360AdminChanges -ObjectIds $id -Days 90 -ResultSize 250 -ParameterList })
            )
        } else { throw 'Unknown read.' }
    } elseif ($Mode -eq 'ipps') {
        $start = if ($request.start) { Get-Date $request.start } else { (Get-Date).AddDays(-2) }
        $end = if ($request.end) { Get-Date $request.end } else { Get-Date }
        $userIds = [string]$request.user
        $operations = [string]$request.operation
        $loc = { param($v) @($v | ForEach-Object { if ($_ -is [string]) { $_ } else { $_.Name; $_.DisplayName; $_.ImmutableIdentity; "$_" } } | Where-Object { $_ } | ForEach-Object { [string]$_ } | Select-Object -Unique) }
        $out.commands = @(
            (Invoke-Read 'dlpPolicies' { Get-DlpCompliancePolicy | Select-Object Name, Mode, Enabled, Workload, Priority, DistributionStatus, WhenChanged, @{n = 'ExchangeLocation'; e = { & $loc $_.ExchangeLocation } }, @{n = 'ExchangeLocationException'; e = { & $loc $_.ExchangeLocationException } }, @{n = 'ExchangeSenderMemberOf'; e = { & $loc $_.ExchangeSenderMemberOf } }, @{n = 'ExchangeSenderMemberOfException'; e = { & $loc $_.ExchangeSenderMemberOfException } } }),
            (Invoke-Read 'dlpRules' { Get-DlpComplianceRule | Select-Object Name, ParentPolicyName, Mode, Disabled, Priority, BlockAccess, BlockAccessScope, @{n = 'NotifyUser'; e = { & $loc $_.NotifyUser } }, GenerateIncidentReport, GenerateAlert, ReportSeverityLevel, AccessScope, @{n = 'SensitiveTypes'; e = { @($_.ContentContainsSensitiveInformation | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { $_['name'] } else { "$_" } }) } }, @{n = 'SensitiveTypeDetails'; e = { @($_.ContentContainsSensitiveInformation | Where-Object { $_ -is [System.Collections.IDictionary] } | ForEach-Object { [pscustomobject]@{ name = [string]$_['name']; minCount = [string]$_['mincount']; confidenceLevel = [string]$_['confidencelevel']; minConfidence = [string]$_['minconfidence'] } }) } }, @{n = 'AdvancedRule'; e = { $t = [string]$_.AdvancedRule; if ($t.Length -gt 4000) { $t.Substring(0, 4000) } else { $t } } } }),
            (Invoke-Read 'retentionPolicies' { Get-RetentionCompliancePolicy | Select-Object Name, Guid, Enabled, Mode, Workload, DistributionStatus, CreatedBy, WhenChanged, @{n = 'ExchangeLocation'; e = { & $loc $_.ExchangeLocation } }, @{n = 'ExchangeLocationException'; e = { & $loc $_.ExchangeLocationException } } }),
            (Invoke-Read 'retentionRules' { Get-RetentionComplianceRule | Select-Object Name, Policy, RetentionDuration, RetentionDurationDisplayHint, RetentionComplianceAction }),
            (Invoke-Read 'labels' { Get-Label | Select-Object Name, DisplayName, Priority, @{n = 'ContentType'; e = { [string]$_.ContentType } }, Disabled, ParentId, CreatedBy, WhenChanged }),
            (Invoke-Read 'labelPolicies' { Get-LabelPolicy | Select-Object Name, Enabled, Mode, DistributionStatus, Priority, CreatedBy, WhenChanged, @{n = 'Labels'; e = { & $loc $_.Labels } }, @{n = 'ExchangeLocation'; e = { & $loc $_.ExchangeLocation } } }),
            (Invoke-Read 'cases' { Get-ComplianceCase | Select-Object Name, Identity, Status, CaseType, CreatedDateTime }),
            (Invoke-Read 'holds' { Get-CaseHoldPolicy | Select-Object Name, CaseId, Enabled, DistributionStatus, @{n = 'ExchangeLocation'; e = { & $loc $_.ExchangeLocation } } }),
            (Invoke-Read 'purviewRoles' {
                # MemberTypes splits Users from Security groups. It stays $null when Get-RoleGroupMember fails, so the page shows "Not read", never 0.
                Get-RoleGroup | ForEach-Object {
                    $g = $_
                    $types = @()
                    if (@($g.Members).Count -gt 0) { try { $types = @(Get-RoleGroupMember -Identity ([string]$g.Identity) -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; DisplayName = [string]$_.DisplayName; PrimarySmtpAddress = [string]$_.PrimarySmtpAddress; RecipientType = [string]$_.RecipientType; RecipientTypeDetails = [string]$_.RecipientTypeDetails } }) } catch { $types = $null } }
                    [pscustomobject]@{ Name = $g.Name; DisplayName = $g.DisplayName; Description = $g.Description; Roles = & $loc $g.Roles; Members = & $loc $g.Members; MemberTypes = $types }
                }
            }),
            (Invoke-Read 'audit' {
                $p = @{ StartDate = $start; EndDate = $end; ResultSize = 50 }
                if ($userIds) { $p.UserIds = $userIds }
                if ($operations) { $p.Operations = $operations }
                Search-UnifiedAuditLog @p | Select-Object CreationDate, UserIds, Operations, RecordType, @{n = 'AuditData'; e = { $t = [string]$_.AuditData; if ($t.Length -gt 1500) { $t.Substring(0, 1500) } else { $t } } }
            })
        )
    } elseif ($Mode -eq 'ops') {
        # Read-only operations views: Legacy Protocol Retirement, DKIM keys, Defender operations, migration users,
        # the cloud side of hybrid, and historical searches. Every read is a Get-. Properties that differ between
        # module versions are taken with $pick, so a missing property reads as empty instead of failing the read.
        $area = [string]$request.area
        $str = { param($v) @($v | Where-Object { $_ } | ForEach-Object { [string]$_ } | Select-Object -Unique) }
        $pick = { param($o, [string[]]$names) foreach ($n in $names) { $p = $o.PSObject.Properties[$n]; if ($p -and $null -ne $p.Value -and "$($p.Value)" -ne '') { if ($p.Value -is [bool] -or $p.Value -is [int] -or $p.Value -is [long]) { return $p.Value }; if ($p.Value -is [System.Collections.IEnumerable] -and $p.Value -isnot [string]) { return @(& $str $p.Value) }; return [string]$p.Value } }; $null }
        $utc = { param($d) if ($null -eq $d -or "$d" -eq '') { '' } else { try { $t = [datetime]$d; if ($t.Kind -eq [DateTimeKind]::Local) { $t = $t.ToUniversalTime() }; $t.ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { [string]$d } } }
        if ($area -eq 'legacy') {
            $out.commands = @(
                (Invoke-Read 'org' {
                    # -RetrieveEwsOperationAccessPolicy adds the EWS allow list (EwsAllowedAppIDs) to the output.
                    $o = try { Get-OrganizationConfig -RetrieveEwsOperationAccessPolicy -ErrorAction Stop } catch { Get-OrganizationConfig }
                    [pscustomobject]@{ EwsEnabled = (& $pick $o 'EwsEnabled'); EwsApplicationAccessPolicy = (& $pick $o 'EwsApplicationAccessPolicy'); EwsAllowedAppIDs = @(& $pick $o 'EwsAllowedAppIDs', 'EwsAllowList'); EwsBlockList = @(& $pick $o 'EwsBlockList'); RejectDirectSend = (& $pick $o 'RejectDirectSend'); OAuth2ClientProfileEnabled = (& $pick $o 'OAuth2ClientProfileEnabled'); DefaultAuthenticationPolicy = (& $pick $o 'DefaultAuthenticationPolicy') }
                }),
                (Invoke-Read 'transport' { $t = Get-TransportConfig; [pscustomobject]@{ SmtpClientAuthenticationDisabled = (& $pick $t 'SmtpClientAuthenticationDisabled'); AllowLegacyTLSClients = (& $pick $t 'AllowLegacyTLSClients') } }),
                (Invoke-Read 'auth' { Get-AuthenticationPolicy | Select-Object Name, AllowBasicAuthSmtp, AllowBasicAuthPop, AllowBasicAuthImap, AllowBasicAuthWebServices }),
                (Invoke-Read 'mailboxes' { Get-CASMailbox -ResultSize 2000 | Where-Object { $_.SmtpClientAuthenticationDisabled -eq $false -or $_.EwsEnabled -eq $false -or $_.PopEnabled -or $_.ImapEnabled } | Select-Object -First 500 Name, PrimarySmtpAddress, SmtpClientAuthenticationDisabled, EwsEnabled, PopEnabled, ImapEnabled }),
                (Invoke-Read 'relay' { Get-InboundConnector | Where-Object { [string]$_.ConnectorType -eq 'OnPremises' } | Select-Object Name, Enabled, RequireTls, RestrictDomainsToIPAddresses, TlsSenderCertificateName, @{n = 'SenderIPAddresses'; e = { & $str $_.SenderIPAddresses } } })
            )
        } elseif ($area -eq 'dkim') {
            $out.commands = @(
                (Invoke-Read 'dkim' { Get-DkimSigningConfig | ForEach-Object { [pscustomobject]@{ Domain = [string]$_.Domain; Enabled = $_.Enabled; Status = [string]$_.Status; Selector1KeySize = (& $pick $_ 'Selector1KeySize'); Selector2KeySize = (& $pick $_ 'Selector2KeySize'); SelectorBeforeRotateOnDate = (& $pick $_ 'SelectorBeforeRotateOnDate'); SelectorAfterRotateOnDate = (& $pick $_ 'SelectorAfterRotateOnDate'); RotateOnDate = (& $utc (& $pick $_ 'RotateOnDate')); KeyCreationTime = (& $utc (& $pick $_ 'KeyCreationTime')); LastChecked = (& $utc (& $pick $_ 'LastChecked')) } } })
            )
        } elseif ($area -eq 'defender') {
            $tabl = { param($type) Get-TenantAllowBlockListItems -ListType $type | ForEach-Object { [pscustomobject]@{ ListType = $type; Value = [string]$_.Value; Action = [string]$_.Action; ExpirationDate = (& $utc $_.ExpirationDate); Notes = [string]$_.Notes; LastModifiedDateTime = (& $utc $_.LastModifiedDateTime); ModifiedBy = [string]$_.ModifiedBy; LastUsedDate = (& $utc (& $pick $_ 'LastUsedDate')); SubmissionID = (& $pick $_ 'SubmissionID') } } }
            $out.commands = @(
                (Invoke-Read 'senders' { & $tabl 'Sender' }),
                (Invoke-Read 'urls' { & $tabl 'Url' }),
                (Invoke-Read 'files' { & $tabl 'FileHash' }),
                (Invoke-Read 'spoof' { Get-TenantAllowBlockListSpoofItems | Select-Object @{n = 'SpoofedUser'; e = { [string]$_.SpoofedUser } }, @{n = 'SendingInfrastructure'; e = { [string]$_.SendingInfrastructure } }, @{n = 'SpoofType'; e = { [string]$_.SpoofType } }, @{n = 'Action'; e = { [string]$_.Action } } }),
                (Invoke-Read 'submissionPolicy' { Get-ReportSubmissionPolicy | ForEach-Object { [pscustomobject]@{ EnableReportToMicrosoft = (& $pick $_ 'EnableReportToMicrosoft'); ReportJunkToCustomizedAddress = (& $pick $_ 'ReportJunkToCustomizedAddress'); ReportPhishToCustomizedAddress = (& $pick $_ 'ReportPhishToCustomizedAddress'); ReportNotJunkToCustomizedAddress = (& $pick $_ 'ReportNotJunkToCustomizedAddress'); ReportJunkAddresses = @(& $pick $_ 'ReportJunkAddresses'); ReportPhishAddresses = @(& $pick $_ 'ReportPhishAddresses'); EnableThirdPartyAddress = (& $pick $_ 'EnableThirdPartyAddress'); ThirdPartyReportAddresses = @(& $pick $_ 'ThirdPartyReportAddresses'); EnableUserEmailNotification = (& $pick $_ 'EnableUserEmailNotification'); EnableReportToMicrosoftWithoutUserConfirmation = (& $pick $_ 'PreSubmitMessageEnabled', 'DisableUserSubmissionOptions') } } }),
                (Invoke-Read 'submissionRule' { Get-ReportSubmissionRule | Select-Object Name, @{n = 'State'; e = { [string]$_.State } }, @{n = 'SentTo'; e = { & $str $_.SentTo } } }),
                (Invoke-Read 'restricted' { Get-BlockedSenderAddress | ForEach-Object { [pscustomobject]@{ SenderAddress = [string]$_.SenderAddress; Reason = (& $pick $_ 'Reason'); CreatedDatetime = (& $utc (& $pick $_ 'CreatedDatetime', 'CreatedDateTime')); ChangedDatetime = (& $utc (& $pick $_ 'ChangedDatetime', 'ChangedDateTime')) } } })
            )
        } elseif ($area -eq 'migration') {
            $out.commands = @(
                (Invoke-Read 'users' { Get-MigrationUser -ResultSize 200 | Get-MigrationUserStatistics | ForEach-Object { [pscustomobject]@{ Identity = [string]$_.Identity; BatchId = [string]$_.BatchId; Status = [string]$_.Status; StatusSummary = (& $pick $_ 'StatusSummary'); SyncedItemCount = (& $pick $_ 'SyncedItemCount'); SkippedItemCount = (& $pick $_ 'SkippedItemCount'); TotalItemsInSourceMailboxCount = (& $pick $_ 'TotalItemsInSourceMailboxCount'); BytesTransferred = (& $pick $_ 'BytesTransferred'); DataConsistencyScore = (& $pick $_ 'DataConsistencyScore'); LastSuccessfulSyncTimestamp = (& $utc (& $pick $_ 'LastSuccessfulSyncTimestamp')); Error = (& $pick $_ 'ErrorSummary', 'Error') } } }),
                (Invoke-Read 'moves' { Get-MoveRequest -ResultSize 50 | Get-MoveRequestStatistics | ForEach-Object { [pscustomobject]@{ DisplayName = [string]$_.DisplayName; StatusDetail = [string]$_.StatusDetail; PercentComplete = (& $pick $_ 'PercentComplete'); BadItemsEncountered = (& $pick $_ 'BadItemsEncountered'); LargeItemsEncountered = (& $pick $_ 'LargeItemsEncountered'); TotalMailboxSize = (& $pick $_ 'TotalMailboxSize'); BytesTransferred = (& $pick $_ 'BytesTransferred'); Message = (& $pick $_ 'Message') } } })
            )
        } elseif ($area -eq 'hybrid') {
            $out.commands = @(
                (Invoke-Read 'onPremOrg' { Get-OnPremisesOrganization | Select-Object Name, @{n = 'HybridDomains'; e = { & $str $_.HybridDomains } }, @{n = 'InboundConnector'; e = { [string]$_.InboundConnector } }, @{n = 'OutboundConnector'; e = { [string]$_.OutboundConnector } }, @{n = 'OrganizationRelationship'; e = { [string]$_.OrganizationRelationship } } }),
                (Invoke-Read 'orgRelationships' { Get-OrganizationRelationship | Select-Object Name, Enabled, @{n = 'DomainNames'; e = { & $str $_.DomainNames } }, FreeBusyAccessEnabled, @{n = 'FreeBusyAccessLevel'; e = { [string]$_.FreeBusyAccessLevel } }, @{n = 'TargetApplicationUri'; e = { [string]$_.TargetApplicationUri } }, @{n = 'TargetAutodiscoverEpr'; e = { [string]$_.TargetAutodiscoverEpr } }, MailboxMoveEnabled, @{n = 'MailboxMoveCapability'; e = { [string]$_.MailboxMoveCapability } } }),
                (Invoke-Read 'intraOrg' { Get-IntraOrganizationConnector | Select-Object Name, Enabled, @{n = 'TargetAddressDomains'; e = { & $str $_.TargetAddressDomains } }, @{n = 'DiscoveryEndpoint'; e = { [string]$_.DiscoveryEndpoint } } }),
                (Invoke-Read 'inbound' { Get-InboundConnector | Where-Object { [string]$_.ConnectorType -eq 'OnPremises' } | Select-Object Name, Enabled, RequireTls, TlsSenderCertificateName, @{n = 'SenderDomains'; e = { & $str $_.SenderDomains } } }),
                (Invoke-Read 'outbound' { Get-OutboundConnector | Where-Object { [string]$_.ConnectorType -eq 'OnPremises' } | Select-Object Name, Enabled, @{n = 'SmartHosts'; e = { & $str $_.SmartHosts } }, @{n = 'TlsSettings'; e = { [string]$_.TlsSettings } }, TlsDomain, RouteAllMessagesViaOnPremises, @{n = 'RecipientDomains'; e = { & $str $_.RecipientDomains } } }),
                (Invoke-Read 'routingDomains' { Get-AcceptedDomain | Where-Object { [string]$_.DomainName -like '*.mail.onmicrosoft.com' } | Select-Object Name, @{n = 'DomainName'; e = { [string]$_.DomainName } }, @{n = 'DomainType'; e = { [string]$_.DomainType } } }),
                (Invoke-Read 'endpoints' { Get-MigrationEndpoint | Select-Object @{n = 'Identity'; e = { [string]$_.Identity } }, @{n = 'EndpointType'; e = { [string]$_.EndpointType } }, @{n = 'RemoteServer'; e = { [string]$_.RemoteServer } } }),
                (Invoke-Read 'oauth' { $o = Get-OrganizationConfig; [pscustomobject]@{ OAuth2ClientProfileEnabled = (& $pick $o 'OAuth2ClientProfileEnabled') } })
            )
        } elseif ($area -eq 'history') {
            $out.commands = @(
                (Invoke-Read 'searches' { Get-HistoricalSearch | ForEach-Object { [pscustomobject]@{ JobId = [string]$_.JobId; ReportTitle = [string]$_.ReportTitle; ReportType = [string]$_.ReportType; Status = [string]$_.Status; SubmitDate = (& $utc $_.SubmitDate); StartDate = (& $utc $_.StartDate); EndDate = (& $utc $_.EndDate); Rows = (& $pick $_ 'Rows'); NotifyAddress = @(& $pick $_ 'NotifyAddress') } } })
            )
        } else { throw 'Unknown operations read.' }
    } elseif ($Mode -eq 'dlptypes') {
        # DLP backtest: every sensitive info type the tenant has, built-in and custom, for the rule editor.
        $out.commands = @(
            (Invoke-Read 'types' { Get-DlpSensitiveInformationType | Select-Object Name, @{n = 'Id'; e = { [string]$_.Id } }, Publisher })
        )
    } elseif ($Mode -eq 'dlpclassify') {
        # DLP backtest, Engine 1. The server read the messages through Graph and passes their text here. Each one
        # goes through Test-DataClassification, the classifier DLP uses, limited to the types the draft rules name.
        # Nothing is created or stored in the tenant. Output property names differ by module version, so pick them.
        $names = @($request.names | Where-Object { $_ } | ForEach-Object { [string]$_ })
        $first = { param($o, [string[]]$props) foreach ($n in $props) { $q = $o.PSObject.Properties[$n]; if ($q -and $null -ne $q.Value -and "$($q.Value)" -ne '') { return $q.Value } }; $null }
        $results = foreach ($m in @($request.messages)) {
            $text = [string]$m.text
            if (-not $text.Trim()) { [pscustomobject]@{ id = [string]$m.id; ok = $true; found = @() }; continue }
            try {
                $p = @{ TextToClassify = $text }
                if ($names.Count) { $p.ClassificationNames = $names }
                $r = Test-DataClassification @p
                $found = @($r.ClassificationResults | ForEach-Object {
                    [pscustomobject]@{
                        ClassificationName = [string](& $first $_ 'ClassificationName', 'SensitiveInformationTypeName', 'Name')
                        ClassificationId = [string](& $first $_ 'ClassificationId', 'SensitiveInformationTypeId', 'Id')
                        Count = [int](& $first $_ 'Count', 'MatchCount')
                        ConfidenceLevel = [int](& $first $_ 'ConfidenceLevel', 'Confidence')
                    }
                })
                [pscustomobject]@{ id = [string]$m.id; ok = $true; found = $found }
            } catch {
                [pscustomobject]@{ id = [string]$m.id; ok = $false; error = $_.Exception.Message }
            }
        }
        $out.commands = @([pscustomobject]@{ ok = $true; name = 'classify'; value = @($results) })
    } elseif ($Mode -eq 'alerts') {
        # Defender operations: alert policies from Security & Compliance PowerShell. Read only.
        $out.commands = @(
            (Invoke-Read 'alertPolicies' { Get-ProtectionAlert | Select-Object Name, @{n = 'Category'; e = { [string]$_.Category } }, @{n = 'Severity'; e = { [string]$_.Severity } }, Disabled, IsSystemRule, @{n = 'NotifyUser'; e = { @($_.NotifyUser | ForEach-Object { [string]$_ }) } }, @{n = 'AggregationType'; e = { [string]$_.AggregationType } }, @{n = 'ThreatType'; e = { [string]$_.ThreatType } } })
        )
    } elseif ($Mode -eq 'trace') {
        # Same call as the working command: Get-MessageTraceV2 -SenderAddress x -StartDate (Get-Date).AddDays(-2) -EndDate (Get-Date).
        # Dates are sent as UTC so the window does not depend on the container's time zone, and every
        # time stamp comes back as UTC with a Z so the page can show the time between events.
        # Get-MessageTraceV2 keeps 90 days but searches at most 10 days per call, so a longer range is read
        # as 10-day windows, newest first, and stops at 1,000 rows (Learn: 100 queries per 5 minutes per tenant).
        $days = [int]$request.days
        if ($days -lt 1 -or $days -gt 90) { $days = 2 }
        $end = [DateTime]::UtcNow
        $start = $end.AddDays(-$days)
        $out.window = [ordered]@{ start = $start.ToString('yyyy-MM-ddTHH:mm:ssZ'); end = $end.ToString('yyyy-MM-ddTHH:mm:ssZ'); days = $days }
        $utc = { param($d) if ($null -eq $d) { '' } else { $t = [datetime]$d; if ($t.Kind -eq [DateTimeKind]::Local) { $t = $t.ToUniversalTime() }; $t.ToString('yyyy-MM-ddTHH:mm:ssZ') } }
        $sender = ([string]$request.sender).Trim()
        $recipient = ([string]$request.recipient).Trim()
        $messageId = ([string]$request.messageId).Trim()
        $subject = ([string]$request.subject).Trim()
        $subjectFilter = [string]$request.subjectFilter
        if ($subjectFilter -notin 'StartsWith', 'Contains', 'EndsWith') { $subjectFilter = 'StartsWith' }
        $related = [bool]$request.related -and $messageId
        $out.commands = @(
            (Invoke-Read 'trace' {
                $p = @{ ResultSize = 200 }
                if ($related) {
                    # Find related: every record that shares the Message ID (all recipients, expansions, redirects).
                    $p.MessageId = $messageId
                } else {
                    if ($sender) { $p.SenderAddress = $sender }
                    if ($recipient) { $p.RecipientAddress = $recipient }
                    if ($messageId) { $p.MessageId = $messageId }
                    if ($subject) { $p.Subject = $subject; $p.SubjectFilterType = $subjectFilter }
                    if ($request.status) { $p.Status = [string]$request.status }
                }
                $rows = [System.Collections.Generic.List[object]]::new()
                $windowEnd = $end
                while ($windowEnd -gt $start -and $rows.Count -lt 1000) {
                    $windowStart = $windowEnd.AddDays(-10)
                    if ($windowStart -lt $start) { $windowStart = $start }
                    $p.StartDate = $windowStart
                    $p.EndDate = $windowEnd
                    foreach ($r in @(Get-MessageTraceV2 @p)) { $rows.Add($r) }
                    $windowEnd = $windowStart
                }
                $rows | Select-Object -First 1000 @{n = 'Received'; e = { & $utc $_.Received } }, SenderAddress, RecipientAddress, Subject, @{n = 'Status'; e = { [string]$_.Status } }, MessageId, @{n = 'MessageTraceId'; e = { [string]$_.MessageTraceId } }, FromIP, ToIP, Size
            })
        )
        if ($request.messageTraceId -and $recipient) {
            $traceId = [string]$request.messageTraceId
            $out.commands += (Invoke-Read 'detail' { Get-MessageTraceDetailV2 -MessageTraceId $traceId -RecipientAddress $recipient | Select-Object @{n = 'Date'; e = { & $utc $_.Date } }, @{n = 'Event'; e = { [string]$_.Event } }, @{n = 'Action'; e = { [string]$_.Action } }, @{n = 'Detail'; e = { [string]$_.Detail } }, @{n = 'Data'; e = { $t = [string]$_.Data; if ($t.Length -gt 2000) { $t.Substring(0, 2000) } else { $t } } } })
        }
    } elseif ($Mode -eq 'ruletest') {
        # Organization > Mail-Flow > Rule test. Read-only: Get-MessageTraceV2 for the test pack (subject starts with
        # [EX360-RULETEST, from the sender), Get-MessageTraceDetailV2 for those messages (at most 20, the
        # Transport rule events), and Get-MailDetailTransportRuleReport for the chosen rule (the Exchange Transport
        # Rule report, last 10 days at most).
        $days = [int]$request.days
        if ($days -lt 1 -or $days -gt 10) { $days = 2 }
        $end = [DateTime]::UtcNow
        $start = $end.AddDays(-$days)
        $out.window = [ordered]@{ start = $start.ToString('yyyy-MM-ddTHH:mm:ssZ'); end = $end.ToString('yyyy-MM-ddTHH:mm:ssZ'); days = $days }
        $utc = { param($d) if ($null -eq $d) { '' } else { $t = [datetime]$d; if ($t.Kind -eq [DateTimeKind]::Local) { $t = $t.ToUniversalTime() }; $t.ToString('yyyy-MM-ddTHH:mm:ssZ') } }
        $sender = ([string]$request.sender).Trim()
        $ruleName = ([string]$request.rule).Trim()
        $traceRead = Invoke-Read 'trace' {
            Get-MessageTraceV2 -SenderAddress $sender -Subject '[EX360-RULETEST' -SubjectFilterType StartsWith -StartDate $start -EndDate $end -ResultSize 200 |
                Select-Object @{n = 'Received'; e = { & $utc $_.Received } }, SenderAddress, RecipientAddress, Subject, @{n = 'Status'; e = { [string]$_.Status } }, MessageId, @{n = 'MessageTraceId'; e = { [string]$_.MessageTraceId } }
        }
        $out.commands = @($traceRead)
        if ($traceRead.ok) {
            $out.commands += (Invoke-Read 'details' {
                foreach ($r in @($traceRead.value | Select-Object -First 20)) {
                    $id = [string]$r.MessageTraceId
                    try {
                        $events = @(Get-MessageTraceDetailV2 -MessageTraceId $id -RecipientAddress ([string]$r.RecipientAddress) | Select-Object @{n = 'Date'; e = { & $utc $_.Date } }, @{n = 'Event'; e = { [string]$_.Event } }, @{n = 'Action'; e = { [string]$_.Action } }, @{n = 'Detail'; e = { [string]$_.Detail } }, @{n = 'Data'; e = { $t = [string]$_.Data; if ($t.Length -gt 2000) { $t.Substring(0, 2000) } else { $t } } })
                        [pscustomobject]@{ MessageTraceId = $id; ok = $true; events = $events }
                    } catch {
                        [pscustomobject]@{ MessageTraceId = $id; ok = $false; error = $_.Exception.Message }
                    }
                }
            })
        }
        if ($ruleName) {
            $out.commands += (Invoke-Read 'hits' {
                $p = @{ StartDate = $start; EndDate = $end; TransportRule = $ruleName; PageSize = 1000 }
                # Microsoft is making -EventType TransportRuleHits required (MC1323250); older service builds may not know it yet.
                $rows = try { @(Get-MailDetailTransportRuleReport @p -EventType TransportRuleHits -ErrorAction Stop) } catch { @(Get-MailDetailTransportRuleReport @p) }
                $rows | Select-Object @{n = 'Date'; e = { & $utc $_.Date } }, TransportRule, Subject, SenderAddress, RecipientAddress, MessageId, @{n = 'MessageTraceId'; e = { [string]$_.MessageTraceId } }, Direction, Severity, EventType, Action
            })
        }
    } elseif ($Mode -eq 'retentionmap') {
        # Organization > Compliance > Retention and hold policies, the Exchange half. Read-only: every mailbox (also
        # inactive and group mailboxes) with the properties that say what keeps or deletes its content, the
        # organization-wide holds, and the MRM retention policies and tags.
        $props = @(
            'DisplayName', 'Name', @{n = 'PrimarySmtpAddress'; e = { [string]$_.PrimarySmtpAddress } }, @{n = 'RecipientTypeDetails'; e = { [string]$_.RecipientTypeDetails } },
            @{n = 'RetentionPolicy'; e = { [string]$_.RetentionPolicy } }, 'LitigationHoldEnabled', @{n = 'LitigationHoldDuration'; e = { [string]$_.LitigationHoldDuration } },
            @{n = 'InPlaceHolds'; e = { @($_.InPlaceHolds | ForEach-Object { [string]$_ }) } }, 'RetentionHoldEnabled', 'ElcProcessingDisabled', 'SingleItemRecoveryEnabled',
            @{n = 'RetainDeletedItemsFor'; e = { [string]$_.RetainDeletedItemsFor } }, 'ComplianceTagHoldApplied'
        )
        $out.commands = @(
            (Invoke-Read 'mailboxes' { Get-Mailbox -ResultSize Unlimited | Select-Object $props }),
            (Invoke-Read 'inactive' { Get-Mailbox -InactiveMailboxOnly -ResultSize Unlimited | Select-Object $props }),
            (Invoke-Read 'groupMailboxes' { Get-Mailbox -GroupMailbox -ResultSize Unlimited | Select-Object $props }),
            (Invoke-Read 'org' { Get-OrganizationConfig | Select-Object @{n = 'InPlaceHolds'; e = { @($_.InPlaceHolds | ForEach-Object { [string]$_ }) } }, ElcProcessingDisabled }),
            (Invoke-Read 'mrmPolicies' { Get-RetentionPolicy | Select-Object Name, IsDefault, @{n = 'RetentionPolicyTagLinks'; e = { @($_.RetentionPolicyTagLinks | ForEach-Object { [string]$_ }) } } }),
            (Invoke-Read 'mrmTags' { Get-RetentionPolicyTag | Select-Object Name, @{n = 'Type'; e = { [string]$_.Type } }, RetentionEnabled, @{n = 'AgeLimitForRetention'; e = { [string]$_.AgeLimitForRetention } }, @{n = 'RetentionAction'; e = { [string]$_.RetentionAction } } })
        )
    } elseif ($Mode -eq 'retentionmapipps') {
        # Organization > Compliance > Retention and hold policies, the Purview half (Security & Compliance PowerShell).
        # Read-only: retention and label policies with every location, their rules, newer-location (app) policies,
        # retention labels, adaptive scopes, and eDiscovery holds with their cases.
        # One value per location object (a name, else a display name, else its text), so one mailbox is one entry.
        $loc = { param($v) @($v | ForEach-Object { if ($_ -is [string]) { $_ } elseif ($_.Name) { $_.Name } elseif ($_.DisplayName) { $_.DisplayName } else { "$_" } } | Where-Object { $_ } | ForEach-Object { [string]$_ } | Select-Object -Unique) }
        # Microsoft: without -DistributionDetail the locations and distribution status are inaccurate. Read each policy
        # again with it; when that is refused keep the plain object and say so in DetailError.
        # A detailed read that returns nothing keeps the plain object too, so a policy never disappears.
        $withDetail = { param($get, $items) foreach ($p in @($items)) {
                $why = ''
                try { $d = @(& $get ([string]$p.Guid)); if ($d.Count) { $d; continue }; $why = 'The read with -DistributionDetail returned nothing.' } catch { $why = $_.Exception.Message }
                $p | Add-Member -NotePropertyName DetailError -NotePropertyValue $why -Force -PassThru
            } }
        $locProps = @('ExchangeLocation', 'ExchangeLocationException', 'SharePointLocation', 'SharePointLocationException', 'OneDriveLocation', 'OneDriveLocationException', 'ModernGroupLocation', 'ModernGroupLocationException', 'PublicFolderLocation', 'SkypeLocation', 'TeamsChannelLocation', 'TeamsChannelLocationException', 'TeamsChatLocation', 'TeamsChatLocationException', 'AdaptiveScopeLocation') |
            ForEach-Object { $n = [string]$_; @{ n = $n; e = [scriptblock]::Create("& `$loc `$_.$n") } }
        $policyProps = @('Name', @{n = 'Guid'; e = { [string]$_.Guid } }, 'Enabled', @{n = 'Mode'; e = { [string]$_.Mode } }, @{n = 'DistributionStatus'; e = { [string]$_.DistributionStatus } }, 'RestrictiveRetention', 'CreatedBy', 'WhenChanged', 'DetailError') + $locProps
        $ruleProps = @('Name', @{n = 'Policy'; e = { [string]$_.Policy } }, @{n = 'RetentionDuration'; e = { [string]$_.RetentionDuration } }, @{n = 'RetentionComplianceAction'; e = { [string]$_.RetentionComplianceAction } }, @{n = 'ExpirationDateOption'; e = { [string]$_.ExpirationDateOption } }, @{n = 'PublishComplianceTag'; e = { @($_.PublishComplianceTag | ForEach-Object { [string]$_ }) } }, @{n = 'ApplyComplianceTag'; e = { [string]$_.ApplyComplianceTag } }, 'ContentMatchQuery')
        # eDiscovery holds: Get-CaseHoldPolicy needs a case (or an identity), so read the cases first, then each case's
        # holds with -DistributionDetail, then each hold's rule. A failure upstream fails the reads that depend on it.
        # Standard and Premium cases are separate reads, so a refused Premium read is listed as failed, never hidden.
        $caseProps = @('Name', @{n = 'Identity'; e = { [string]$_.Identity } }, @{n = 'Status'; e = { [string]$_.Status } })
        $cases = Invoke-Read 'cases' { Get-ComplianceCase | Select-Object $caseProps }
        $premiumCases = Invoke-Read 'premiumCases' { Get-ComplianceCase -CaseType AdvancedEdiscovery | Select-Object $caseProps }
        $caseHoldProps = @('Name', @{n = 'Guid'; e = { [string]$_.Guid } }, @{n = 'CaseId'; e = { [string]$_.CaseId } }, 'Enabled', @{n = 'DistributionStatus'; e = { [string]$_.DistributionStatus } }, 'DetailError', @{n = 'ExchangeLocation'; e = { & $loc $_.ExchangeLocation } }, @{n = 'SharePointLocation'; e = { & $loc $_.SharePointLocation } }, @{n = 'PublicFolderLocation'; e = { & $loc $_.PublicFolderLocation } })
        $caseHolds = Invoke-Read 'caseHolds' {
            if (-not $cases.ok) { throw "eDiscovery cases were not read, so their holds were not read: $($cases.error)" }
            @(foreach ($c in @(@($cases.value) + @($premiumCases.value) | Where-Object { $_ })) {
                try { Get-CaseHoldPolicy -Case $c.Identity -DistributionDetail -ErrorAction Stop }
                catch { $why = $_.Exception.Message; Get-CaseHoldPolicy -Case $c.Identity -ErrorAction Stop | Add-Member -NotePropertyName DetailError -NotePropertyValue $why -Force -PassThru }
            }) | Select-Object $caseHoldProps
        }
        $caseHoldRules = Invoke-Read 'caseHoldRules' {
            if (-not $caseHolds.ok) { throw "eDiscovery holds were not read, so their rules were not read: $($caseHolds.error)" }
            foreach ($h in @($caseHolds.value | Where-Object { $_ })) { Get-CaseHoldRule -Policy $h.Guid -ErrorAction Stop | Select-Object Name, @{n = 'Policy'; e = { [string]$_.Policy } }, @{n = 'PolicyGuid'; e = { [string]$h.Guid } }, ContentMatchQuery, Disabled }
        }
        $out.commands = @(
            (Invoke-Read 'policies' { & $withDetail { param($g) Get-RetentionCompliancePolicy -Identity $g -DistributionDetail -ErrorAction Stop } (Get-RetentionCompliancePolicy) | Select-Object $policyProps }),
            (Invoke-Read 'rules' { Get-RetentionComplianceRule | Select-Object $ruleProps }),
            (Invoke-Read 'appPolicies' { & $withDetail { param($g) Get-AppRetentionCompliancePolicy -Identity $g -DistributionDetail -ErrorAction Stop } (Get-AppRetentionCompliancePolicy) | Select-Object ($policyProps + @(@{n = 'Applications'; e = { @($_.Applications | ForEach-Object { [string]$_ }) } })) }),
            (Invoke-Read 'appRules' { Get-AppRetentionComplianceRule | Select-Object $ruleProps }),
            (Invoke-Read 'labels' { Get-ComplianceTag | Select-Object Name, @{n = 'Guid'; e = { [string]$_.Guid } }, @{n = 'RetentionAction'; e = { [string]$_.RetentionAction } }, @{n = 'RetentionDuration'; e = { [string]$_.RetentionDuration } }, @{n = 'RetentionType'; e = { [string]$_.RetentionType } }, IsRecordLabel, Regulatory }),
            (Invoke-Read 'scopes' { Get-AdaptiveScope | Select-Object Name, @{n = 'LocationType'; e = { [string]$_.LocationType } }, @{n = 'RawQuery'; e = { [string]$_.RawQuery } }, @{n = 'FilterConditions'; e = { [string]$_.FilterConditions } } })
            $cases,
            $premiumCases,
            $caseHolds,
            $caseHoldRules
        )
    } elseif ($Mode -eq 'holds') {
        # Organization > Compliance > Holds and recovery, the Exchange half. Read-only: every mailbox, group mailbox,
        # inactive and soft-deleted mailbox with every hold property; the organization-wide holds; mailbox statistics and
        # the Recoverable Items folder sizes (at most $request.folderLimit mailboxes); and mailbox restore requests.
        $utc = { param($d) if ($null -eq $d -or "$d" -eq '') { '' } else { $t = [datetime]$d; if ($t.Kind -eq [DateTimeKind]::Local) { $t = $t.ToUniversalTime() }; $t.ToString('yyyy-MM-ddTHH:mm:ssZ') } }
        $holdProps = @(
            'DisplayName', 'Name', @{n = 'PrimarySmtpAddress'; e = { [string]$_.PrimarySmtpAddress } }, 'UserPrincipalName', @{n = 'RecipientTypeDetails'; e = { [string]$_.RecipientTypeDetails } },
            @{n = 'ExchangeGuid'; e = { [string]$_.ExchangeGuid } }, 'DistinguishedName', 'ExternalDirectoryObjectId', @{n = 'ArchiveStatus'; e = { [string]$_.ArchiveStatus } }, 'AutoExpandingArchiveEnabled',
            'LitigationHoldEnabled', @{n = 'LitigationHoldDate'; e = { & $utc $_.LitigationHoldDate } }, 'LitigationHoldOwner', @{n = 'LitigationHoldDuration'; e = { [string]$_.LitigationHoldDuration } },
            @{n = 'InPlaceHolds'; e = { @($_.InPlaceHolds | ForEach-Object { [string]$_ }) } }, 'ComplianceTagHoldApplied', @{n = 'DelayHoldApplied'; e = { [bool]$_.DelayHoldApplied } }, @{n = 'DelayReleaseHoldApplied'; e = { [bool]$_.DelayReleaseHoldApplied } },
            'RetentionHoldEnabled', @{n = 'RetentionPolicy'; e = { [string]$_.RetentionPolicy } }, 'ElcProcessingDisabled', 'SingleItemRecoveryEnabled', @{n = 'RetainDeletedItemsFor'; e = { [string]$_.RetainDeletedItemsFor } },
            @{n = 'RecoverableItemsQuota'; e = { [string]$_.RecoverableItemsQuota } }, 'IsInactiveMailbox', @{n = 'WhenSoftDeleted'; e = { & $utc $_.WhenSoftDeleted } }, @{n = 'WhenChanged'; e = { & $utc $_.WhenChanged } }
        )
        $boxes = Invoke-Read 'mailboxes' { Get-Mailbox -ResultSize Unlimited | Select-Object $holdProps }
        $inactive = Invoke-Read 'inactive' { Get-Mailbox -InactiveMailboxOnly -ResultSize Unlimited | Select-Object $holdProps }
        $out.commands = @(
            $boxes,
            (Invoke-Read 'groupMailboxes' { Get-Mailbox -GroupMailbox -ResultSize Unlimited | Select-Object $holdProps }),
            $inactive,
            (Invoke-Read 'softDeleted' { Get-Mailbox -SoftDeletedMailbox -ResultSize Unlimited | Select-Object $holdProps }),
            (Invoke-Read 'org' { Get-OrganizationConfig | Select-Object Name, @{n = 'InPlaceHolds'; e = { @($_.InPlaceHolds | ForEach-Object { [string]$_ }) } } }),
            (Invoke-Read 'restores' { Get-MailboxRestoreRequest | Select-Object Name, @{n = 'Status'; e = { [string]$_.Status } }, @{n = 'SourceMailbox'; e = { [string]$_.SourceMailbox } }, @{n = 'TargetMailbox'; e = { [string]$_.TargetMailbox } }, @{n = 'RequestGuid'; e = { [string]$_.RequestGuid } } }),
            # MRM retention policies and tags, for the history of policies created, changed and deleted.
            (Invoke-Read 'mrmPolicies' { Get-RetentionPolicy | Select-Object Name, @{n = 'Guid'; e = { [string]$_.Guid } }, IsDefault, @{n = 'RetentionPolicyTagLinks'; e = { @($_.RetentionPolicyTagLinks | ForEach-Object { [string]$_ }) } } }),
            (Invoke-Read 'mrmTags' { Get-RetentionPolicyTag | Select-Object Name, @{n = 'Guid'; e = { [string]$_.Guid } }, @{n = 'Type'; e = { [string]$_.Type } }, RetentionEnabled, @{n = 'AgeLimitForRetention'; e = { [string]$_.AgeLimitForRetention } }, @{n = 'RetentionAction'; e = { [string]$_.RetentionAction } } })
        )
        # Mailbox statistics (the Recoverable Items total, against its quota) for EVERY mailbox: active ones in one
        # Get-EXOMailboxStatistics pipeline (the fast REST cmdlet), inactive ones one at a time with
        # -IncludeSoftDeletedRecipients. Then the Recoverable Items subfolders, which can only be read one mailbox at a
        # time, in a fixed order so the person knows ahead of time who is read: 1. inactive mailboxes, 2. mailboxes on a
        # hold (litigation hold, a hold GUID on the mailbox, retention label hold, delay hold, or an organization-wide
        # retention policy that covers them), 3. the rest; largest Recoverable Items first within each group.
        $limit = [int]$request.folderLimit
        if ($limit -lt 1 -or $limit -gt 10000) { $limit = 250 }
        $orgHeld = $false
        $orgRead = @($out.commands | Where-Object { $_.name -eq 'org' })[0]
        if ($orgRead -and $orgRead.ok) { $orgHeld = @($orgRead.value[0].InPlaceHolds | Where-Object { "$_" -match '^(mbx|skp)' }).Count -gt 0 }
        $active = @(if ($boxes.ok) { $boxes.value | Where-Object { $_.ExchangeGuid } })
        $soft = @(if ($inactive.ok) { $inactive.value | Where-Object { $_.ExchangeGuid } })
        $statsRead = Invoke-Read 'stats' {
            $pick = { param($o, $g) [pscustomobject]@{ ExchangeGuid = $g; TotalItemSize = [string]$o.TotalItemSize; TotalDeletedItemSize = [string]$o.TotalDeletedItemSize; ItemCount = $o.ItemCount; DeletedItemCount = $o.DeletedItemCount } }
            $fast = $null
            try {
                $fast = @($active | ForEach-Object { [pscustomobject]@{ ExchangeGuid = [guid][string]$_.ExchangeGuid } } | Get-EXOMailboxStatistics -ErrorAction Stop)
            } catch { $fast = $null }
            if ($null -ne $fast) {
                # Results come back in input order; MailboxGuid names each one, and the input order is the fallback.
                for ($i = 0; $i -lt $fast.Count; $i++) {
                    $g = [string]$fast[$i].MailboxGuid
                    if (-not $g -and $fast.Count -eq $active.Count) { $g = [string]$active[$i].ExchangeGuid }
                    & $pick $fast[$i] $g
                }
            }
            else {
                foreach ($m in $active) {
                    try { & $pick (Get-MailboxStatistics -Identity ([string]$m.ExchangeGuid) -ErrorAction Stop) ([string]$m.ExchangeGuid) }
                    catch { [pscustomobject]@{ ExchangeGuid = [string]$m.ExchangeGuid; error = $_.Exception.Message } }
                }
            }
            foreach ($m in $soft) {
                try { & $pick (Get-MailboxStatistics -Identity ([string]$m.ExchangeGuid) -IncludeSoftDeletedRecipients -ErrorAction Stop) ([string]$m.ExchangeGuid) }
                catch { [pscustomobject]@{ ExchangeGuid = [string]$m.ExchangeGuid; error = $_.Exception.Message } }
            }
        }
        $out.commands += $statsRead
        $sizeOf = @{}
        if ($statsRead.ok) { foreach ($st in $statsRead.value) { $t = [string]$st.TotalDeletedItemSize; $sizeOf[[string]$st.ExchangeGuid] = if ($t -match '\(([\d,]+) bytes\)') { [double]($Matches[1] -replace ',', '') } else { 0 } } }
        $held = { param($m) [bool]$m.LitigationHoldEnabled -or [bool]$m.ComplianceTagHoldApplied -or [bool]$m.DelayHoldApplied -or [bool]$m.DelayReleaseHoldApplied -or @($m.InPlaceHolds | Where-Object { "$_" -and "$_" -notmatch '^-' }).Count -gt 0 -or ($orgHeld -and -not @($m.InPlaceHolds | Where-Object { "$_" -match '^-mbx' }).Count) }
        $order = @(
            @($soft | ForEach-Object { [pscustomobject]@{ Guid = [string]$_.ExchangeGuid; Soft = $true; Tier = 1; Size = $sizeOf[[string]$_.ExchangeGuid] } }) +
            @($active | ForEach-Object { [pscustomobject]@{ Guid = [string]$_.ExchangeGuid; Soft = $false; Tier = $(if (& $held $_) { 2 } else { 3 }); Size = $sizeOf[[string]$_.ExchangeGuid] } })
        ) | Sort-Object Tier, @{ e = { -1 * [double]$_.Size } }
        $order = @($order)
        # Daily run (Holds and recovery > Saved runs): re-read the subfolders only for the mailboxes that need it, judged
        # against the last saved run ($request.prev: key = ExchangeGuid without dashes, b = Recoverable Items bytes,
        # h = hold values, l = litigation hold). Inactive; at or above 80% of quota; grew more than 10%; a hold added.
        $reasons = [ordered]@{}
        $wanted = $order
        if ([string]$request.folderMode -eq 'daily') {
            $prev = $request.prev
            $boxOf = @{}
            foreach ($m in @($active + $soft)) { $boxOf[[string]$m.ExchangeGuid] = $m }
            $bytes = { param($text) if ("$text" -match '\(([\d,]+) bytes\)') { [double]($Matches[1] -replace ',', '') } else { 0 } }
            $wanted = @(foreach ($t in $order) {
                $m = $boxOf[$t.Guid]
                $key = ($t.Guid -replace '[{}-]', '').ToLowerInvariant()
                $was = if ($prev) { $prev.PSObject.Properties[$key] } else { $null }
                $was = if ($was) { $was.Value } else { $null }
                $quota = & $bytes $m.RecoverableItemsQuota
                $now = @($m.InPlaceHolds | ForEach-Object { [string]$_ } | Where-Object { $_ })
                $why = if ($t.Soft) { 'Inactive mailbox' }
                elseif ($quota -gt 0 -and $t.Size -ge 0.8 * $quota) { 'At or above 80% of the Recoverable Items quota' }
                elseif ($was -and [double]$was.b -gt 0 -and $t.Size -gt 1.1 * [double]$was.b) { 'Recoverable Items grew more than 10%' }
                elseif ($was -and (([bool]$m.LitigationHoldEnabled -and -not [bool]$was.l) -or @($now | Where-Object { @($was.h) -notcontains $_ }).Count)) { 'Hold added since the last saved run' }
                elseif (-not $was -and ([bool]$m.LitigationHoldEnabled -or $now.Count)) { 'New since the last saved run, with a hold' }
                else { '' }
                if ($why) { $reasons[$t.Guid] = $why; $t }
            })
        }
        $targets = @($wanted | Select-Object -First $limit)
        $out.recoverableTruncated = $wanted.Count -gt $limit
        $out.recoverablePlan = [ordered]@{ limit = $limit; total = $order.Count; mode = $(if ([string]$request.folderMode -eq 'daily') { 'daily' } else { 'full' }); wanted = $wanted.Count; reasons = $reasons; tiers = @($order | Group-Object Tier | ForEach-Object { [ordered]@{ tier = [int]$_.Name; count = $_.Count } }); read = @($targets | ForEach-Object { $_.Guid }) }
        $out.commands += (Invoke-Read 'recoverable' {
            foreach ($t in $targets) {
                $p = @{ Identity = $t.Guid; FolderScope = 'RecoverableItems'; ErrorAction = 'Stop' }
                if ($t.Soft) { $p.IncludeSoftDeletedRecipients = $true }
                try {
                    $folders = @(Get-MailboxFolderStatistics @p | Select-Object Name, FolderPath, @{n = 'FolderSize'; e = { [string]$_.FolderSize } }, @{n = 'FolderAndSubfolderSize'; e = { [string]$_.FolderAndSubfolderSize } }, ItemsInFolder, ItemsInFolderAndSubfolders)
                    [pscustomobject]@{ ExchangeGuid = $t.Guid; ok = $true; folders = $folders }
                } catch { [pscustomobject]@{ ExchangeGuid = $t.Guid; ok = $false; error = $_.Exception.Message } }
            }
        })
        # Who changed it: hold-related admin actions from the unified audit log since the last saved run. The operation
        # names come from the page (lib/holds-runs.js AUDIT_OPERATIONS); this is a search, it changes nothing.
        # One audit record in the shape the page reads (lib/holds-runs.js holdAuditRows).
        $auditRow = { param($r)
            $d = $null
            try { $d = [string]$r.AuditData | ConvertFrom-Json -ErrorAction Stop } catch { }
            $when = if ($d -and $d.CreationTime) { [datetime]$d.CreationTime } else { [datetime]$r.CreationDate }
            if ($when.Kind -eq [DateTimeKind]::Local) { $when = $when.ToUniversalTime() }
            [pscustomobject]@{
                RunDate        = $when.ToString('yyyy-MM-ddTHH:mm:ssZ')
                Caller         = if ($d -and $d.UserId) { [string]$d.UserId } else { [string]$r.UserIds }
                CmdletName     = if ($d -and $d.Operation) { [string]$d.Operation } else { [string]$r.Operations }
                ObjectModified = if ($d -and $d.ObjectId) { [string]$d.ObjectId } else { '' }
                RecordType     = [string]$r.RecordType
                Succeeded      = if ($d -and "$($d.ResultStatus)" -ne '') { "$($d.ResultStatus)" -match '^(True|Succeeded|Success)$' } else { $true }
                # Exchange records Parameters as name/value pairs; Purview (Security & Compliance) records them as one
                # text value. Both are kept: pairs in Parameters, text in ParametersText.
                Parameters     = @(if ($d -and $d.Parameters -and $d.Parameters -isnot [string]) { $d.Parameters | ForEach-Object { $v = "$($_.Value)"; if ($v.Length -gt 300) { $v = $v.Substring(0, 300) }; "$($_.Name)=$v" } })
                ParametersText = if ($d -and $d.Parameters -is [string]) { $t = [string]$d.Parameters; if ($t.Length -gt 1000) { $t.Substring(0, 1000) } else { $t } } else { '' }
                # The audit record's own id, so two edits in the same second stay two entries.
                Id             = if ($d -and $d.Id) { [string]$d.Id } else { [string]$r.Identity }
            }
        }
        # Policy history: only policy and hold cmdlets (no mailbox edits, which every mailbox change records), so a long
        # first search (the baseline) is not crowded out by mailbox edits. A search; it changes nothing.
        if ($request.audit -and @($request.audit.policyOperations).Count) {
            # From the end of the last search that worked (at most 90 days back), paged so nothing past 5,000 is lost:
            # ReturnLargeSet pages through up to 50,000 records. The window and whether it was cut off are reported.
            $out.commands += (Invoke-Read 'policyHistory' {
                $end = [DateTime]::UtcNow
                $start = $end.AddDays(-90)
                $clipped = $true
                if ("$($request.audit.policyStart)" -ne '') { $asked = ([datetime]$request.audit.policyStart).ToUniversalTime(); if ($asked -gt $start) { $start = $asked; $clipped = $false } }
                $p = @{ StartDate = $start; EndDate = $end; Operations = @($request.audit.policyOperations | ForEach-Object { [string]$_ }); ResultSize = 5000; SessionId = [guid]::NewGuid().ToString(); SessionCommand = 'ReturnLargeSet'; ErrorAction = 'Stop' }
                $rows = [System.Collections.Generic.List[object]]::new()
                do { $page = @(Search-UnifiedAuditLog @p | Where-Object { $_ }); foreach ($x in $page) { $rows.Add($x) } } while ($page.Count -gt 0 -and $rows.Count -lt 50000)
                $out.policyHistoryMeta = [pscustomobject]@{ start = $start.ToString('yyyy-MM-ddTHH:mm:ssZ'); end = $end.ToString('yyyy-MM-ddTHH:mm:ssZ'); truncated = ($rows.Count -ge 50000); clipped = $clipped; count = $rows.Count }
                $rows | ForEach-Object { & $auditRow $_ }
            })
        }
        if ($request.audit -and @($request.audit.operations).Count) {
            $out.commands += (Invoke-Read 'holdChanges' {
                $days = [int]$request.audit.days
                if ($days -lt 1 -or $days -gt 90) { $days = 1 }
                $end = [DateTime]::UtcNow
                $p = @{ StartDate = $end.AddDays(-$days); EndDate = $end; Operations = @($request.audit.operations | ForEach-Object { [string]$_ }); ResultSize = 5000; ErrorAction = 'Stop' }
                @(Search-UnifiedAuditLog @p) | Where-Object { $_ } | ForEach-Object { & $auditRow $_ }
            })
        }
    } elseif ($Mode -eq 'holdsipps') {
        # Organization > Compliance > Holds and recovery, the Purview half (Security & Compliance PowerShell). Read-only:
        # retention policies and their settings, eDiscovery hold policies, their queries and cases, and retention labels.
        # The names here are what turn the GUIDs in a mailbox's InPlaceHolds into words.
        # One value per location object, so one mailbox is one entry.
        $loc = { param($v) @($v | ForEach-Object { if ($_ -is [string]) { $_ } elseif ($_.Name) { $_.Name } elseif ($_.DisplayName) { $_.DisplayName } elseif ($_.ImmutableIdentity) { $_.ImmutableIdentity } else { "$_" } } | Where-Object { $_ } | ForEach-Object { [string]$_ } | Select-Object -Unique) }
        # eDiscovery holds need a case (Get-CaseHoldPolicy -Case), and Microsoft says locations and distribution status
        # are inaccurate without -DistributionDetail. Cases first, then each case's holds, then each hold's rule; a
        # failed read fails the reads that depend on it, with the reason.
        # Standard and Premium cases are separate reads, so a refused Premium read is listed as failed, never hidden.
        $caseProps = @('Name', @{n = 'Identity'; e = { [string]$_.Identity } }, @{n = 'Status'; e = { [string]$_.Status } }, @{n = 'CaseType'; e = { [string]$_.CaseType } })
        $cases = Invoke-Read 'cases' { Get-ComplianceCase | Select-Object $caseProps }
        $premiumCases = Invoke-Read 'premiumCases' { Get-ComplianceCase -CaseType AdvancedEdiscovery | Select-Object $caseProps }
        $caseHolds = Invoke-Read 'caseHolds' {
            if (-not $cases.ok) { throw "eDiscovery cases were not read, so their holds were not read: $($cases.error)" }
            # CaseSource says which case read found the hold, so when the Premium read fails the standard holds are
            # still compared and only Premium ones are kept from the last run.
            $holdsOf = {
                param($c, $source)
                $found = try { @(Get-CaseHoldPolicy -Case $c.Identity -DistributionDetail -ErrorAction Stop) }
                catch { $why = $_.Exception.Message; @(Get-CaseHoldPolicy -Case $c.Identity -ErrorAction Stop | Add-Member -NotePropertyName DetailError -NotePropertyValue $why -Force -PassThru) }
                $found | Where-Object { $_ } | Add-Member -NotePropertyName CaseSource -NotePropertyValue $source -Force -PassThru
            }
            # A case in both lists is read once, as Premium, so its holds are not listed twice.
            $seenCases = @{}
            @(foreach ($pair in @(@($premiumCases.value | Where-Object { $_ } | ForEach-Object { , @($_, 'premium') }) + @($cases.value | Where-Object { $_ } | ForEach-Object { , @($_, 'standard') }))) {
                $id = [string]$pair[0].Identity
                if ($seenCases.ContainsKey($id)) { continue }
                $seenCases[$id] = $true
                & $holdsOf $pair[0] $pair[1]
            }) | Select-Object Name, @{n = 'Guid'; e = { [string]$_.Guid } }, @{n = 'CaseId'; e = { [string]$_.CaseId } }, Enabled, @{n = 'DistributionStatus'; e = { [string]$_.DistributionStatus } }, DetailError, CaseSource, @{n = 'ExchangeLocation'; e = { & $loc $_.ExchangeLocation } }
        }
        $caseHoldRules = Invoke-Read 'caseHoldRules' {
            if (-not $caseHolds.ok) { throw "eDiscovery holds were not read, so their rules were not read: $($caseHolds.error)" }
            foreach ($h in @($caseHolds.value | Where-Object { $_ })) { Get-CaseHoldRule -Policy $h.Guid -ErrorAction Stop | Select-Object Name, @{n = 'Policy'; e = { [string]$_.Policy } }, @{n = 'PolicyGuid'; e = { [string]$h.Guid } }, ContentMatchQuery, Disabled }
        }
        $out.commands = @(
            (Invoke-Read 'retentionPolicies' { @(foreach ($p in @(Get-RetentionCompliancePolicy)) { $why = ''; try { $d = @(Get-RetentionCompliancePolicy -Identity ([string]$p.Guid) -DistributionDetail -ErrorAction Stop); if ($d.Count) { $d; continue }; $why = 'The read with -DistributionDetail returned nothing.' } catch { $why = $_.Exception.Message }; $p | Add-Member -NotePropertyName DetailError -NotePropertyValue $why -Force -PassThru }) | Select-Object DetailError, Name, @{n = 'Guid'; e = { [string]$_.Guid } }, Enabled, @{n = 'Mode'; e = { [string]$_.Mode } }, @{n = 'DistributionStatus'; e = { [string]$_.DistributionStatus } }, @{n = 'ExchangeLocation'; e = { & $loc $_.ExchangeLocation } }, @{n = 'ExchangeLocationException'; e = { & $loc $_.ExchangeLocationException } }, @{n = 'ModernGroupLocation'; e = { & $loc $_.ModernGroupLocation } }, @{n = 'AdaptiveScopeLocation'; e = { & $loc $_.AdaptiveScopeLocation } }, RestrictiveRetention, CreatedBy, WhenChanged }),
            (Invoke-Read 'retentionRules' { Get-RetentionComplianceRule | Select-Object Name, @{n = 'Policy'; e = { [string]$_.Policy } }, @{n = 'RetentionDuration'; e = { [string]$_.RetentionDuration } }, @{n = 'RetentionComplianceAction'; e = { [string]$_.RetentionComplianceAction } }, @{n = 'ExpirationDateOption'; e = { [string]$_.ExpirationDateOption } }, @{n = 'PublishComplianceTag'; e = { [string]$_.PublishComplianceTag } } }),
            $cases,
            $premiumCases,
            $caseHolds,
            $caseHoldRules,
            (Invoke-Read 'labels' { Get-ComplianceTag | Select-Object Name, @{n = 'RetentionAction'; e = { [string]$_.RetentionAction } }, @{n = 'RetentionDuration'; e = { [string]$_.RetentionDuration } }, IsRecordLabel, Regulatory })
        )
    } elseif ($Mode -eq 'quotas') {
        # Organization > Mailboxes > Mailbox storage and quotas. Read-only: every mailbox that has a quota (user, shared,
        # room, equipment, Microsoft 365 group, public folder and inactive mailboxes), its size and Recoverable Items size,
        # and for each archive its size, its Recoverable Items size and (auto-expanding) how many auxiliary archives it has.
        $quotaProps = @(
            'DisplayName', 'Name', @{n = 'PrimarySmtpAddress'; e = { [string]$_.PrimarySmtpAddress } }, 'UserPrincipalName', @{n = 'RecipientTypeDetails'; e = { [string]$_.RecipientTypeDetails } },
            @{n = 'ExchangeGuid'; e = { [string]$_.ExchangeGuid } }, @{n = 'ArchiveGuid'; e = { [string]$_.ArchiveGuid } }, @{n = 'ArchiveStatus'; e = { [string]$_.ArchiveStatus } }, 'AutoExpandingArchiveEnabled', 'IsInactiveMailbox',
            @{n = 'IssueWarningQuota'; e = { [string]$_.IssueWarningQuota } }, @{n = 'ProhibitSendQuota'; e = { [string]$_.ProhibitSendQuota } }, @{n = 'ProhibitSendReceiveQuota'; e = { [string]$_.ProhibitSendReceiveQuota } },
            @{n = 'RecoverableItemsWarningQuota'; e = { [string]$_.RecoverableItemsWarningQuota } }, @{n = 'RecoverableItemsQuota'; e = { [string]$_.RecoverableItemsQuota } },
            @{n = 'ArchiveWarningQuota'; e = { [string]$_.ArchiveWarningQuota } }, @{n = 'ArchiveQuota'; e = { [string]$_.ArchiveQuota } },
            'LitigationHoldEnabled', @{n = 'InPlaceHolds'; e = { @($_.InPlaceHolds | ForEach-Object { [string]$_ }) } }
        )
        $boxes = Invoke-Read 'mailboxes' { Get-Mailbox -ResultSize Unlimited | Select-Object $quotaProps }
        $groups = Invoke-Read 'groupMailboxes' { Get-Mailbox -GroupMailbox -ResultSize Unlimited | Select-Object $quotaProps }
        $pfs = Invoke-Read 'publicFolders' { Get-Mailbox -PublicFolder -ResultSize Unlimited | Select-Object $quotaProps }
        $inactive = Invoke-Read 'inactive' { Get-Mailbox -InactiveMailboxOnly -ResultSize Unlimited | Select-Object $quotaProps }
        $out.commands = @($boxes, $groups, $pfs, $inactive)
        $live = @(foreach ($r in @($boxes, $groups, $pfs)) { if ($r.ok) { $r.value | Where-Object { $_.ExchangeGuid } } })
        $gone = @(if ($inactive.ok) { $inactive.value | Where-Object { $_.ExchangeGuid } })
        $pick = { param($o, $g) [pscustomobject]@{ ExchangeGuid = $g; TotalItemSize = [string]$o.TotalItemSize; ItemCount = $o.ItemCount; TotalDeletedItemSize = [string]$o.TotalDeletedItemSize; DeletedItemCount = $o.DeletedItemCount } }
        $out.commands += (Invoke-Read 'stats' {
            # Active mailboxes in one Get-EXOMailboxStatistics pipeline (the fast REST cmdlet); one at a time if it fails.
            $fast = $null
            if ($live.Count) {
                try { $fast = @($live | ForEach-Object { [pscustomobject]@{ ExchangeGuid = [guid][string]$_.ExchangeGuid } } | Get-EXOMailboxStatistics -ErrorAction Stop) } catch { $fast = $null }
            }
            if ($null -ne $fast) {
                for ($i = 0; $i -lt $fast.Count; $i++) {
                    $g = [string]$fast[$i].MailboxGuid
                    if (-not $g -and $fast.Count -eq $live.Count) { $g = [string]$live[$i].ExchangeGuid }
                    & $pick $fast[$i] $g
                }
            } else {
                foreach ($m in $live) {
                    try { & $pick (Get-MailboxStatistics -Identity ([string]$m.ExchangeGuid) -ErrorAction Stop) ([string]$m.ExchangeGuid) }
                    catch { [pscustomobject]@{ ExchangeGuid = [string]$m.ExchangeGuid; error = $_.Exception.Message } }
                }
            }
            foreach ($m in $gone) {
                try { & $pick (Get-MailboxStatistics -Identity ([string]$m.ExchangeGuid) -IncludeSoftDeletedRecipients -ErrorAction Stop) ([string]$m.ExchangeGuid) }
                catch { [pscustomobject]@{ ExchangeGuid = [string]$m.ExchangeGuid; error = $_.Exception.Message } }
            }
        })
        $hasArchive = { param($m) "$($m.ArchiveStatus)" -match 'Active' -or ("$($m.ArchiveGuid)" -and "$($m.ArchiveGuid)" -ne '00000000-0000-0000-0000-000000000000') }
        $withArchive = @(@($live | ForEach-Object { [pscustomobject]@{ Box = $_; Soft = $false } }) + @($gone | ForEach-Object { [pscustomobject]@{ Box = $_; Soft = $true } }) | Where-Object { & $hasArchive $_.Box })
        $out.commands += (Invoke-Read 'archiveStats' {
            foreach ($t in $withArchive) {
                $g = [string]$t.Box.ExchangeGuid
                $p = @{ Identity = $g; Archive = $true; ErrorAction = 'Stop' }
                if ($t.Soft) { $p.IncludeSoftDeletedRecipients = $true }
                try { & $pick (Get-MailboxStatistics @p) $g }
                catch { [pscustomobject]@{ ExchangeGuid = $g; error = $_.Exception.Message } }
            }
        })
        $out.commands += (Invoke-Read 'auxArchives' {
            foreach ($t in @($withArchive | Where-Object { $_.Box.AutoExpandingArchiveEnabled -eq $true })) {
                $g = [string]$t.Box.ExchangeGuid
                try { [pscustomobject]@{ ExchangeGuid = $g; Count = @(Get-MailboxLocation -User $g -ErrorAction Stop | Where-Object { "$($_.MailboxLocationType)" -eq 'AuxArchive' }).Count } }
                catch { [pscustomobject]@{ ExchangeGuid = $g; error = $_.Exception.Message } }
            }
        })
    } elseif ($Mode -eq 'queue') {
        # Connectors > Queued messages. Read-only: Get-MessageTraceV2 -Status Pending for the chosen range,
        # then Get-MessageTraceDetailV2 for the newest messages to read their Defer events (the remote server's
        # answer, host and IP). Trace keeps 90 days and one call covers at most 10 days, so longer ranges are
        # 10-day windows, newest first. Microsoft allows 100 trace queries per 5 minutes per tenant, so details
        # are read for at most 20 messages; the page reads the rest when one is opened.
        $hours = [int]$request.hours
        if ($hours -lt 1 -or $hours -gt 2160) { $hours = 1 }
        $end = [DateTime]::UtcNow
        $start = $end.AddHours(-$hours)
        $out.window = [ordered]@{ start = $start.ToString('yyyy-MM-ddTHH:mm:ssZ'); end = $end.ToString('yyyy-MM-ddTHH:mm:ssZ'); hours = $hours }
        $utc = { param($d) if ($null -eq $d) { '' } else { $t = [datetime]$d; if ($t.Kind -eq [DateTimeKind]::Local) { $t = $t.ToUniversalTime() }; $t.ToString('yyyy-MM-ddTHH:mm:ssZ') } }
        $pending = [System.Collections.Generic.List[object]]::new()
        $traceRead = Invoke-Read 'trace' {
            $windowEnd = $end
            while ($windowEnd -gt $start -and $pending.Count -lt 1000) {
                $windowStart = $windowEnd.AddDays(-10)
                if ($windowStart -lt $start) { $windowStart = $start }
                foreach ($r in @(Get-MessageTraceV2 -Status Pending -StartDate $windowStart -EndDate $windowEnd -ResultSize 1000)) { $pending.Add($r) }
                $windowEnd = $windowStart
            }
            $pending | Select-Object -First 1000 @{n = 'Received'; e = { & $utc $_.Received } }, SenderAddress, RecipientAddress, Subject, @{n = 'Status'; e = { [string]$_.Status } }, MessageId, @{n = 'MessageTraceId'; e = { [string]$_.MessageTraceId } }, FromIP, ToIP, Size
        }
        $out.commands = @($traceRead)
        if ($traceRead.ok) {
            $out.commands += (Invoke-Read 'details' {
                foreach ($r in @($traceRead.value | Select-Object -First 20)) {
                    $id = [string]$r.MessageTraceId
                    try {
                        $events = @(Get-MessageTraceDetailV2 -MessageTraceId $id -RecipientAddress ([string]$r.RecipientAddress) | Select-Object @{n = 'Date'; e = { & $utc $_.Date } }, @{n = 'Event'; e = { [string]$_.Event } }, @{n = 'Action'; e = { [string]$_.Action } }, @{n = 'Detail'; e = { [string]$_.Detail } }, @{n = 'Data'; e = { $t = [string]$_.Data; if ($t.Length -gt 2000) { $t.Substring(0, 2000) } else { $t } } })
                        [pscustomobject]@{ MessageTraceId = $id; ok = $true; events = $events }
                    } catch {
                        [pscustomobject]@{ MessageTraceId = $id; ok = $false; error = $_.Exception.Message }
                    }
                }
            })
        }
    }
    Write-Result $out
} catch {
    $msg = @($_.Exception.Message, $_.Exception.InnerException.Message, $_.FullyQualifiedErrorId) -join ' '
    if ($token) { $msg = $msg.Replace($token, '[redacted]') }
    $msg = [regex]::Replace($msg, 'eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+', '[redacted]')
    $msg = ($msg -replace '\s+', ' ').Trim()
    if ($msg.Length -gt 300) { $msg = $msg.Substring(0, 300) }
    Write-Result @{ ok = $false; message = $msg; detail = $msg; authorized = ($msg -notmatch 'not authorized|Access Denied|Forbidden|UnAuthorized') }
    exit 1
} finally {
    Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
}
