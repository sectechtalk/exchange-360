# Test double for the ExchangeOnlineManagement module. It lets tests run server/Invoke-Ex360Command.ps1
# end to end without a tenant. Objects mimic the awkward shapes real cmdlets return: identity types that
# are objects, and a dictionary with non-string keys that ConvertTo-Json refuses to write.
class FakeId {
    [string]$Name
    FakeId([string]$n) { $this.Name = $n }
    [string] ToString() { return $this.Name }
}
$script:boxes = @(
    [pscustomobject]@{ DisplayName = 'Alex Wilber'; PrimarySmtpAddress = [FakeId]::new('alex@contoso.com'); UserPrincipalName = 'alex@contoso.com'; RecipientTypeDetails = 'UserMailbox'; DistinguishedName = 'CN=alex,OU=contoso'; ProhibitSendQuota = [FakeId]::new('99 GB (106,300,440,576 bytes)'); ForwardingSmtpAddress = $null; ForwardingAddress = $null; DeliverToMailboxAndForward = $false; GrantSendOnBehalfTo = @([FakeId]::new('Adele Vance')); LitigationHoldEnabled = $false; RetentionHoldEnabled = $false; RetentionPolicy = [FakeId]::new('Default MRM Policy'); PersistedCapabilities = @{ 1 = 'BPOS_S_Enterprise' } }
    [pscustomobject]@{ DisplayName = 'Sales'; PrimarySmtpAddress = [FakeId]::new('sales@contoso.com'); UserPrincipalName = 'sales@contoso.com'; RecipientTypeDetails = 'SharedMailbox'; DistinguishedName = 'CN=sales,OU=contoso'; GrantSendOnBehalfTo = @([FakeId]::new('CN=alex,OU=contoso')); PersistedCapabilities = @{ 2 = 'x' } }
)
function Connect-ExchangeOnline { [CmdletBinding()] param($AccessToken, $UserPrincipalName, $Organization, [switch]$ShowBanner, [switch]$DisableWAM) }
function Disconnect-ExchangeOnline { [CmdletBinding()] param([switch]$Confirm) }
# Mailbox storage and quotas (mode 'quotas'): with EX360_FAKE_QUOTAS set, Get-Mailbox returns quota-shaped mailboxes.
$script:qbox = { param($name, $type, $n, $extra)
    $o = [ordered]@{ DisplayName = $name; Name = $name; PrimarySmtpAddress = [FakeId]::new("$name@contoso.com"); UserPrincipalName = "$name@contoso.com"; RecipientTypeDetails = $type
        ExchangeGuid = [guid]"0000000$n-0000-4000-8000-00000000000$n"; ArchiveGuid = [guid]::Empty; ArchiveStatus = 'None'; AutoExpandingArchiveEnabled = $false; IsInactiveMailbox = $false
        IssueWarningQuota = [FakeId]::new('98 GB (105,226,698,752 bytes)'); ProhibitSendQuota = [FakeId]::new('99 GB (106,300,440,576 bytes)'); ProhibitSendReceiveQuota = [FakeId]::new('100 GB (107,374,182,400 bytes)')
        RecoverableItemsWarningQuota = [FakeId]::new('20 GB (21,474,836,480 bytes)'); RecoverableItemsQuota = [FakeId]::new('30 GB (32,212,254,720 bytes)')
        ArchiveWarningQuota = [FakeId]::new('90 GB (96,636,764,160 bytes)'); ArchiveQuota = [FakeId]::new('100 GB (107,374,182,400 bytes)'); LitigationHoldEnabled = $false; InPlaceHolds = @() }
    foreach ($k in $extra.Keys) { $o[$k] = $extra[$k] }
    [pscustomobject]$o
}
function Get-EXOMailboxStatistics {
    [CmdletBinding()] param([Parameter(ValueFromPipelineByPropertyName)]$ExchangeGuid, $Properties)
    process {
        if ($env:EX360_FAKE_QUOTAS -eq 'exo-fails') { throw 'Get-EXOMailboxStatistics failed' }
        [pscustomobject]@{ MailboxGuid = [string]$ExchangeGuid; TotalItemSize = [FakeId]::new('1.5 GB (1,610,612,736 bytes)'); ItemCount = 100; TotalDeletedItemSize = [FakeId]::new('25 GB (26,843,545,600 bytes)'); DeletedItemCount = 7 }
    }
}
function Get-MailboxLocation { [CmdletBinding()] param($User) [pscustomobject]@{ MailboxLocationType = 'Primary' }; [pscustomobject]@{ MailboxLocationType = 'MainArchive' }; [pscustomobject]@{ MailboxLocationType = 'AuxArchive' } }
function Get-Mailbox {
    [CmdletBinding()] param($Identity, $ResultSize, $Filter, $RecipientTypeDetails, [switch]$GroupMailbox, [switch]$PublicFolder, [switch]$InactiveMailboxOnly, [switch]$SoftDeletedMailbox)
    if ($env:EX360_FAKE_QUOTAS) {
        if ($GroupMailbox) { return & $script:qbox 'falcon' 'GroupMailbox' 3 @{} }
        if ($PublicFolder) { throw 'No public folder mailboxes in this test.' }
        if ($InactiveMailboxOnly) { return & $script:qbox 'isaiah' 'UserMailbox' 4 @{ IsInactiveMailbox = $true } }
        return @((& $script:qbox 'megan' 'UserMailbox' 1 @{ ArchiveStatus = 'Active'; AutoExpandingArchiveEnabled = $true }), (& $script:qbox 'sales' 'SharedMailbox' 2 @{}))
    }
    if ($Identity) { return $script:boxes | Where-Object { [string]$_.PrimarySmtpAddress -eq $Identity } }
    if ($Filter -match "GrantSendOnBehalfTo -eq '(.+)'") { $dn = $Matches[1]; return $script:boxes | Where-Object { @($_.GrantSendOnBehalfTo | ForEach-Object { [string]$_ }) -contains $dn } }
    $script:boxes
}
function Get-User { [CmdletBinding()] param($Identity) [pscustomobject]@{ AuthenticationPolicy = $null } }
function Get-MailboxStatistics { [CmdletBinding()] param($Identity, [switch]$Archive, [switch]$IncludeSoftDeletedRecipients) if ($env:EX360_FAKE_QUOTAS) { return [pscustomobject]@{ TotalItemSize = [FakeId]::new($(if ($Archive) { '10 GB (10,737,418,240 bytes)' } else { '2 GB (2,147,483,648 bytes)' })); ItemCount = 50; TotalDeletedItemSize = [FakeId]::new('1 GB (1,073,741,824 bytes)'); DeletedItemCount = 3 } } [pscustomobject]@{ TotalItemSize = [FakeId]::new('1.2 GB'); ItemCount = 42; Extra = @{ 3 = 'z' } } }
function Get-CASMailbox { [CmdletBinding()] param($Identity) [pscustomobject]@{ OWAEnabled = $true; MAPIEnabled = $true; EwsEnabled = $true; ActiveSyncEnabled = $true; PopEnabled = $false; ImapEnabled = $false; SmtpClientAuthenticationDisabled = $null } }
function Get-InboxRule { [CmdletBinding()] param($Mailbox) }
function Get-MailboxPermission {
    [CmdletBinding()] param($Identity, $User)
    $rows = @(
        [pscustomobject]@{ Identity = 'alex'; Mailbox = 'alex@contoso.com'; User = [FakeId]::new('NT AUTHORITY\SELF'); AccessRights = @('FullAccess', 'ReadPermission'); IsInherited = $false; Deny = $false }
        [pscustomobject]@{ Identity = 'alex'; Mailbox = 'alex@contoso.com'; User = [FakeId]::new('megan@contoso.com'); AccessRights = @('FullAccess'); IsInherited = $false; Deny = $false }
        [pscustomobject]@{ Identity = 'sales'; Mailbox = 'sales@contoso.com'; User = [FakeId]::new('alex@contoso.com'); AccessRights = @('FullAccess'); IsInherited = $false; Deny = $false }
    ) | Where-Object { $_.Mailbox -eq $Identity }
    if ($User) { $rows = $rows | Where-Object { [string]$_.User -eq $User } }
    $rows
}
function Get-RecipientPermission {
    [CmdletBinding()] param($Identity, $Trustee, $ResultSize)
    $rows = @(
        [pscustomobject]@{ Identity = [FakeId]::new('alex'); Mailbox = 'alex@contoso.com'; Trustee = [FakeId]::new('NT AUTHORITY\SELF'); AccessRights = @('SendAs'); AccessControlType = 'Allow' }
        [pscustomobject]@{ Identity = [FakeId]::new('Sales'); Mailbox = 'sales@contoso.com'; Trustee = [FakeId]::new('alex@contoso.com'); AccessRights = @('SendAs'); AccessControlType = 'Allow' }
    )
    if ($Identity) { return $rows | Where-Object { $_.Mailbox -eq $Identity } }
    $rows | Where-Object { [string]$_.Trustee -eq $Trustee }
}
function Search-AdminAuditLog { [CmdletBinding()] param($StartDate, $EndDate, $ResultSize) [pscustomobject]@{ CmdletName = 'Set-Mailbox'; Caller = 'admin'; Parameters = @{ 1 = 'odd key' } } }
# Paged searches (SessionCommand ReturnLargeSet, the policy history): EX360_FAKE_AUDIT picks the shape. '' = one page
# of 2 records, 'big' = two pages of 5,000, 'fail' = the search throws. Records alternate the two Parameters shapes:
# name/value pairs (Exchange) and one text value (Purview). Each session pages until an empty page.
$script:auditSessions = @{}
function Search-UnifiedAuditLog { [CmdletBinding()] param($RecordType, $StartDate, $EndDate, $ResultSize, $Operations, $ObjectIds, $SessionId, $SessionCommand, $UserIds, $FreeText)
    if ($SessionCommand -eq 'ReturnLargeSet') {
        if ($env:EX360_FAKE_AUDIT -eq 'fail') { throw 'The audit search timed out.' }
        $page = [int]$script:auditSessions[[string]$SessionId]
        $script:auditSessions[[string]$SessionId] = $page + 1
        $pages = if ($env:EX360_FAKE_AUDIT -eq 'big') { 2 } else { 1 }
        $size = if ($env:EX360_FAKE_AUDIT -eq 'big') { 5000 } else { 2 }
        if ($page -ge $pages) { return }
        foreach ($i in 0..($size - 1)) {
            $k = $page * $size + $i
            $params = if ($k % 2) { '"-Identity P -Enabled False"' } else { '[{"Name":"Identity","Value":"P"},{"Name":"Enabled","Value":"False"}]' }
            $data = '{"Id":"id-' + $k + '","CreationTime":"2026-11-20T10:00:00","Operation":"Set-RetentionCompliancePolicy","UserId":"admin@contoso.com","ObjectId":"P","ResultStatus":"True","Parameters":' + $params + '}'
            [pscustomobject]@{ CreationDate = Get-Date; Identity = "rec-$k"; UserIds = 'admin@contoso.com'; Operations = 'Set-RetentionCompliancePolicy'; RecordType = 'SecurityComplianceCenterEXOCmdlet'; AuditData = $data }
        }
        return
    }
    [pscustomobject]@{ CreationDate = Get-Date; UserIds = 'admin'; Operations = 'Set-Mailbox'; RecordType = 'ExchangeAdmin'; AuditData = '{"CreationTime":"2026-11-20T10:00:00","Operation":"Set-Mailbox","UserId":"admin","ObjectId":"user1","ResultStatus":"True","Parameters":[{"Name":"Identity","Value":"user1"}]}' } }
function Get-OrganizationConfig { [CmdletBinding()] param() [pscustomobject]@{ Name = 'contoso'; DisplayName = 'Contoso' } }
function Get-AdminAuditLogConfig { [CmdletBinding()] param() [pscustomobject]@{ AdminAuditLogEnabled = $true; UnifiedAuditLogIngestionEnabled = $true } }
# Recipient properties: every mail-enabled recipient, not only mailboxes.
$script:recipients = @(
    [pscustomobject]@{ DisplayName = 'Alex Wilber'; PrimarySmtpAddress = [FakeId]::new('alex@contoso.com'); RecipientTypeDetails = 'UserMailbox'; EmailAddresses = @('SMTP:alex@contoso.com'); ExternalEmailAddress = $null; HiddenFromAddressListsEnabled = $false }
    [pscustomobject]@{ DisplayName = 'Sales'; PrimarySmtpAddress = [FakeId]::new('sales@contoso.com'); RecipientTypeDetails = 'SharedMailbox'; EmailAddresses = @('SMTP:sales@contoso.com'); ExternalEmailAddress = $null; HiddenFromAddressListsEnabled = $false }
    [pscustomobject]@{ DisplayName = 'Marketing'; PrimarySmtpAddress = [FakeId]::new('marketing@contoso.com'); RecipientTypeDetails = 'GroupMailbox'; EmailAddresses = @('SMTP:marketing@contoso.com'); ExternalEmailAddress = $null; HiddenFromAddressListsEnabled = $false }
    [pscustomobject]@{ DisplayName = 'All Staff'; PrimarySmtpAddress = [FakeId]::new('allstaff@contoso.com'); RecipientTypeDetails = 'MailUniversalDistributionGroup'; EmailAddresses = @('SMTP:allstaff@contoso.com'); ExternalEmailAddress = $null; HiddenFromAddressListsEnabled = $false }
    [pscustomobject]@{ DisplayName = 'Fabrikam Billing'; PrimarySmtpAddress = [FakeId]::new('billing@fabrikam.example'); RecipientTypeDetails = 'MailContact'; EmailAddresses = @('SMTP:billing@fabrikam.example'); ExternalEmailAddress = [FakeId]::new('SMTP:billing@fabrikam.example'); HiddenFromAddressListsEnabled = $false }
    [pscustomobject]@{ DisplayName = 'Pat Contractor'; PrimarySmtpAddress = [FakeId]::new('pat.contractor@contoso.com'); RecipientTypeDetails = 'MailUser'; EmailAddresses = @('SMTP:pat.contractor@contoso.com'); ExternalEmailAddress = [FakeId]::new('SMTP:pat@northwind.example'); HiddenFromAddressListsEnabled = $false }
)
function Get-Recipient { [CmdletBinding()] param($Identity, $ResultSize) $hit = $script:recipients | Where-Object { [string]$_.PrimarySmtpAddress -eq $Identity }; if (-not $hit) { throw "The operation couldn't be performed because object '$Identity' couldn't be found." }; $hit }
$script:members = @(
    [pscustomobject]@{ DisplayName = 'Alex Wilber'; PrimarySmtpAddress = [FakeId]::new('alex@contoso.com'); RecipientTypeDetails = 'UserMailbox' }
    [pscustomobject]@{ DisplayName = 'Sales'; PrimarySmtpAddress = [FakeId]::new('sales@contoso.com'); RecipientTypeDetails = 'SharedMailbox' }
)
$script:groupProps = @{ AcceptMessagesOnlyFromSendersOrMembers = @([FakeId]::new('Alex Wilber')); RequireSenderAuthenticationEnabled = $true; HiddenFromAddressListsEnabled = $false; GrantSendOnBehalfTo = @([FakeId]::new('Alex Wilber')); ManagedBy = @([FakeId]::new('Alex Wilber')) }
function Get-UnifiedGroup { [CmdletBinding()] param($Identity) [pscustomobject](@{ AccessType = 'Private'; AutoSubscribeNewMembers = $false } + $script:groupProps) }
function Get-UnifiedGroupLinks { [CmdletBinding()] param($Identity, $LinkType, $ResultSize) if ($LinkType -eq 'Owners') { $script:members[0] } else { $script:members } }
function Get-DistributionGroup { [CmdletBinding()] param($Identity) [pscustomobject](@{ MemberJoinRestriction = 'Closed'; MemberDepartRestriction = 'Closed' } + $script:groupProps) }
function Get-DistributionGroupMember { [CmdletBinding()] param($Identity, $ResultSize) $script:members }
function Get-DynamicDistributionGroup { [CmdletBinding()] param($Identity) [pscustomobject](@{ RecipientFilter = "RecipientType -eq 'UserMailbox'" } + $script:groupProps) }
function Get-DynamicDistributionGroupMember { [CmdletBinding()] param($Identity, $ResultSize) $script:members }
function Get-MailUser { [CmdletBinding()] param($Identity) [pscustomobject]@{ GrantSendOnBehalfTo = @() } }
# Admin roles, User roles, Role assignments and scopes, App access.
function Get-RoleGroup { [CmdletBinding()] param($ResultSize) [pscustomobject]@{ Name = 'Organization Management'; DisplayName = 'Organization Management'; Description = 'Org admins'; Roles = @([FakeId]::new('Mail Recipients')); Members = @([FakeId]::new('Adele Vance')); ManagedBy = @([FakeId]::new('Organization Management')); WhenChanged = '2026-10-02' } }
function Get-RoleAssignmentPolicy { [CmdletBinding()] param() [pscustomobject]@{ Name = 'Default Role Assignment Policy'; Description = 'Default'; IsDefault = $true; AssignedRoles = @([FakeId]::new('MyBaseOptions'), [FakeId]::new('MyVoiceMail')); WhenChanged = '2026-09-01' } }
function Get-ManagementRoleAssignment { [CmdletBinding()] param($ResultSize, $RoleAssigneeType) [pscustomobject]@{ Name = 'a1'; Role = [FakeId]::new('Mail Recipients'); RoleAssigneeName = 'Organization Management'; RoleAssigneeType = 'RoleGroup'; AssignmentMethod = 'Direct'; RecipientWriteScope = 'Organization'; CustomRecipientWriteScope = $null; CustomResourceScope = $null; Enabled = $true } }
function Get-ManagementScope { [CmdletBinding()] param() [pscustomobject]@{ Name = 'Sales users'; ScopeRestrictionType = 'RecipientScope'; RecipientFilter = "Department -eq 'Sales'"; RecipientRoot = $null; Exclusive = $false } }
function Get-ServicePrincipal { [CmdletBinding()] param() [pscustomobject]@{ DisplayName = 'Room booking app'; AppId = [guid]::Empty; ObjectId = [guid]::Empty } }
# A tenant with no application access policies answers with this error, not an empty list.
function Get-ApplicationAccessPolicy { [CmdletBinding()] param() throw "The operation couldn't be performed because object 'OU=contoso.onmicrosoft.com,OU=Microsoft Exchange Hosted Organizations,DC=namp220a009,DC=prod,DC=outlook,DC=com\*' couldn't be found on 'MN0P220A09DC003.namp220a009.prod.outlook.com'." }
# Purview (Security & Compliance) reads for Retention and hold policies. Locations are objects with both a Name and a
# DisplayName, as the real ones are, so one mailbox must stay one entry. EX360_FAKE_IPPS picks a shape:
#   premium-fails   Get-ComplianceCase -CaseType AdvancedEdiscovery is refused
#   detail-empty    Get-RetentionCompliancePolicy -DistributionDetail returns nothing for the first policy
class FakeLoc {
    [string]$Name
    [string]$DisplayName
    FakeLoc([string]$n, [string]$d) { $this.Name = $n; $this.DisplayName = $d }
    [string] ToString() { return $this.DisplayName }
}
function Connect-IPPSSession { [CmdletBinding()] param($AccessToken, $UserPrincipalName, $Organization) }
$script:policies = @(
    [pscustomobject]@{ Name = 'Keep all mail 7 years'; Guid = [guid]'5c1a2b3c-0000-4000-8000-000000000a01'; Enabled = $true; Mode = 'Enforce'; DistributionStatus = 'Success'; RestrictiveRetention = $false; CreatedBy = 'admin'; WhenChanged = '2026-11-01'; ExchangeLocation = @(); ExchangeLocationException = @() }
    [pscustomobject]@{ Name = 'Teams test'; Guid = [guid]'7d2e4f5a-0000-4000-8000-000000000b02'; Enabled = $true; Mode = 'TestWithoutNotifications'; DistributionStatus = 'Success'; RestrictiveRetention = $false; CreatedBy = 'admin'; WhenChanged = '2026-11-02'; ExchangeLocation = @(); ExchangeLocationException = @() }
)
function Get-RetentionCompliancePolicy {
    [CmdletBinding()] param($Identity, [switch]$DistributionDetail)
    if (-not $Identity) { return $script:policies }
    $p = $script:policies | Where-Object { [string]$_.Guid -eq $Identity }
    if ($DistributionDetail -and $env:EX360_FAKE_IPPS -eq 'detail-empty' -and $p.Name -eq 'Keep all mail 7 years') { return }
    $c = $p.PSObject.Copy()
    if ($DistributionDetail) {
        $c.ExchangeLocation = @([FakeLoc]::new('All', 'All'))
        $c.ExchangeLocationException = @([FakeLoc]::new('sales', 'Sales mailbox'))
    }
    $c
}
function Get-RetentionComplianceRule { [CmdletBinding()] param($Policy) [pscustomobject]@{ Name = 'Keep all mail 7 years'; Policy = [guid]'5c1a2b3c-0000-4000-8000-000000000a01'; RetentionDuration = 2555; RetentionComplianceAction = 'Keep'; ExpirationDateOption = 'CreationAgeInDays'; PublishComplianceTag = $null; ApplyComplianceTag = $null; ContentMatchQuery = '' } }
function Get-AppRetentionCompliancePolicy {
    [CmdletBinding()] param($Identity, [switch]$DistributionDetail)
    $p = [pscustomobject]@{ Name = 'Copilot 1 year'; Guid = [guid]'9a9a9a9a-0000-4000-8000-000000000c03'; Enabled = $true; Mode = 'Enforce'; DistributionStatus = 'Success'; RestrictiveRetention = $false; CreatedBy = 'admin'; WhenChanged = '2026-11-03'; Applications = @('User:M365Copilot'); ExchangeLocation = @([FakeLoc]::new('All', 'All')) }
    $p
}
function Get-AppRetentionComplianceRule { [CmdletBinding()] param() [pscustomobject]@{ Name = 'Copilot rule'; Policy = [guid]'9a9a9a9a-0000-4000-8000-000000000c03'; RetentionDuration = 365; RetentionComplianceAction = 'Keep' } }
function Get-ComplianceTag { [CmdletBinding()] param() [pscustomobject]@{ Name = 'HR record'; Guid = [guid]'11111111-0000-4000-8000-000000000d04'; RetentionAction = 'Keep'; RetentionDuration = 2555; RetentionType = 'TaggedAgeInDays'; IsRecordLabel = $true; Regulatory = $false } }
function Get-AdaptiveScope { [CmdletBinding()] param() }
function Get-ComplianceCase {
    [CmdletBinding()] param($Identity, $CaseType)
    if ($CaseType -eq 'AdvancedEdiscovery') {
        if ($env:EX360_FAKE_IPPS -eq 'premium-fails') { throw 'You are not licensed for eDiscovery Premium.' }
        return [pscustomobject]@{ Name = 'Premium case'; Identity = [guid]'22222222-0000-4000-8000-000000000e05'; Status = 'Active' }
    }
    [pscustomobject]@{ Name = 'Contoso v. Fabrikam'; Identity = [guid]'33333333-0000-4000-8000-000000000f06'; Status = 'Active' }
    # premium-in-both: the standard list also returns the Premium case, as the real cmdlet may.
    if ($env:EX360_FAKE_IPPS -eq 'premium-in-both') { [pscustomobject]@{ Name = 'Premium case'; Identity = [guid]'22222222-0000-4000-8000-000000000e05'; Status = 'Active'; CaseType = 'AdvancedEdiscovery' } }
}
function Get-CaseHoldPolicy {
    [CmdletBinding()] param($Identity, $Case, [switch]$DistributionDetail)
    if (-not $Case -and -not $Identity) { throw 'Please specify a policy or a case id.' }
    $name = if ([string]$Case -like '2222*') { 'Premium hold' } else { 'Standard hold' }
    [pscustomobject]@{ Name = $name; Guid = [guid]::NewGuid(); CaseId = [string]$Case; Enabled = $true; DistributionStatus = 'Success'; ExchangeLocation = @([FakeLoc]::new('megan', 'Megan Bowen')); SharePointLocation = @(); PublicFolderLocation = @() }
}
function Get-CaseHoldRule {
    [CmdletBinding()] param($Identity, $Policy)
    if (-not $Policy -and -not $Identity) { throw 'Please specify a policy.' }
    [pscustomobject]@{ Name = 'rule'; Policy = [string]$Policy; ContentMatchQuery = 'subject:merger'; Disabled = $false }
}
