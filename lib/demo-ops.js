// Demo data for the read-only operations views (GET /api/ops?area=...). Fictional: contoso.com and
// fabrikam.example, the same sample names the rest of Ex360's demo mode uses. Shaped exactly like the
// { commands: [...] } bundle server/Invoke-Ex360Command.ps1 returns for mode 'ops' and 'alerts'.

const ok = (name, value) => ({ name, ok: true, value });
const bundle = commands => ({ ok: true, source: 'demo', commands });

export const DEMO_OPS = {
  legacy: bundle([
    ok('org', [{ EwsEnabled: true, EwsApplicationAccessPolicy: 'EnforceAllowList', EwsAllowedAppIDs: ['d3590ed6-52b3-4102-aeff-aad2292ab01c', '2f4a1c8e-6b0d-4e2a-9f11-7a3c5e8b9d02'], EwsBlockList: [], RejectDirectSend: false, OAuth2ClientProfileEnabled: true, DefaultAuthenticationPolicy: 'Block Basic Auth' }]),
    ok('transport', [{ SmtpClientAuthenticationDisabled: true, AllowLegacyTLSClients: false }]),
    ok('auth', [{ Name: 'Block Basic Auth', AllowBasicAuthSmtp: false, AllowBasicAuthPop: false, AllowBasicAuthImap: false, AllowBasicAuthWebServices: false }, { Name: 'Scanner exception', AllowBasicAuthSmtp: true, AllowBasicAuthPop: false, AllowBasicAuthImap: false, AllowBasicAuthWebServices: false }]),
    ok('mailboxes', [
      { Name: 'Scanner Floor 3', PrimarySmtpAddress: 'scanner3@contoso.com', SmtpClientAuthenticationDisabled: false, EwsEnabled: true, PopEnabled: false, ImapEnabled: false },
      { Name: 'Payroll App', PrimarySmtpAddress: 'payroll-app@contoso.com', SmtpClientAuthenticationDisabled: false, EwsEnabled: true, PopEnabled: false, ImapEnabled: false },
      { Name: 'Help Desk', PrimarySmtpAddress: 'helpdesk@contoso.com', SmtpClientAuthenticationDisabled: null, EwsEnabled: true, PopEnabled: false, ImapEnabled: true },
    ]),
    ok('relay', [{ Name: 'Printers relay', Enabled: true, RequireTls: true, RestrictDomainsToIPAddresses: true, TlsSenderCertificateName: '', SenderIPAddresses: ['203.0.113.10'] }]),
  ]),
  dkim: bundle([
    ok('dkim', [
      { Domain: 'contoso.com', Enabled: true, Status: 'Valid', Selector1KeySize: 2048, Selector2KeySize: 2048, SelectorBeforeRotateOnDate: 'selector1', SelectorAfterRotateOnDate: 'selector2', RotateOnDate: '2026-03-02T09:00:00Z', KeyCreationTime: '2025-03-01T09:00:00Z', LastChecked: '2026-11-27T22:10:00Z' },
      { Domain: 'fabrikam.example', Enabled: true, Status: 'Valid', Selector1KeySize: 1024, Selector2KeySize: 1024, SelectorBeforeRotateOnDate: 'selector1', SelectorAfterRotateOnDate: 'selector1', RotateOnDate: '2023-06-14T09:00:00Z', KeyCreationTime: '2023-06-14T09:00:00Z', LastChecked: '2026-11-27T22:10:00Z' },
      { Domain: 'contoso.onmicrosoft.com', Enabled: true, Status: 'Valid', Selector1KeySize: 2048, Selector2KeySize: 2048, SelectorBeforeRotateOnDate: 'selector1', SelectorAfterRotateOnDate: 'selector1', RotateOnDate: '2026-01-10T09:00:00Z', KeyCreationTime: '2026-01-10T09:00:00Z', LastChecked: '2026-11-27T22:10:00Z' },
    ]),
  ]),
  defender: bundle([
    ok('senders', [
      { Value: 'newsletter@fabrikam.example', Action: 'Allow', ExpirationDate: '', Notes: 'Marketing asked', LastModifiedDateTime: '2026-02-11T10:00:00Z', ModifiedBy: 'admin@contoso.com', LastUsedDate: '2026-04-01T08:00:00Z', SubmissionID: '' },
      { Value: 'badactor.example', Action: 'Block', ExpirationDate: '2027-01-15T00:00:00Z', Notes: 'Phish campaign Oct', LastModifiedDateTime: '2026-10-16T14:00:00Z', ModifiedBy: 'secops@contoso.com', LastUsedDate: '2026-11-20T08:00:00Z', SubmissionID: '' },
    ]),
    ok('urls', [{ Value: '*.lure.example/*', Action: 'Block', ExpirationDate: '', Notes: 'Credential phish', LastModifiedDateTime: '2026-10-16T14:05:00Z', ModifiedBy: 'secops@contoso.com', LastUsedDate: '2026-11-25T08:00:00Z', SubmissionID: '' }]),
    ok('files', []),
    ok('spoof', [{ SpoofedUser: 'contoso.com', SendingInfrastructure: 'mailer.fabrikam.example', SpoofType: 'Internal', Action: 'Allow' }]),
    ok('submissionPolicy', [{ EnableReportToMicrosoft: true, ReportJunkToCustomizedAddress: true, ReportPhishToCustomizedAddress: true, ReportNotJunkToCustomizedAddress: true, ReportJunkAddresses: ['phish@contoso.com'], ReportPhishAddresses: ['phish@contoso.com'], EnableThirdPartyAddress: false, ThirdPartyReportAddresses: [], EnableUserEmailNotification: true }]),
    ok('submissionRule', [{ Name: 'DefaultReportSubmissionRule', State: 'Enabled', SentTo: ['phish@contoso.com'] }]),
    ok('restricted', [{ SenderAddress: 'pat.lee@contoso.com', Reason: 'OutboundSpamLimitExceeded', CreatedDatetime: '2026-11-27T16:42:00Z', ChangedDatetime: '2026-11-27T16:42:00Z' }]),
  ]),
  alerts: bundle([
    ok('alertPolicies', [
      { Name: 'User restricted from sending email', Category: 'ThreatManagement', Severity: 'High', Disabled: false, IsSystemRule: true, NotifyUser: ['TenantAdmins'], AggregationType: 'None', ThreatType: '' },
      { Name: 'Suspicious email forwarding activity', Category: 'ThreatManagement', Severity: 'Medium', Disabled: false, IsSystemRule: true, NotifyUser: ['TenantAdmins'], AggregationType: 'None', ThreatType: '' },
      { Name: 'Creation of forwarding/redirect rule', Category: 'ThreatManagement', Severity: 'Informational', Disabled: false, IsSystemRule: true, NotifyUser: ['TenantAdmins'], AggregationType: 'None', ThreatType: '' },
      { Name: 'Mail flow rule changed', Category: 'MailFlow', Severity: 'Medium', Disabled: true, IsSystemRule: false, NotifyUser: ['secops@contoso.com'], AggregationType: 'None', ThreatType: '' },
    ]),
  ]),
  migration: bundle([
    ok('users', [
      { Identity: 'ana.gomez@contoso.com', BatchId: 'Wave2-Finance', Status: 'Synced', StatusSummary: 'Synced', SyncedItemCount: 48210, SkippedItemCount: 0, TotalItemsInSourceMailboxCount: 48210, BytesTransferred: '6.1 GB', DataConsistencyScore: 'Perfect', LastSuccessfulSyncTimestamp: '2026-11-28T03:12:00Z', Error: '' },
      { Identity: 'raj.patel@contoso.com', BatchId: 'Wave2-Finance', Status: 'Syncing', StatusSummary: 'StalledDueToTarget_Processor', SyncedItemCount: 30120, SkippedItemCount: 0, TotalItemsInSourceMailboxCount: 61002, BytesTransferred: '3.4 GB', DataConsistencyScore: 'Good', LastSuccessfulSyncTimestamp: '2026-11-27T21:40:00Z', Error: '' },
      { Identity: 'li.chen@contoso.com', BatchId: 'Wave2-Finance', Status: 'Failed', StatusSummary: 'Failed', SyncedItemCount: 0, SkippedItemCount: 0, TotalItemsInSourceMailboxCount: 22014, BytesTransferred: '0 B', DataConsistencyScore: '', LastSuccessfulSyncTimestamp: '', Error: 'MigrationPermanentException: The user does not have a valid Exchange Online license.' },
      { Identity: 'sam.ortiz@contoso.com', BatchId: 'Wave2-Finance', Status: 'Synced', StatusSummary: 'Synced', SyncedItemCount: 19877, SkippedItemCount: 14, TotalItemsInSourceMailboxCount: 19891, BytesTransferred: '2.2 GB', DataConsistencyScore: 'Investigate', LastSuccessfulSyncTimestamp: '2026-11-28T02:55:00Z', Error: '' },
    ]),
    ok('moves', [
      { DisplayName: 'Raj Patel', StatusDetail: 'StalledDueToTarget_Processor', PercentComplete: 47, BadItemsEncountered: 0, LargeItemsEncountered: 0, TotalMailboxSize: '7.2 GB', BytesTransferred: '3.4 GB', Message: 'The move is waiting because the target server is busy.' },
      { DisplayName: 'Sam Ortiz', StatusDetail: 'AutoSuspended', PercentComplete: 95, BadItemsEncountered: 14, LargeItemsEncountered: 0, TotalMailboxSize: '2.3 GB', BytesTransferred: '2.2 GB', Message: 'Synced; waiting for completion.' },
    ]),
  ]),
  hybrid: bundle([
    ok('onPremOrg', [{ Name: 'HybridOnPremisesOrganization', HybridDomains: ['contoso.com'], InboundConnector: 'Inbound from 1f2e…', OutboundConnector: 'Outbound to 1f2e…', OrganizationRelationship: 'O365 to On-premises - 1f2e…' }]),
    ok('orgRelationships', [{ Name: 'O365 to On-premises - 1f2e…', Enabled: true, DomainNames: ['contoso.com'], FreeBusyAccessEnabled: true, FreeBusyAccessLevel: 'LimitedDetails', TargetApplicationUri: 'FYDIBOHF25SPDLT.contoso.com', TargetAutodiscoverEpr: 'https://autodiscover.contoso.com/autodiscover/autodiscover.svc/WSSecurity', MailboxMoveEnabled: false, MailboxMoveCapability: '' }]),
    ok('intraOrg', [{ Name: 'HybridIOC - 1f2e…', Enabled: true, TargetAddressDomains: ['contoso.com'], DiscoveryEndpoint: 'https://autodiscover.contoso.com/autodiscover/autodiscover.svc' }]),
    ok('inbound', [{ Name: 'Inbound from 1f2e…', Enabled: true, RequireTls: true, TlsSenderCertificateName: 'mail.contoso.com', SenderDomains: ['*'] }]),
    ok('outbound', [{ Name: 'Outbound to 1f2e…', Enabled: true, SmartHosts: ['mail.contoso.com'], TlsSettings: 'DomainValidation', TlsDomain: 'mail.contoso.com', RouteAllMessagesViaOnPremises: false, RecipientDomains: ['contoso.com'] }]),
    ok('routingDomains', [{ Name: 'contoso.mail.onmicrosoft.com', DomainName: 'contoso.mail.onmicrosoft.com', DomainType: 'Authoritative' }]),
    ok('endpoints', [{ Identity: 'Hybrid Migration Endpoint - EWS (Default Web Site)', EndpointType: 'ExchangeRemoteMove', RemoteServer: 'mail.contoso.com' }]),
    ok('oauth', [{ OAuth2ClientProfileEnabled: true }]),
  ]),
  history: bundle([
    ok('searches', [
      { JobId: 'aaaaaaaa-0000-4000-8000-0000000000b1', ReportTitle: 'Invoices from fabrikam 60 days', ReportType: 'MessageTrace', Status: 'Done', SubmitDate: '2026-11-26T15:02:00Z', StartDate: '2026-09-27T00:00:00Z', EndDate: '2026-11-26T00:00:00Z', Rows: 412, NotifyAddress: ['admin@contoso.com'] },
      { JobId: 'aaaaaaaa-0000-4000-8000-0000000000b2', ReportTitle: 'DLP hits Q3', ReportType: 'DLP', Status: 'NotStarted', SubmitDate: '2026-11-28T01:15:00Z', StartDate: '2026-07-01T00:00:00Z', EndDate: '2026-09-30T00:00:00Z', Rows: 0, NotifyAddress: ['secops@contoso.com'] },
    ]),
  ]),
};
