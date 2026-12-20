// Contoso demo data for Lockouts and quarantine, Mail clients and devices, and Messaging apps (EX360_DEMO=1 and tests).
// Fictional people and devices. The shapes match what server/lockouts.mjs returns.
const MEGAN = 'aaaaaaaa-0000-4000-8000-000000000001';
const ADELE = 'aaaaaaaa-0000-4000-8000-000000000010';
const E5 = 'aaaaaaaa-0000-4000-8000-0000000000e5';
const ok = value => ({ ok: true, value });
const now = '2026-11-27T18:00:00Z';

export function demoLockouts() {
  return {
    ok: true, source: 'demo', readAt: now,
    user: ok({ id: MEGAN, displayName: 'Megan Bowen', userPrincipalName: 'megan.bowen@contoso.com', mail: 'megan.bowen@contoso.com', proxyAddresses: ['SMTP:megan.bowen@contoso.com', 'smtp:megan@contoso.com'], accountEnabled: true, userType: 'Member', createdDateTime: '2024-02-01T09:00:00Z', securityIdentifier: 'S-1-12-1-2863311530-1073741824-128-16777216', onPremisesSyncEnabled: null }),
    userExtra: ok({ id: MEGAN, signInSessionsValidFromDateTime: '2024-02-01T09:00:00Z', lastPasswordChangeDateTime: '2026-10-02T08:00:00Z', passwordPolicies: 'None', assignedLicenses: [{ skuId: E5 }], licenseAssignmentStates: [{ skuId: E5, state: 'Active', error: 'None', assignedByGroup: null }] }),
    passwordProfile: ok({ id: MEGAN, passwordProfile: { forceChangePasswordNextSignIn: false } }),
    licenses: ok([{ skuId: E5, skuPartNumber: 'SPE_E5', servicePlans: [{ servicePlanName: 'EXCHANGE_S_ENTERPRISE', provisioningStatus: 'Success', appliesTo: 'User' }, { servicePlanName: 'EXCHANGE_S_FOUNDATION', provisioningStatus: 'Success', appliesTo: 'Company' }] }]),
    domain: ok({ id: 'contoso.com', passwordValidityPeriodInDays: 2147483647, passwordNotificationWindowInDays: 14 }),
    skus: ok([{ skuId: E5, skuPartNumber: 'SPE_E5', capabilityStatus: 'Enabled', appliesTo: 'User' }]),
    risk: ok({ id: MEGAN, riskLevel: 'none', riskState: 'remediated' }),
    registration: ok({ id: MEGAN, isMfaCapable: true, isMfaRegistered: true, isSsprCapable: true, isSsprEnabled: true, methodsRegistered: ['microsoftAuthenticatorPush', 'mobilePhone'] }),
    signIns: ok([
      { id: 's1', createdDateTime: '2026-11-27T16:02:00Z', appDisplayName: 'Office 365 Exchange Online', clientAppUsed: 'Mobile Apps and Desktop clients', deviceDetail: { displayName: 'MEGAN-LT', operatingSystem: 'Windows 11' }, status: { errorCode: 53000, failureReason: 'Device is not in required device state: compliant.' }, appliedConditionalAccessPolicies: [{ displayName: 'Require compliant device for Exchange', result: 'failure' }] },
      { id: 's2', createdDateTime: '2026-11-27T15:40:00Z', appDisplayName: 'Microsoft Outlook', clientAppUsed: 'Mobile Apps and Desktop clients', deviceDetail: { displayName: 'MEGAN-LT', operatingSystem: 'Windows 11' }, status: { errorCode: 0 } },
      { id: 's3', createdDateTime: '2026-11-27T15:39:00Z', appDisplayName: 'Microsoft Outlook', clientAppUsed: 'Mobile Apps and Desktop clients', deviceDetail: { displayName: 'MEGAN-LT', operatingSystem: 'Windows 11' }, status: { errorCode: 50074 } },
    ]),
    backgroundSignIns: ok([
      { id: 'b1', createdDateTime: '2026-11-27T17:30:00Z', appDisplayName: 'Microsoft Outlook', clientAppUsed: 'Mobile Apps and Desktop clients', deviceDetail: { operatingSystem: 'iOS 19' }, status: { errorCode: 0 } },
      { id: 'b2', createdDateTime: '2026-11-27T11:00:00Z', appDisplayName: 'Microsoft Outlook', clientAppUsed: 'Mobile Apps and Desktop clients', deviceDetail: { operatingSystem: 'iOS 19' }, status: { errorCode: 50173, failureReason: 'The provided grant has expired due to it being revoked.' } },
    ]),
    owned: ok([{ id: 'e1', deviceId: 'aaaaaaaa-0000-4000-8000-000000000002', displayName: 'MEGAN-LT', operatingSystem: 'Windows', accountEnabled: true, trustType: 'AzureAd', approximateLastSignInDateTime: now }]),
    registered: ok([{ id: 'e2', deviceId: 'aaaaaaaa-0000-4000-8000-000000000003', displayName: "Megan's iPhone", operatingSystem: 'iOS', accountEnabled: true, trustType: 'Workplace', approximateLastSignInDateTime: now }]),
    managed: ok([{ id: 'aaaaaaaa-0000-4000-8000-000000000004', deviceName: 'MEGAN-LT', operatingSystem: 'Windows', osVersion: '10.0.26100', complianceState: 'noncompliant', managementState: 'managed', lastSyncDateTime: now, azureADDeviceId: 'aaaaaaaa-0000-4000-8000-000000000002', managedDeviceOwnerType: 'company', jailBroken: 'False', partnerReportedThreatState: 'secured', exchangeAccessState: 'allowed', exchangeAccessStateReason: 'compliant', deviceActionResults: [] }]),
    apps: ok([{ appIdentifier: { bundleId: 'com.microsoft.Office.Outlook' }, deviceName: "Megan's iPhone", flaggedReasons: [] }]),
    reports: ok([{ id: ADELE, displayName: 'Adele Vance', userPrincipalName: 'adele.vance@contoso.com', mail: 'adele.vance@contoso.com', proxyAddresses: ['SMTP:adele.vance@contoso.com'], securityIdentifier: 'S-1-12-1-2863311530-1073741824-128-268435456' }]),
    orgNoncompliant: ok([{ id: 'aaaaaaaa-0000-4000-8000-000000000004', deviceName: 'MEGAN-LT', userPrincipalName: 'megan.bowen@contoso.com', userId: MEGAN, complianceState: 'noncompliant', operatingSystem: 'Windows', lastSyncDateTime: now }, { id: 'aaaaaaaa-0000-4000-8000-000000000030', deviceName: 'ADELE-PC', userPrincipalName: 'adele.vance@contoso.com', userId: ADELE, complianceState: 'noncompliant', operatingSystem: 'Windows', lastSyncDateTime: now }]),
    orgRisky: ok([]),
    health: ok([]),
    orgSignInBlocks: ok([{ id: 'o1', userId: ADELE, userPrincipalName: 'adele.vance@contoso.com', appDisplayName: 'Office 365 Exchange Online', status: { errorCode: 50053, failureReason: 'Account is locked because user tried to sign in too many times with an incorrect user ID or password.' }, createdDateTime: '2026-11-27T17:10:00Z' }]),
    devicesMine: ok([{ Timestamp: now, DeviceId: 'mde01', DeviceName: 'megan-lt.contoso.com', OSPlatform: 'Windows11', AadDeviceId: 'aaaaaaaa-0000-4000-8000-000000000002', LoggedOnUsers: '[{"UserName":"megan.bowen","DomainName":"AzureAD","Sid":"S-1-12-1-2863311530-1073741824-128-16777216"}]', MitigationStatus: '', OnboardingStatus: 'Onboarded', SensorHealthState: 'Active' }]),
    devicesOrg: ok([{ Timestamp: now, DeviceId: 'mde02', DeviceName: 'adele-pc.contoso.com', OSPlatform: 'Windows11', AadDeviceId: '', LoggedOnUsers: '[{"UserName":"adele.vance","DomainName":"AzureAD","Sid":"S-1-12-1-2863311530-1073741824-128-268435456"}]', MitigationStatus: 'Isolated' }]),
    containedHunt: ok([]),
    logonFailures: ok([]),
    exchange: {
      recipient: ok([{ RecipientTypeDetails: 'UserMailbox', PrimarySmtpAddress: 'megan.bowen@contoso.com' }]),
      orgConfig: ok([{ EwsEnabled: null, EwsApplicationAccessPolicy: null, EwsAllowList: [], EwsBlockList: [], AutoExpandingArchiveEnabled: false }]),
      restricted: ok([]),
      cas: ok([{ OWAEnabled: true, MAPIEnabled: true, OneWinNativeOutlookEnabled: true, MacOutlookEnabled: true, ActiveSyncEnabled: true, OutlookMobileEnabled: true, EwsEnabled: true, PopEnabled: false, ImapEnabled: false, SmtpClientAuthenticationDisabled: null, ActiveSyncAllowedDeviceIDs: [], ActiveSyncBlockedDeviceIDs: [] }]),
      transport: ok([{ SmtpClientAuthenticationDisabled: true }]),
      quota: ok([{ TotalItemSize: '42.5 GB (45,634,027,520 bytes)', TotalDeletedItemSize: '1.2 GB (1,288,490,188 bytes)', ProhibitSendQuota: '49 GB (52,613,349,376 bytes)', ProhibitSendReceiveQuota: '50 GB (53,687,091,200 bytes)', RecoverableItemsQuota: '30 GB (32,212,254,720 bytes)', ArchiveStatus: 'None', ArchiveQuota: '', AutoExpandingArchiveEnabled: false, ArchiveSize: '' }]),
      devices: ok([{ FriendlyName: "Megan's Pixel", DeviceId: 'EAS01', DeviceModel: 'Pixel 9', DeviceOS: 'Android 16', DeviceType: 'Android', ClientType: 'EAS', DeviceAccessState: 'Quarantined', DeviceAccessStateReason: 'Global', FirstSyncTime: '2026-11-26T09:00:00Z' }, { FriendlyName: "Megan's iPhone", DeviceId: 'OUT01', DeviceModel: 'iPhone 16', DeviceOS: 'iOS 19', DeviceType: 'Outlook', ClientType: 'Outlook', DeviceAccessState: 'Allowed', DeviceAccessStateReason: 'Global', FirstSyncTime: '2026-10-01T09:00:00Z' }]),
      stats: ok([{ DeviceId: 'EAS01', DeviceFriendlyName: "Megan's Pixel", DeviceModel: 'Pixel 9', Status: 'DeviceDiscovery', DeviceWipeRequestTime: '', DeviceWipeSentTime: '', DeviceWipeAckTime: '', AccountOnlyDeviceWipeRequestTime: '', AccountOnlyDeviceWipeSentTime: '', AccountOnlyDeviceWipeAckTime: '' }]),
      abq: ok([{ DefaultAccessLevel: 'Quarantine', AdminMailRecipients: [] }]),
      rules: ok([{ Name: 'Outlook for iOS and Android', Characteristic: 'DeviceModel', QueryString: 'Outlook for iOS and Android', AccessLevel: 'Allow' }]),
      failedOut: ok([]),
    },
    exchangeOrg: {
      orgRestricted: ok([]),
      orgDevices: ok([{ UserDisplayName: 'Adele Vance', FriendlyName: 'Galaxy S25', DeviceId: 'EAS02', ClientType: 'EAS', DeviceAccessState: 'Quarantined', DeviceAccessStateReason: 'Global', FirstSyncTime: '2026-11-25T09:00:00Z' }]),
    },
  };
}

// Email apps usage cells name the app version the report saw ("Outlook M365", "Undetermined"); empty means not used.
export function demoMailClients(period = 'D30') {
  const l = demoLockouts();
  return {
    ok: true, source: 'demo', period,
    signIns: ok([
      { createdDateTime: '2026-11-27T15:40:00Z', appDisplayName: 'Microsoft Outlook', resourceDisplayName: 'Office 365 Exchange Online', clientAppUsed: 'Mobile Apps and Desktop clients', deviceDetail: { displayName: 'MEGAN-LT', operatingSystem: 'Windows 11', isManaged: true, isCompliant: false, trustType: 'Azure AD joined' }, status: { errorCode: 0 } },
      { createdDateTime: '2026-11-27T12:10:00Z', appDisplayName: 'Outlook Mobile', resourceDisplayName: 'Office 365 Exchange Online', clientAppUsed: 'Mobile Apps and Desktop clients', deviceDetail: { displayName: '', deviceId: '', operatingSystem: 'iOS 19' }, status: { errorCode: 0 } },
      { createdDateTime: '2026-11-26T09:00:00Z', appDisplayName: 'Exchange ActiveSync', clientAppUsed: 'Exchange ActiveSync', deviceDetail: { operatingSystem: 'Android' }, status: { errorCode: 0 } },
    ]),
    usage: ok([{ 'Report Refresh Date': '2026-11-26', 'User Principal Name': 'megan.bowen@contoso.com', 'Display Name': 'Megan Bowen', 'Last Activity Date': '2026-11-26', 'Outlook For Windows': 'Outlook M365', 'Outlook For Mobile': 'Undetermined', 'Outlook For Web': 'Undetermined', 'Other For Mobile': 'Undetermined', 'Mail For Mac': '', 'Outlook For Mac': '', 'POP3 App': '', 'IMAP4 App': '', 'SMTP App': '' }]),
    concealed: ok({ displayConcealedNames: false }),
    managed: l.managed,
    detected: ok([{ id: 'aaaaaaaa-0000-4000-8000-000000000004', deviceName: 'MEGAN-LT', apps: [{ displayName: 'Microsoft Outlook', version: '16.0.18129' }, { displayName: 'Outlook (new)', version: '1.2025.1112' }, { displayName: 'Notepad++', version: '8.7' }, { displayName: 'Zoom for Outlook', version: '1.4' }] }]),
    apps: l.apps,
    devices: { ok: true, value: l.exchange.devices.value.map(d => ({ name: d.FriendlyName, deviceId: d.DeviceId, model: d.DeviceModel, os: d.DeviceOS, type: d.DeviceType, app: d.ClientType, access: d.DeviceAccessState, reason: d.DeviceAccessStateReason, firstSync: d.FirstSyncTime, changed: '' })) },
  };
}

export function demoEmailApps(period = 'D30') {
  const counts = { 'Report Refresh Date': '2026-11-26', 'Mail For Mac': '1', 'Outlook For Mac': '2', 'Outlook For Windows': '18', 'Outlook For Mobile': '14', 'Other For Mobile': '3', 'Outlook For Web': '21', 'POP3 App': '0', 'IMAP4 App': '1', 'SMTP App': '2', 'Report Period': period.slice(1) };
  const empty = { 'Mail For Mac': '', 'Outlook For Mac': '', 'Outlook For Windows': '', 'Outlook For Mobile': '', 'Other For Mobile': '', 'Outlook For Web': '', 'POP3 App': '', 'IMAP4 App': '', 'SMTP App': '' };
  const users = [
    { 'Report Refresh Date': '2026-11-26', 'User Principal Name': 'megan.bowen@contoso.com', 'Display Name': 'Megan Bowen', 'Is Deleted': 'False', 'Last Activity Date': '2026-11-26', ...empty, 'Outlook For Windows': 'Outlook M365', 'Outlook For Mobile': 'Undetermined', 'Outlook For Web': 'Undetermined', 'Other For Mobile': 'Undetermined' },
    { 'Report Refresh Date': '2026-11-26', 'User Principal Name': 'adele.vance@contoso.com', 'Display Name': 'Adele Vance', 'Is Deleted': 'False', 'Last Activity Date': '2026-11-25', ...empty, 'Outlook For Mac': 'Undetermined', 'IMAP4 App': 'Undetermined' },
    { 'Report Refresh Date': '2026-11-26', 'User Principal Name': 'scanner@contoso.com', 'Display Name': 'Scanner', 'Is Deleted': 'False', 'Last Activity Date': '2026-11-24', ...empty, 'SMTP App': 'Undetermined' },
  ];
  return {
    ok: true, source: 'demo', period,
    apps: ok([counts]),
    versions: ok([{ 'Report Refresh Date': '2026-11-26', 'Outlook M365': '16', 'Outlook 2019': '1', 'Outlook 2016': '1', 'Outlook 2013': '0', 'Undetermined': '0', 'Report Period': period.slice(1) }]),
    users: ok(users),
    concealed: ok({ displayConcealedNames: false }),
  };
}
