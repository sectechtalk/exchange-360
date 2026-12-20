// Organization > Threat policies. Pure functions shared by the browser, the server and the tests.
//
// The rail mirrors Microsoft Defender portal > Email & collaboration > Policies & rules > Threat policies:
//   Policies: Anti-phishing, Anti-spam, Anti-malware, Safe Attachments, Safe Links
//   Rules:    Tenant Allow/Block Lists (one page per tab), Email authentication settings, Advanced delivery,
//             Enhanced filtering, Quarantine policies
// Each page reads GET /api/threat?area=<area>. The server runs Exchange Online PowerShell in mode 'threat', read-only:
// every object comes back with every property, so a row's flyout can show the settings the portal shows, then the
// ones only PowerShell has, related policies and rules, admin audit log changes (90 days) and the PowerShell itself.

export const AUDIT_DAYS = 90;

// What each area reads. `nouns` are the cmdlet nouns searched in the admin audit log for changes.
export const THREAT_AREAS = {
  antiphish: {
    reads: ['Get-AntiPhishPolicy', 'Get-AntiPhishRule', 'Get-EOPProtectionPolicyRule', 'Get-ATPProtectionPolicyRule'],
    nouns: ['AntiPhishPolicy', 'AntiPhishRule'],
  },
  antispam: {
    reads: ['Get-HostedContentFilterPolicy', 'Get-HostedContentFilterRule', 'Get-HostedConnectionFilterPolicy', 'Get-HostedOutboundSpamFilterPolicy', 'Get-HostedOutboundSpamFilterRule', 'Get-EOPProtectionPolicyRule'],
    nouns: ['HostedContentFilterPolicy', 'HostedContentFilterRule', 'HostedConnectionFilterPolicy', 'HostedOutboundSpamFilterPolicy', 'HostedOutboundSpamFilterRule'],
  },
  antimalware: {
    reads: ['Get-MalwareFilterPolicy', 'Get-MalwareFilterRule', 'Get-EOPProtectionPolicyRule'],
    nouns: ['MalwareFilterPolicy', 'MalwareFilterRule'],
  },
  safeattach: {
    reads: ['Get-SafeAttachmentPolicy', 'Get-SafeAttachmentRule', 'Get-ATPProtectionPolicyRule', 'Get-AtpPolicyForO365'],
    nouns: ['SafeAttachmentPolicy', 'SafeAttachmentRule', 'AtpPolicyForO365'],
  },
  safelinks: {
    reads: ['Get-SafeLinksPolicy', 'Get-SafeLinksRule', 'Get-ATPProtectionPolicyRule'],
    nouns: ['SafeLinksPolicy', 'SafeLinksRule'],
  },
  tabl: {
    reads: ['Get-TenantAllowBlockListItems -ListType Sender', 'Get-TenantAllowBlockListItems -ListType Url', 'Get-TenantAllowBlockListItems -ListType FileHash', 'Get-TenantAllowBlockListItems -ListType IP', 'Get-TenantAllowBlockListSpoofItems'],
    nouns: ['TenantAllowBlockListItems', 'TenantAllowBlockListSpoofItems'],
  },
  emailauth: {
    reads: ['Get-DkimSigningConfig', 'Get-ArcConfig', 'Get-AcceptedDomain'],
    nouns: ['DkimSigningConfig', 'ArcConfig'],
  },
  advdelivery: {
    reads: ['Get-SecOpsOverridePolicy', 'Get-ExoSecOpsOverrideRule', 'Get-Recipient -Identity <each SecOps mailbox>', 'Get-PhishSimOverridePolicy', 'Get-ExoPhishSimOverrideRule', 'Get-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery'],
    nouns: ['SecOpsOverridePolicy', 'ExoSecOpsOverrideRule', 'PhishSimOverridePolicy', 'ExoPhishSimOverrideRule'],
  },
  enhanced: {
    reads: ['Get-InboundConnector'],
    nouns: ['InboundConnector'],
  },
  // Troubleshoot > DNS check: the settings that decide how a sender's mail is judged, in one read. No audit search.
  sender: {
    reads: ['Get-AntiPhishPolicy', 'Get-HostedContentFilterPolicy', 'Get-HostedConnectionFilterPolicy', 'Get-TenantAllowBlockListItems -ListType Sender', 'Get-TenantAllowBlockListItems -ListType IP', 'Get-TenantAllowBlockListSpoofItems', 'Get-InboundConnector', 'Get-OutboundConnector', 'Get-AcceptedDomain', 'Get-ArcConfig', 'Get-DkimSigningConfig', 'Get-RemoteDomain'],
    nouns: [],
  },
  quarantine: {
    reads: ['Get-QuarantinePolicy', 'Get-QuarantinePolicy -QuarantinePolicyType GlobalQuarantinePolicy', 'Get-HostedContentFilterPolicy', 'Get-AntiPhishPolicy', 'Get-MalwareFilterPolicy', 'Get-SafeAttachmentPolicy'],
    nouns: ['QuarantinePolicy'],
  },
};
export const AREA_NAMES = Object.keys(THREAT_AREAS);
export function isThreatArea(area) { return Object.hasOwn(THREAT_AREAS, String(area || '')); }

// The PowerShell each area runs, shown on the page so it can be pasted and compared. The audit search names the
// change cmdlets only as search terms; nothing here runs them.
export function threatCommands(area) {
  const a = THREAT_AREAS[area];
  if (!a) return [];
  const verbs = ['New', 'Set', 'Remove'];
  const cmdlets = a.nouns.flatMap(n => verbs.map(v => `${v}-${n}`));
  if (area === 'emailauth') cmdlets.push('Rotate-DkimSigningConfig');
  const reads = a.reads.map(r => (/Select-Object|Format-/.test(r) ? r : `${r} | Format-List *`));
  if (!a.nouns.length) return reads;
  return [
    ...reads,
    `Search-UnifiedAuditLog -RecordType ExchangeAdmin -Operations ${cmdlets.join(',')} -StartDate (Get-Date).AddDays(-${AUDIT_DAYS}) -EndDate (Get-Date) -ResultSize 500`,
  ];
}

// Every page under Threat policies: its area, the Defender portal page it mirrors and the panes it draws.
const DEFENDER = 'https://security.microsoft.com';
export const THREAT_PAGES = {
  'sec-antiphish': { area: 'antiphish', portal: 'anti-phish', url: `${DEFENDER}/antiphishing`, portalName: 'Anti-phishing policies' },
  'sec-antispam': { area: 'antispam', portal: 'anti-spam', url: `${DEFENDER}/antispam`, portalName: 'Anti-spam policies' },
  'sec-antimalware': { area: 'antimalware', portal: 'anti-malware', url: `${DEFENDER}/antimalwarev2`, portalName: 'Anti-malware policies' },
  'sec-safeattach': { area: 'safeattach', portal: 'safe-attachments', url: `${DEFENDER}/safeattachmentv2`, portalName: 'Safe Attachments policies' },
  'sec-safelinks': { area: 'safelinks', portal: 'safe-links', url: `${DEFENDER}/safelinksv2`, portalName: 'Safe Links policies' },
  'sec-tabl': { area: 'tabl', portal: 'tabl', url: `${DEFENDER}/tenantAllowBlockList`, portalName: 'Tenant Allow/Block Lists' },
  'tabl-senders': { area: 'tabl', portal: 'tabl-senders', url: `${DEFENDER}/tenantAllowBlockList?viewid=Sender`, portalName: 'Tenant Allow/Block Lists > Domains & addresses', tab: 'senders' },
  'tabl-spoof': { area: 'tabl', portal: 'tabl-spoof', url: `${DEFENDER}/tenantAllowBlockList?viewid=SpoofItem`, portalName: 'Tenant Allow/Block Lists > Spoofed senders', tab: 'spoof' },
  'tabl-urls': { area: 'tabl', portal: 'tabl-urls', url: `${DEFENDER}/tenantAllowBlockList?viewid=Url`, portalName: 'Tenant Allow/Block Lists > URLs', tab: 'urls' },
  'tabl-files': { area: 'tabl', portal: 'tabl-files', url: `${DEFENDER}/tenantAllowBlockList?viewid=FileHash`, portalName: 'Tenant Allow/Block Lists > Files', tab: 'files' },
  'tabl-ips': { area: 'tabl', portal: 'tabl-ips', url: `${DEFENDER}/tenantAllowBlockList?viewid=IP`, portalName: 'Tenant Allow/Block Lists > IP addresses', tab: 'ips' },
  'tabl-teams': { area: null, portal: 'tabl-teams', url: `${DEFENDER}/tenantAllowBlockList?viewid=TeamsSenders`, portalName: 'Tenant Allow/Block Lists > Teams senders', tab: 'teams' },
  'sec-emailauth': { area: 'emailauth', portal: 'email-auth', url: `${DEFENDER}/authentication`, portalName: 'Email authentication settings' },
  'sec-advdelivery': { area: 'advdelivery', portal: 'advanced-delivery', url: `${DEFENDER}/advanceddelivery`, portalName: 'Advanced delivery' },
  'sec-enhanced': { area: 'enhanced', portal: 'enhanced-filtering', url: `${DEFENDER}/skiplisting`, portalName: 'Enhanced filtering' },
  'sec-quarantine': { area: 'quarantine', portal: 'quarantine-policies', url: `${DEFENDER}/quarantinePolicies`, portalName: 'Quarantine policies' },
};
export const TABL_TABS = [
  { id: 'tabl-senders', tab: 'senders', title: 'Domains & addresses', read: 'senders' },
  { id: 'tabl-spoof', tab: 'spoof', title: 'Spoofed senders', read: 'spoof' },
  { id: 'tabl-urls', tab: 'urls', title: 'URLs', read: 'urls' },
  { id: 'tabl-files', tab: 'files', title: 'Files', read: 'files' },
  { id: 'tabl-ips', tab: 'ips', title: 'IP addresses', read: 'ips' },
  { id: 'tabl-teams', tab: 'teams', title: 'Teams senders', read: null },
];

// ---------------------------------------------------------------- small helpers

const DASH = '—';
const list = v => (Array.isArray(v) ? v : v == null || v === '' ? [] : [v]).map(x => String(x).trim()).filter(Boolean);
const isOn = v => v === true || v === 'True' || v === 'true';
const isOff = v => v === false || v === 'False' || v === 'false';
const q = v => `'${String(v ?? '').replace(/'/g, "''")}'`;
export function fmt(v) {
  if (v == null || v === '') return DASH;
  if (isOn(v)) return 'Yes';
  if (isOff(v)) return 'No';
  if (Array.isArray(v)) return v.length ? v.map(String).join(', ') : DASH;
  return String(v);
}
const toTime = v => { const t = Date.parse(v || ''); return Number.isFinite(t) ? t : null; };
const daysBetween = (a, b) => Math.floor((a - b) / 86400000);

export function cmdValue(data, name) {
  const c = (data?.commands || []).find(x => x && x.name === name);
  if (!c) return { ok: false, missing: true, value: [], error: 'Not read.' };
  if (c.ok === false) return { ok: false, value: [], error: c.error || 'The read failed.' };
  return { ok: true, value: Array.isArray(c.value) ? c.value.filter(Boolean) : c.value ? [c.value] : [] };
}

// Properties that say nothing about configuration.
const NOISE = new Set(['Guid', 'Identity', 'Name', 'RunspaceId', 'PSComputerName', 'PSShowComputerName', 'ObjectState', 'IsValid', 'DistinguishedName', 'OrganizationId', 'ExchangeObjectId', 'Id', 'ImmutableId', 'ExchangeVersion', 'OriginatingServer', 'ObjectCategory', 'ObjectClass']);

// Settings the Defender portal shows for each kind of object, in the portal's words. Anything the object has that is
// not listed here goes under "Also in PowerShell".
const RULE_FIELDS = [
  ['Users', 'SentTo'], ['Groups', 'SentToMemberOf'], ['Domains', 'RecipientDomainIs'],
  ['Exclude these users', 'ExceptIfSentTo'], ['Exclude these groups', 'ExceptIfSentToMemberOf'], ['Exclude these domains', 'ExceptIfRecipientDomainIs'],
];
export const PORTAL_FIELDS = {
  antiPhish: [
    ['Description', 'AdminDisplayName'],
    ['Phishing email threshold', 'PhishThresholdLevel'],
    ['Enable users to protect', 'EnableTargetedUserProtection'], ['Users to protect', 'TargetedUsersToProtect'],
    ['Enable domains to protect: include domains I own', 'EnableOrganizationDomainsProtection'],
    ['Enable domains to protect: include custom domains', 'EnableTargetedDomainsProtection'], ['Custom domains to protect', 'TargetedDomainsToProtect'],
    ['Trusted senders', 'ExcludedSenders'], ['Trusted domains', 'ExcludedDomains'],
    ['Enable mailbox intelligence', 'EnableMailboxIntelligence'], ['Enable intelligence for impersonation protection', 'EnableMailboxIntelligenceProtection'],
    ['Enable spoof intelligence', 'EnableSpoofIntelligence'],
    ['If a message is detected as user impersonation', 'TargetedUserProtectionAction'], ['If a message is detected as domain impersonation', 'TargetedDomainProtectionAction'],
    ['If mailbox intelligence detects an impersonated user', 'MailboxIntelligenceProtectionAction'],
    ['Honor DMARC record policy when the message is detected as spoof', 'HonorDmarcPolicy'],
    ['If the message is detected as spoof and DMARC policy is p=quarantine', 'DmarcQuarantineAction'],
    ['If the message is detected as spoof and DMARC policy is p=reject', 'DmarcRejectAction'],
    ['If the message is detected as spoof by spoof intelligence', 'AuthenticationFailAction'],
    ['Show first contact safety tip', 'EnableFirstContactSafetyTips'], ['Show user impersonation safety tip', 'EnableSimilarUsersSafetyTips'],
    ['Show domain impersonation safety tip', 'EnableSimilarDomainsSafetyTips'], ['Show user impersonation unusual characters safety tip', 'EnableUnusualCharactersSafetyTips'],
    ['Show (?) for unauthenticated senders for spoof', 'EnableUnauthenticatedSender'], ['Show "via" tag', 'EnableViaTag'],
    ['Quarantine policy: user impersonation', 'TargetedUserQuarantineTag'], ['Quarantine policy: domain impersonation', 'TargetedDomainQuarantineTag'],
    ['Quarantine policy: mailbox intelligence', 'MailboxIntelligenceQuarantineTag'], ['Quarantine policy: spoof', 'SpoofQuarantineTag'],
    ['Quarantine policy: DMARC quarantine', 'DmarcQuarantineAction'],
  ],
  antiSpam: [
    ['Description', 'AdminDisplayName'],
    ['Bulk email threshold', 'BulkThreshold'],
    ['Spam', 'SpamAction'], ['High confidence spam', 'HighConfidenceSpamAction'], ['Phishing', 'PhishSpamAction'], ['High confidence phishing', 'HighConfidencePhishAction'], ['Bulk compliant level (BCL) met or exceeded', 'BulkSpamAction'],
    ['Intra-Organizational messages to act on', 'IntraOrgFilterState'],
    ['Retain spam in quarantine for this many days', 'QuarantineRetentionPeriod'],
    ['Add this X-header text', 'AddXHeaderValue'], ['Prepend subject line with this text', 'ModifySubjectValue'], ['Redirect to this email address', 'RedirectToRecipients'],
    ['Enable spam safety tips', 'InlineSafetyTipsEnabled'], ['Enable zero-hour auto purge (ZAP) for phishing messages', 'PhishZapEnabled'], ['Enable zero-hour auto purge (ZAP) for spam messages', 'SpamZapEnabled'],
    ['Allowed senders', 'AllowedSenders'], ['Allowed domains', 'AllowedSenderDomains'], ['Blocked senders', 'BlockedSenders'], ['Blocked domains', 'BlockedSenderDomains'],
    ['Contains specific languages', 'LanguageBlockList'], ['From these countries', 'RegionBlockList'],
    ['Quarantine policy: spam', 'SpamQuarantineTag'], ['Quarantine policy: high confidence spam', 'HighConfidenceSpamQuarantineTag'], ['Quarantine policy: phishing', 'PhishQuarantineTag'],
    ['Quarantine policy: high confidence phishing', 'HighConfidencePhishQuarantineTag'], ['Quarantine policy: bulk', 'BulkQuarantineTag'],
    ['Test mode (Increase spam score and Mark as spam)', 'TestModeAction'],
  ],
  connectionFilter: [
    ['Description', 'AdminDisplayName'],
    ['Always allow messages from the following IP addresses or address range', 'IPAllowList'],
    ['Always block messages from the following IP addresses or address range', 'IPBlockList'],
    ['Turn on safe list', 'EnableSafeList'],
  ],
  outbound: [
    ['Description', 'AdminDisplayName'],
    ['Set an external message limit', 'RecipientLimitExternalPerHour'], ['Set an internal message limit', 'RecipientLimitInternalPerHour'], ['Set a daily message limit', 'RecipientLimitPerDay'],
    ['Restriction placed on users who reach the message limit', 'ActionWhenThresholdReached'],
    ['Automatic forwarding rules', 'AutoForwardingMode'],
    ['Send a copy of suspicious outbound messages to these users', 'BccSuspiciousOutboundAdditionalRecipients'], ['Send a copy of suspicious outbound messages', 'BccSuspiciousOutboundMail'],
    ['Notify these users and groups if a sender is blocked due to sending outbound spam', 'NotifyOutboundSpamRecipients'], ['Notify when a sender is blocked', 'NotifyOutboundSpam'],
  ],
  antiMalware: [
    ['Description', 'AdminDisplayName'],
    ['Enable the common attachments filter', 'EnableFileFilter'], ['File types', 'FileTypes'], ['When these file types are found', 'FileTypeAction'],
    ['Enable zero-hour auto purge for malware', 'ZapEnabled'], ['Quarantine policy', 'QuarantineTag'],
    ['Notify an admin about undelivered messages from internal senders', 'EnableInternalSenderAdminNotifications'], ['Administrator email address (internal)', 'InternalSenderAdminAddress'],
    ['Notify an admin about undelivered messages from external senders', 'EnableExternalSenderAdminNotifications'], ['Administrator email address (external)', 'ExternalSenderAdminAddress'],
    ['Use customized notification text', 'CustomNotifications'], ['From name', 'CustomFromName'], ['From address', 'CustomFromAddress'],
  ],
  safeAttachments: [
    ['Description', 'AdminDisplayName'],
    ['Safe Attachments unknown malware response (policy on)', 'Enable'], ['Action', 'Action'], ['Quarantine policy', 'QuarantineTag'],
    ['Redirect messages with detected attachments', 'Redirect'], ['Send messages that contain monitored attachments to the specified email address', 'RedirectAddress'],
  ],
  atpGlobal: [
    ['Turn on Defender for Office 365 for SharePoint, OneDrive, and Microsoft Teams', 'EnableATPForSPOTeamsODB'],
    ['Turn on Safe Documents for Office clients', 'EnableSafeDocs'], ['Allow people to click through Protected View even if Safe Documents identified the file as malicious', 'AllowSafeDocsOpen'],
  ],
  safeLinks: [
    ['Description', 'AdminDisplayName'],
    ['On: Safe Links checks a list of known, malicious links when users click links in email', 'EnableSafeLinksForEmail'],
    ['Apply Safe Links to email messages sent within the organization', 'EnableForInternalSenders'],
    ['Apply real-time URL scanning for suspicious links and links that point to files', 'ScanUrls'],
    ['Wait for URL scanning to complete before delivering the message', 'DeliverMessageAfterScan'],
    ['Do not rewrite URLs, do checks via Safe Links API only', 'DisableUrlRewrite'], ['Do not rewrite the following URLs in email', 'DoNotRewriteUrls'],
    ['On: Safe Links checks a list of known, malicious links when users click links in Microsoft Teams', 'EnableSafeLinksForTeams'],
    ['On: Safe Links checks a list of known, malicious links when users click links in Microsoft Office apps', 'EnableSafeLinksForOffice'],
    ['Track user clicks', 'TrackClicks'], ['Let users click through to the original URL', 'AllowClickThrough'],
    ['Display the organization branding on notification and warning pages', 'EnableOrganizationBranding'],
    ['Use custom notification text', 'CustomNotificationText'], ['Use Microsoft Translator for automatic localization', 'UseTranslatedNotificationText'],
  ],
  tablItem: [
    ['Value', 'Value'], ['Action', 'Action'], ['Modified by', 'ModifiedBy'], ['Last updated', 'LastModifiedDateTime'], ['Last used date', 'LastUsedDate'],
    ['Remove on', 'ExpirationDate'], ['Notes', 'Notes'], ['Submission ID', 'SubmissionID'],
  ],
  tablSpoof: [['Spoofed user', 'SpoofedUser'], ['Sending infrastructure', 'SendingInfrastructure'], ['Spoof type', 'SpoofType'], ['Action', 'Action']],
  dkim: [['Name', 'Domain'], ['Sign messages for this domain with DKIM signatures', 'Enabled'], ['Status', 'Status'], ['Selector 1 CNAME', 'Selector1CNAME'], ['Selector 2 CNAME', 'Selector2CNAME'], ['Key size (selector 1)', 'Selector1KeySize'], ['Key size (selector 2)', 'Selector2KeySize'], ['Last checked', 'LastChecked'], ['Rotate on', 'RotateOnDate']],
  arc: [['Trusted ARC sealers', 'ArcTrustedSealers']],
  secOpsPolicy: [['Policy', 'Name'], ['Comment', 'Comment'], ['Enabled', 'Enabled'], ['SecOps mailboxes', 'SentTo']],
  secOpsRule: [['SecOps mailboxes', 'SentTo'], ['Mode', 'Mode']],
  phishPolicy: [['Policy', 'Name'], ['Comment', 'Comment'], ['Enabled', 'Enabled']],
  phishRule: [['Domain', 'Domains'], ['Sending IP', 'SenderIpRanges'], ['Mode', 'Mode']],
  enhanced: [['Connector name', 'Name'], ['Connector status', 'Enabled'], ['Automatically detect and skip the last IP address', 'EFSkipLastIP'], ['Skip these IP addresses that are associated with the connector', 'EFSkipIPs'], ['Apply to these recipients (empty = entire organization)', 'EFUsers'], ['Run in test mode', 'EFTestMode']],
  quarantinePolicy: [
    ['Policy name', 'Name'], ['Recipient message access (permissions)', 'EndUserQuarantinePermissions'], ['Permissions value', 'EndUserQuarantinePermissionsValue'],
    ['Quarantine notifications', 'ESNEnabled'], ['Include messages from blocked sender addresses', 'IncludeMessagesFromBlockedSenderAddress'],
    ['Policy type', 'QuarantinePolicyType'], ['Last updated', 'WhenChanged'],
  ],
  quarantineGlobal: [
    ['Send end-user spam notifications every (days)', 'EndUserSpamNotificationFrequencyInDays'],
    ['Notification frequency', 'EndUserSpamNotificationFrequency'], ['Use my company logo', 'OrganizationBrandingEnabled'],
    ['Send end-user spam notifications from this mailbox', 'EndUserSpamNotificationCustomFromAddress'],
    ['Default language', 'MultiLanguageSetting'], ['Notification sender display names', 'MultiLanguageSenderName'],
  ],
};
for (const k of ['antiPhish', 'antiSpam', 'antiMalware', 'safeAttachments', 'safeLinks']) PORTAL_FIELDS[`${k}Rule`] = [['Priority', 'Priority'], ['State', 'State'], ...RULE_FIELDS];
PORTAL_FIELDS.outboundRule = [['Priority', 'Priority'], ['State', 'State'], ['Sender', 'From'], ['Sender groups', 'FromMemberOf'], ['Sender domains', 'SenderDomainIs'], ['Exclude these senders', 'ExceptIfFrom'], ['Exclude these groups', 'ExceptIfFromMemberOf'], ['Exclude these domains', 'ExceptIfSenderDomainIs']];

// Portal settings first (in portal words), then everything else PowerShell returned.
export function portalRows(kind, obj = {}) {
  return (PORTAL_FIELDS[kind] || []).filter(([, k]) => Object.hasOwn(obj, k)).map(([label, k]) => [label, fmt(obj[k])]);
}
export function hiddenRows(kind, obj = {}) {
  const shown = new Set((PORTAL_FIELDS[kind] || []).map(([, k]) => k));
  return Object.keys(obj).filter(k => !shown.has(k) && !NOISE.has(k)).sort((a, b) => a.localeCompare(b)).map(k => [k, fmt(obj[k])]);
}

// Admin audit log entries for one object: ObjectModified ends with its name, or the parameters name its value.
export function auditFor(audit = [], { names = [], values = [] } = {}) {
  const n = names.map(x => String(x || '').toLowerCase()).filter(Boolean);
  const v = values.map(x => String(x || '').toLowerCase()).filter(Boolean);
  return (Array.isArray(audit) ? audit : []).filter(a => {
    if (!a) return false;
    const obj = String(a.ObjectModified || '').toLowerCase().split('\\').pop();
    const params = String(a.Parameters || '').toLowerCase();
    return (obj && n.includes(obj)) || v.some(x => params.includes(x));
  }).sort((a, b) => String(b.RunDate || '').localeCompare(String(a.RunDate || '')));
}

// ---------------------------------------------------------------- policies (Anti-phishing, Anti-spam, ...)

const POLICY_KINDS = {
  antiPhish: { policy: 'policies', rule: 'rules', key: 'AntiPhishPolicy', get: 'Get-AntiPhishPolicy', getRule: 'Get-AntiPhishRule', type: 'Anti-phishing policy', preset: 'AntiPhishPolicy' },
  antiSpam: { policy: 'policies', rule: 'rules', key: 'HostedContentFilterPolicy', get: 'Get-HostedContentFilterPolicy', getRule: 'Get-HostedContentFilterRule', type: 'Anti-spam inbound policy', preset: 'HostedContentFilterPolicy' },
  outbound: { policy: 'outPolicies', rule: 'outRules', key: 'HostedOutboundSpamFilterPolicy', get: 'Get-HostedOutboundSpamFilterPolicy', getRule: 'Get-HostedOutboundSpamFilterRule', type: 'Anti-spam outbound policy' },
  connectionFilter: { policy: 'connection', get: 'Get-HostedConnectionFilterPolicy', type: 'Connection filter policy' },
  antiMalware: { policy: 'policies', rule: 'rules', key: 'MalwareFilterPolicy', get: 'Get-MalwareFilterPolicy', getRule: 'Get-MalwareFilterRule', type: 'Anti-malware policy', preset: 'MalwareFilterPolicy' },
  safeAttachments: { policy: 'policies', rule: 'rules', key: 'SafeAttachmentPolicy', get: 'Get-SafeAttachmentPolicy', getRule: 'Get-SafeAttachmentRule', type: 'Safe Attachments policy', preset: 'SafeAttachmentPolicy', atp: true },
  safeLinks: { policy: 'policies', rule: 'rules', key: 'SafeLinksPolicy', get: 'Get-SafeLinksPolicy', getRule: 'Get-SafeLinksRule', type: 'Safe Links policy', preset: 'SafeLinksPolicy', atp: true },
};

const QUARANTINE_TAGS = ['QuarantineTag', 'SpamQuarantineTag', 'HighConfidenceSpamQuarantineTag', 'PhishQuarantineTag', 'HighConfidencePhishQuarantineTag', 'BulkQuarantineTag', 'TargetedUserQuarantineTag', 'TargetedDomainQuarantineTag', 'MailboxIntelligenceQuarantineTag', 'SpoofQuarantineTag'];

// Plain-words "to check" list for one policy. Empty means nothing stands out.
export function policyWarnings(kind, pol = {}, ctx = {}) {
  const w = [];
  if (ctx.ruleOff) w.push('Its rule is turned off, so this policy protects nobody.');
  if (ctx.noRule) w.push('No rule names anyone, so this custom policy protects nobody.');
  if (kind === 'antiPhish') {
    if (isOff(pol.EnableSpoofIntelligence)) w.push('Spoof intelligence is off.');
    if (isOff(pol.HonorDmarcPolicy)) w.push('DMARC p=quarantine and p=reject from senders are not honored.');
    if (Object.hasOwn(pol, 'EnableMailboxIntelligence') && isOff(pol.EnableMailboxIntelligence) && ctx.defender) w.push('Mailbox intelligence is off.');
    if (isOn(pol.EnableTargetedUserProtection) && !list(pol.TargetedUsersToProtect).length) w.push('User impersonation protection is on but no users are listed.');
    if (list(pol.ExcludedDomains).length || list(pol.ExcludedSenders).length) w.push(`Trusted senders or domains skip impersonation checks: ${[...list(pol.ExcludedSenders), ...list(pol.ExcludedDomains)].slice(0, 5).join(', ')}.`);
  } else if (kind === 'antiSpam') {
    if (Number(pol.BulkThreshold) > 7) w.push(`Bulk email threshold is ${pol.BulkThreshold}; Microsoft recommends 6 (Standard) or 5 (Strict).`);
    if (/^(MoveToJmf|AddXHeader|ModifySubject|NoAction)$/i.test(String(pol.HighConfidencePhishAction || ''))) w.push(`High confidence phishing is only ${pol.HighConfidencePhishAction}, not quarantined.`);
    if (isOff(pol.PhishZapEnabled)) w.push('Zero-hour auto purge for phishing is off.');
    if (list(pol.AllowedSenderDomains).length) w.push(`Allowed domains skip spam filtering, and spoofed mail from them gets through: ${list(pol.AllowedSenderDomains).slice(0, 5).join(', ')}. Use the Tenant Allow/Block List instead.`);
    if (list(pol.AllowedSenders).length) w.push(`${list(pol.AllowedSenders).length} allowed sender(s) skip spam filtering.`);
  } else if (kind === 'outbound') {
    if (/^On$/i.test(String(pol.AutoForwardingMode || ''))) w.push('Automatic forwarding to outside addresses is allowed for everyone this policy covers.');
    if (isOff(pol.NotifyOutboundSpam) && !list(pol.NotifyOutboundSpamRecipients).length) w.push('Nobody is told when a sender is blocked for outbound spam.');
  } else if (kind === 'connectionFilter') {
    if (list(pol.IPAllowList).length) w.push(`IP allow list skips spam filtering for ${list(pol.IPAllowList).length} range(s): ${list(pol.IPAllowList).slice(0, 5).join(', ')}.`);
    if (isOn(pol.EnableSafeList)) w.push('The Microsoft safe list is on; Microsoft recommends leaving it off.');
  } else if (kind === 'antiMalware') {
    if (isOff(pol.EnableFileFilter)) w.push('The common attachments filter is off.');
    if (isOff(pol.ZapEnabled)) w.push('Zero-hour auto purge for malware is off.');
  } else if (kind === 'safeAttachments') {
    if (isOff(pol.Enable)) w.push('Safe Attachments is off in this policy.');
    if (/^Allow$/i.test(String(pol.Action || ''))) w.push('Action is Allow: malicious attachments are still delivered.');
  } else if (kind === 'safeLinks') {
    if (isOff(pol.EnableSafeLinksForEmail)) w.push('Safe Links for email is off.');
    if (isOff(pol.ScanUrls)) w.push('Real-time URL scanning is off.');
    if (isOn(pol.AllowClickThrough)) w.push('Users can click through to a blocked URL.');
    if (isOff(pol.TrackClicks)) w.push('User clicks are not tracked.');
    if (isOff(pol.EnableForInternalSenders)) w.push('Mail between people in the organization is not checked.');
  }
  return w;
}

function presetOf(pol) {
  return pol.RecommendedPolicyType && !/^Custom$/i.test(pol.RecommendedPolicyType) ? pol.RecommendedPolicyType : '';
}
function policyType(kind, pol) {
  const preset = presetOf(pol);
  if (preset) return `${preset} preset security policy`;
  if (isOn(pol.IsBuiltInProtection)) return 'Built-in protection (Microsoft)';
  if (isOn(pol.IsDefault)) return `${POLICY_KINDS[kind].type} (Default)`;
  return POLICY_KINDS[kind].type;
}
function presetRuleFor(kind, pol, presets) {
  const key = POLICY_KINDS[kind].preset;
  return key ? presets.find(r => String(r[key] || '') === String(pol.Name)) || null : null;
}
const SCOPE_KEYS = ['SentTo', 'SentToMemberOf', 'RecipientDomainIs', 'ExceptIfSentTo', 'ExceptIfSentToMemberOf', 'ExceptIfRecipientDomainIs', 'From', 'FromMemberOf', 'SenderDomainIs'];
export function scopeWords(rule) {
  if (!rule) return '';
  const parts = [['Users', 'SentTo'], ['Groups', 'SentToMemberOf'], ['Domains', 'RecipientDomainIs'], ['Senders', 'From'], ['Sender groups', 'FromMemberOf'], ['Sender domains', 'SenderDomainIs']]
    .map(([l, k]) => (list(rule[k]).length ? `${l}: ${list(rule[k]).join(', ')}` : '')).filter(Boolean);
  const except = ['ExceptIfSentTo', 'ExceptIfSentToMemberOf', 'ExceptIfRecipientDomainIs'].flatMap(k => list(rule[k]));
  return [parts.join('; '), except.length ? `except ${except.join(', ')}` : ''].filter(Boolean).join(', ') || 'Nobody named';
}

// One row per policy, as on the Defender portal policy list: Name, Status, Priority, Type.
export function policyRows(kind, data, { policies: polName, rules: ruleName } = {}) {
  const cfg = POLICY_KINDS[kind];
  const pols = cmdValue(data, polName || cfg.policy);
  if (!pols.ok) return { error: pols.error, rows: [] };
  const rules = cfg.rule ? cmdValue(data, ruleName || cfg.rule).value : [];
  const presets = [...cmdValue(data, 'presetEop').value, ...cmdValue(data, 'presetAtp').value];
  const audit = cmdValue(data, 'audit').value;
  const defender = cmdValue(data, 'presetAtp').ok || kind === 'safeLinks' || kind === 'safeAttachments';
  const rows = pols.value.map(pol => {
    const rule = cfg.key ? rules.find(r => String(r[cfg.key] || '') === String(pol.Name)) || null : null;
    const preset = presetRuleFor(kind, pol, presets);
    const always = isOn(pol.IsDefault) || isOn(pol.IsBuiltInProtection) || kind === 'connectionFilter';
    const ruleOff = rule && rule.State && !/^Enabled$/i.test(String(rule.State));
    const presetOff = preset && preset.State && !/^Enabled$/i.test(String(preset.State));
    const status = always ? 'Always on' : rule ? (ruleOff ? 'Off' : 'On') : presetOf(pol) ? (presetOff ? 'Off' : 'On') : 'Off';
    const priority = always ? 'Lowest' : rule?.Priority ?? (presetOf(pol) === 'Strict' ? 'Highest' : presetOf(pol) ? 'High' : DASH);
    const sort = typeof priority === 'number' ? priority : /^\d+$/.test(String(priority)) ? Number(priority) : priority === 'Highest' ? -2 : priority === 'High' ? -1 : 9999;
    const noRule = !always && !rule && !presetOf(pol) && !!cfg.rule;
    const warnings = policyWarnings(kind, pol, { ruleOff, noRule, defender });
    const quarantineTags = QUARANTINE_TAGS.filter(k => pol[k]).map(k => [k, String(pol[k])]);
    const related = [];
    if (rule) related.push({ title: `Rule: who this policy covers (${cfg.getRule})`, columns: ['Setting', 'Value'], rows: portalRows(`${kind}Rule`, rule), hidden: hiddenRows(`${kind}Rule`, rule) });
    else if (cfg.rule && !always) related.push({ title: 'Rule: who this policy covers', columns: [], rows: [], empty: presetOf(pol) ? 'Scoped by the preset security policy below.' : 'No rule. This custom policy applies to nobody until a rule names users, groups or domains.' });
    if (preset) related.push({ title: `Preset security policy rule (${cfg.atp ? 'Get-ATPProtectionPolicyRule' : 'Get-EOPProtectionPolicyRule'})`, columns: ['Setting', 'Value'], rows: [['Name', fmt(preset.Name)], ['State', fmt(preset.State)], ['Priority', fmt(preset.Priority)], ['Applies to', scopeWords(preset)]] });
    if (quarantineTags.length) related.push({ title: 'Quarantine policies it uses', columns: ['Setting', 'Quarantine policy'], rows: quarantineTags, link: '#sec-quarantine' });
    const changes = auditFor(audit, { names: [pol.Name, rule?.Name].filter(Boolean) });
    const commands = [`${cfg.get} -Identity ${q(pol.Name)} | Format-List *`];
    if (rule) commands.push(`${cfg.getRule} -Identity ${q(rule.Name)} | Format-List *`);
    if (preset) commands.push(`${cfg.atp ? 'Get-ATPProtectionPolicyRule' : 'Get-EOPProtectionPolicyRule'} -Identity ${q(preset.Name)} | Format-List *`);
    return {
      key: `${kind}:${pol.Name}`, kind, name: String(pol.Name || ''), obj: pol, rule, preset, warnings, changes, related, commands,
      status, priority: String(priority), prioritySort: sort, type: policyType(kind, pol),
      scope: always ? 'Everyone not covered by another policy' : rule ? scopeWords(rule) : preset ? scopeWords(preset) : 'Nobody',
      lastChanged: changes[0]?.RunDate || pol.WhenChanged || '',
      portal: portalRows(kind, pol), hidden: hiddenRows(kind, pol),
    };
  });
  rows.sort((a, b) => a.prioritySort - b.prioritySort);
  return { rows };
}

// ---------------------------------------------------------------- Tenant Allow/Block Lists

// The host of a domain, address or URL entry: after @ for an address, before the first / for a URL.
const domainOf = v => {
  const t = String(v || '').toLowerCase().trim().replace(/^[a-z]+:\/\//, '');
  const host = t.includes('@') ? t.split('@').pop() : t.split('/')[0];
  return host.replace(/^(\*\.|~)/, '').replace(/:\d+$/, '');
};
const baseDomain = v => domainOf(v).split('.').filter(Boolean).slice(-2).join('.');

export function tablWarnings(item = {}, tab = 'senders', now = Date.now()) {
  const w = [];
  const allow = /^Allow$/i.test(String(item.Action || ''));
  const exp = toTime(item.ExpirationDate);
  const used = toTime(item.LastUsedDate);
  const changed = toTime(item.LastModifiedDateTime);
  if (tab === 'spoof') {
    if (allow && /^\*$|^\*\./.test(String(item.SendingInfrastructure || ''))) w.push('Allows spoofing from any sending infrastructure (wildcard).');
    if (allow && /^Internal$/i.test(String(item.SpoofType || ''))) w.push('Allows someone outside to send as one of your own domains.');
    return w;
  }
  if (allow && !exp) w.push('Allow entry that never expires.');
  if (allow && tab === 'ips') w.push('Mail from this IP skips the IP filters.');
  if (exp && exp > now && daysBetween(exp, now) <= 7) w.push(`Expires in ${daysBetween(exp, now)} day(s).`);
  if (exp && exp <= now) w.push('Past its Remove on date.');
  if (!used && changed && daysBetween(now, changed) > 30) w.push('Never used in more than 30 days.');
  if (used && daysBetween(now, used) > 90) w.push(`Not used in ${daysBetween(now, used)} days.`);
  if (allow && tab === 'senders' && /^\*|\*$/.test(String(item.Value || ''))) w.push('Wildcard allow entry.');
  return w;
}

const TABL_GET = { senders: 'Sender', urls: 'Url', files: 'FileHash', ips: 'IP' };
export function tablRows(tab, data, now = Date.now()) {
  const def = TABL_TABS.find(t => t.tab === tab);
  if (!def?.read) return { rows: [] };
  const read = cmdValue(data, def.read);
  if (!read.ok) return { error: read.error, rows: [] };
  const audit = cmdValue(data, 'audit').value;
  const others = TABL_TABS.filter(t => t.read && t.tab !== tab).flatMap(t => cmdValue(data, t.read).value.map(v => ({ ...v, tabTitle: t.title, tab: t.tab })));
  const rows = read.value.map(item => {
    const value = tab === 'spoof' ? `${item.SpoofedUser || ''}, ${item.SendingInfrastructure || ''}` : String(item.Value || '');
    const dom = tab === 'spoof' ? baseDomain(item.SpoofedUser) : tab === 'files' || tab === 'ips' ? '' : baseDomain(item.Value);
    const sameDomain = dom ? others.filter(o => baseDomain(o.Value || o.SpoofedUser) === dom) : [];
    const related = [{ title: `Other Tenant Allow/Block List entries for ${dom || 'the same value'}`, columns: ['Tab', 'Value', 'Action', 'Remove on'], rows: sameDomain.map(o => [o.tabTitle, o.Value || `${o.SpoofedUser}, ${o.SendingInfrastructure}`, o.Action || DASH, o.ExpirationDate || (o.tab === 'spoof' ? 'Never' : 'Never')]), empty: dom ? 'None on the other tabs.' : 'Files and IP addresses are not matched across tabs.' }];
    const idPart = item.Identity ? `-Ids ${q(item.Identity)}` : `-Entry ${q(item.Value)}`;
    const commands = tab === 'spoof'
      ? [`Get-TenantAllowBlockListSpoofItems | Where-Object { $_.SpoofedUser -eq ${q(item.SpoofedUser)} -and $_.SendingInfrastructure -eq ${q(item.SendingInfrastructure)} } | Format-List *`]
      : [`Get-TenantAllowBlockListItems -ListType ${TABL_GET[tab]} ${item.Identity ? `| Where-Object Identity -eq ${q(item.Identity)}` : idPart} | Format-List *`];
    const kind = tab === 'spoof' ? 'tablSpoof' : 'tablItem';
    return {
      key: `${tab}:${item.Identity || value}`, kind, name: value, obj: item, warnings: tablWarnings(item, tab, now),
      changes: auditFor(audit, { values: tab === 'spoof' ? [item.Identity, item.SpoofedUser].filter(Boolean) : [item.Value, item.Identity].filter(Boolean) }),
      related, commands, portal: portalRows(kind, item), hidden: hiddenRows(kind, item),
      status: item.Action || DASH,
    };
  });
  return { rows };
}

export function tablSummary(data, now = Date.now()) {
  return TABL_TABS.map(t => {
    if (!t.read) return { ...t, count: null, allow: null, block: null, check: null, note: 'No PowerShell or Graph read. Open the portal tab.' };
    const r = tablRows(t.tab, data, now);
    if (r.error) return { ...t, error: r.error };
    return { ...t, count: r.rows.length, allow: r.rows.filter(x => /^Allow$/i.test(x.status)).length, block: r.rows.filter(x => /^Block$/i.test(x.status)).length, check: r.rows.filter(x => x.warnings.length).length };
  });
}

// ---------------------------------------------------------------- Email authentication settings

export function dkimRows(data) {
  const dkim = cmdValue(data, 'dkim');
  if (!dkim.ok) return { error: dkim.error, rows: [] };
  const accepted = cmdValue(data, 'accepted').value;
  const arc = cmdValue(data, 'arc').value[0] || {};
  const audit = cmdValue(data, 'audit').value;
  return { rows: dkim.value.map(d => {
    const w = [];
    if (isOff(d.Enabled)) w.push(/onmicrosoft\.com$/i.test(String(d.Domain)) ? 'Not signing (the onmicrosoft.com domain signs by default only when no custom domain is set up).' : 'DKIM signing is off for this domain.');
    if (d.Status && !/^Valid$/i.test(String(d.Status))) w.push(`Status is ${d.Status}.`);
    for (const k of ['Selector1KeySize', 'Selector2KeySize']) if (Number(d[k]) && Number(d[k]) < 2048) w.push(`${k.replace('KeySize', '')} key is ${d[k]}-bit; rotate to 2048-bit.`);
    const acc = accepted.find(a => String(a.DomainName || a.Name || '').toLowerCase() === String(d.Domain || '').toLowerCase());
    return {
      key: `dkim:${d.Domain}`, kind: 'dkim', name: String(d.Domain || d.Name || ''), obj: d, warnings: w, status: isOn(d.Enabled) ? 'Enabled' : 'Disabled',
      // The portal's Accepted domain and Domain Type columns, and its "(default signing domain)" mark on the initial domain.
      acceptedDomain: acc ? String(acc.DomainName || acc.Name || '') : '', domainType: acc ? fmt(acc.DomainType) : '', defaultSigning: !!acc && isOn(acc.InitialDomain),
      changes: auditFor(audit, { names: [d.Domain, d.Name].filter(Boolean) }),
      related: [
        { title: 'Accepted domain (Get-AcceptedDomain)', columns: ['Setting', 'Value'], rows: acc ? [['Domain type', fmt(acc.DomainType)], ['Default', fmt(acc.Default)]] : [], empty: 'Not an accepted domain.' },
        { title: 'Trusted ARC sealers (whole organization)', columns: ['Sealer'], rows: list(arc.ArcTrustedSealers).map(s => [s]), empty: 'None.' },
      ],
      commands: [`Get-DkimSigningConfig -Identity ${q(d.Domain || d.Name)} | Format-List *`, `Resolve-DnsName -Type CNAME selector1._domainkey.${d.Domain || ''}`, `Resolve-DnsName -Type CNAME selector2._domainkey.${d.Domain || ''}`],
      portal: portalRows('dkim', d), hidden: hiddenRows('dkim', d),
    };
  }) };
}
export function arcRows(data) {
  const arc = cmdValue(data, 'arc');
  if (!arc.ok) return { error: arc.error, rows: [] };
  const audit = cmdValue(data, 'audit').value;
  const cfg = arc.value[0] || {};
  return { rows: list(cfg.ArcTrustedSealers).map(s => ({
    key: `arc:${s}`, kind: 'arc', name: s, obj: { ...cfg, Sealer: s }, warnings: [], status: 'Trusted',
    changes: auditFor(audit, { values: [s] }), related: [],
    commands: ['Get-ArcConfig | Format-List *'], portal: [['Trusted ARC sealer', s], ['All trusted ARC sealers', fmt(cfg.ArcTrustedSealers)]], hidden: hiddenRows('arc', cfg),
  })) };
}

// ---------------------------------------------------------------- Advanced delivery

export function advancedRows(which, data) {
  const isSecOps = which === 'secops';
  const pol = cmdValue(data, isSecOps ? 'secOpsPolicy' : 'phishPolicy');
  const rule = cmdValue(data, isSecOps ? 'secOpsRule' : 'phishRule');
  if (!pol.ok && !rule.ok) return { error: pol.error, rows: [] };
  const audit = cmdValue(data, 'audit').value;
  const urls = isSecOps ? [] : cmdValue(data, 'phishUrls').value;
  const names = isSecOps ? cmdValue(data, 'secOpsNames').value : [];
  const displayOf = v => String(names.find(n => String(n.PrimarySmtpAddress || '').toLowerCase() === String(v).toLowerCase())?.DisplayName || '');
  const p = pol.value[0];
  if (!p && !rule.value.length) return { rows: [] };
  const rules = rule.value;
  const valid = rules.filter(r => !/PendingDeletion/i.test(String(r.Mode || '')));
  const rows = [];
  const kindP = isSecOps ? 'secOpsPolicy' : 'phishPolicy';
  const kindR = isSecOps ? 'secOpsRule' : 'phishRule';
  for (const r of valid.length ? valid : [null]) {
    const obj = r || p || {};
    const w = [];
    if (p && isOff(p.Enabled)) w.push('The policy is turned off.');
    if (rules.length > valid.length) w.push(`${rules.length - valid.length} rule(s) pending deletion.`);
    if (!isSecOps && r && !list(r.SenderIpRanges).length) w.push('No sending IP: a phishing simulation needs at least one domain and one IP.');
    const values = isSecOps ? list(r?.SentTo || p?.SentTo) : [...list(r?.Domains), ...list(r?.SenderIpRanges)];
    rows.push({
      key: `${which}:${r?.Name || p?.Name}`, kind: kindR, name: isSecOps ? (values.join(', ') || 'No SecOps mailbox') : (list(r?.Domains).join(', ') || 'No domain'),
      obj, warnings: w, status: p && isOff(p.Enabled) ? 'Off' : 'On',
      changes: auditFor(audit, { names: [p?.Name, r?.Name].filter(Boolean), values }),
      related: [
        { title: `Policy (${isSecOps ? 'Get-SecOpsOverridePolicy' : 'Get-PhishSimOverridePolicy'})`, columns: ['Setting', 'Value'], rows: p ? portalRows(kindP, p) : [], hidden: p ? hiddenRows(kindP, p) : [], empty: 'No policy.' },
        ...(isSecOps ? [] : [{ title: 'Simulation URLs to allow (Get-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery)', columns: ['URL', 'Remove on'], rows: urls.map(u => [u.Value || DASH, u.ExpirationDate || 'Never']), empty: 'None.' }]),
      ],
      commands: isSecOps ? ['Get-SecOpsOverridePolicy | Format-List *', 'Get-ExoSecOpsOverrideRule | Format-List *'] : ['Get-PhishSimOverridePolicy | Format-List *', 'Get-ExoPhishSimOverrideRule | Format-List *', 'Get-TenantAllowBlockListItems -ListType Url -ListSubType AdvancedDelivery | Format-List *'],
      portal: r ? portalRows(kindR, r) : [], hidden: r ? hiddenRows(kindR, r) : [],
      domains: list(r?.Domains), ips: list(r?.SenderIpRanges), urls: urls.length,
      // One portal row per value: SecOps lists Display name and Email; Phishing simulation lists Value, Type and Date.
      values: isSecOps
        ? values.map(v => ({ type: 'Mailbox', value: String(v), display: displayOf(v) }))
        : [...list(r?.Domains).map(v => ({ type: 'Domain', value: String(v), date: r?.WhenChanged || '' })),
          ...list(r?.SenderIpRanges).map(v => ({ type: 'IP', value: String(v), date: r?.WhenChanged || '' })),
          ...urls.map(u => ({ type: 'URL', value: String(u.Value || ''), date: u.LastModifiedDateTime || u.CreatedDateTime || '' }))],
    });
  }
  return { rows };
}

// ---------------------------------------------------------------- Enhanced filtering

export function enhancedRows(data, { mxNotExo = [] } = {}) {
  const inb = cmdValue(data, 'inbound');
  if (!inb.ok) return { error: inb.error, rows: [] };
  const audit = cmdValue(data, 'audit').value;
  return { rows: inb.value.map(c => {
    const skip = isOn(c.EFSkipLastIP) ? 'Automatically detect and skip the last IP address' : list(c.EFSkipIPs).length ? `Skip these IP addresses: ${list(c.EFSkipIPs).join(', ')}` : 'Disable Enhanced Filtering for Connectors';
    const w = [];
    const efOff = !isOn(c.EFSkipLastIP) && !list(c.EFSkipIPs).length;
    if (efOff && mxNotExo.length && /Partner/i.test(String(c.ConnectorType || ''))) w.push(`Enhanced Filtering is off while MX for ${mxNotExo.join(', ')} points somewhere other than Exchange Online. Defender then sees the gateway's IP, not the real sender.`);
    if (isOn(c.EFTestMode)) w.push('Runs in test mode: verdicts are logged, not acted on.');
    if (!efOff && list(c.EFUsers).length) w.push(`Applies only to ${list(c.EFUsers).length} recipient(s).`);
    if (isOff(c.Enabled)) w.push('The connector is turned off.');
    return {
      key: `enhanced:${c.Name}`, kind: 'enhanced', name: String(c.Name || ''), obj: c, warnings: w, status: isOff(c.Enabled) ? 'Off' : 'On',
      skip, efOn: !efOff, efStatus: efOff ? 'Off' : 'On', applyTo: list(c.EFUsers).length ? `${list(c.EFUsers).length} recipient(s)` : 'Entire organization',
      changes: auditFor(audit, { names: [c.Name] }),
      related: [{ title: 'Connector (Exchange admin center > Mail flow > Connectors)', columns: ['Setting', 'Value'], rows: [['Type', fmt(c.ConnectorType)], ['Sender IP addresses', fmt(c.SenderIPAddresses)], ['Sender domains', fmt(c.SenderDomains)], ['Require TLS', fmt(c.RequireTls)]], link: '#connectors' }],
      commands: [`Get-InboundConnector -Identity ${q(c.Name)} | Format-List Name, Enabled, ConnectorType, EFSkipLastIP, EFSkipIPs, EFUsers, EFTestMode, SenderIPAddresses`, `Get-InboundConnector -Identity ${q(c.Name)} | Format-List *`],
      portal: portalRows('enhanced', c), hidden: hiddenRows('enhanced', c),
    };
  }) };
}

// ---------------------------------------------------------------- Quarantine policies

// Who uses each quarantine policy: every threat policy setting whose *QuarantineTag names it.
export function quarantineUsers(data) {
  const out = {};
  for (const [read, label] of [['spamTags', 'Anti-spam'], ['phishTags', 'Anti-phishing'], ['malwareTags', 'Anti-malware'], ['safeAttachTags', 'Safe Attachments']]) {
    for (const pol of cmdValue(data, read).value) {
      for (const k of QUARANTINE_TAGS) {
        if (!pol[k]) continue;
        (out[String(pol[k]).toLowerCase()] ||= []).push([label, String(pol.Name || ''), k]);
      }
    }
  }
  return out;
}
export function quarantineRows(data) {
  const pols = cmdValue(data, 'policies');
  if (!pols.ok) return { error: pols.error, rows: [] };
  const audit = cmdValue(data, 'audit').value;
  const users = quarantineUsers(data);
  const rows = pols.value.filter(p => !/GlobalQuarantinePolicy/i.test(String(p.QuarantinePolicyType || ''))).map(p => {
    const used = users[String(p.Name || '').toLowerCase()] || [];
    const perms = String(p.EndUserQuarantinePermissions || '');
    const w = [];
    const canAct = /PermissionTo(Release|RequestRelease|Delete|Preview)\s*:\s*True/i.test(perms) || Number(p.EndUserQuarantinePermissionsValue) > 0;
    if (canAct && isOff(p.ESNEnabled)) w.push('Recipients may act on held mail but are never told it is there (quarantine notifications off).');
    if (/PermissionToRelease\s*:\s*True/i.test(perms) && used.some(u => /HighConfidencePhish|Malware|^QuarantineTag$/.test(u[2]) && u[0] !== 'Anti-spam')) w.push('Recipients can release mail themselves, and a malware, Safe Attachments or high confidence phishing setting uses this policy.');
    if (!used.length && !/^(DefaultFullAccessPolicy|AdminOnlyAccessPolicy|DefaultFullAccessWithNotificationPolicy|NotificationEnabledPolicy)$/i.test(String(p.Name))) w.push('No threat policy uses it.');
    return {
      key: `quarantine:${p.Name}`, kind: 'quarantinePolicy', name: String(p.Name || ''), obj: p, warnings: w,
      status: isOn(p.ESNEnabled) ? 'Notifications on' : 'Notifications off', lastChanged: p.WhenChanged || '',
      changes: auditFor(audit, { names: [p.Name] }),
      related: [{ title: 'Threat policies that use it', columns: ['Policy type', 'Policy', 'Setting'], rows: used, empty: 'None found in anti-spam, anti-phishing, anti-malware or Safe Attachments.' }],
      commands: [`Get-QuarantinePolicy -Identity ${q(p.Name)} | Format-List *`],
      portal: portalRows('quarantinePolicy', p), hidden: hiddenRows('quarantinePolicy', p),
    };
  });
  return { rows };
}
export function quarantineGlobal(data) {
  const g = cmdValue(data, 'global');
  if (!g.ok) return { error: g.error, rows: [] };
  const p = g.value[0];
  return { obj: p || null, portal: p ? portalRows('quarantineGlobal', p) : [], hidden: p ? hiddenRows('quarantineGlobal', p) : [] };
}

// ---------------------------------------------------------------- demo (fictional Contoso, demo mode and tests only)

export function demoThreat(area) {
  const at = '2026-10-12T16:20:00Z';
  const audit = [{ RunDate: '2026-10-12T16:24:00Z', Caller: 'admin@contoso.com', CmdletName: 'Set-HostedContentFilterPolicy', ObjectModified: 'Default', Succeeded: true, Parameters: 'BulkThreshold=6' }];
  const sets = {
    antiphish: {
      policies: [
        { Name: 'Office365 AntiPhish Default', IsDefault: true, Enabled: true, PhishThresholdLevel: 1, EnableSpoofIntelligence: true, HonorDmarcPolicy: true, EnableMailboxIntelligence: true, EnableMailboxIntelligenceProtection: false, EnableTargetedUserProtection: false, TargetedUsersToProtect: [], AuthenticationFailAction: 'MoveToJmf', SpoofQuarantineTag: 'DefaultFullAccessPolicy', WhenChanged: at },
        { Name: 'Executives', IsDefault: false, Enabled: true, PhishThresholdLevel: 3, EnableSpoofIntelligence: true, HonorDmarcPolicy: false, EnableMailboxIntelligence: true, EnableTargetedUserProtection: true, TargetedUsersToProtect: ['Megan Bowen;megan.bowen@contoso.com'], TargetedUserProtectionAction: 'Quarantine', TargetedUserQuarantineTag: 'AdminOnlyAccessPolicy', ExcludedDomains: ['fabrikam.example'], WhenChanged: at },
      ],
      rules: [{ Name: 'Executives', AntiPhishPolicy: 'Executives', State: 'Enabled', Priority: 0, SentToMemberOf: ['Executives'] }],
      presetEop: [], presetAtp: [],
    },
    antispam: {
      policies: [{ Name: 'Default', IsDefault: true, BulkThreshold: 7, SpamAction: 'MoveToJmf', HighConfidenceSpamAction: 'Quarantine', PhishSpamAction: 'Quarantine', HighConfidencePhishAction: 'Quarantine', BulkSpamAction: 'MoveToJmf', PhishZapEnabled: true, SpamZapEnabled: true, AllowedSenderDomains: ['partner.example'], AllowedSenders: [], SpamQuarantineTag: 'DefaultFullAccessPolicy', HighConfidencePhishQuarantineTag: 'AdminOnlyAccessPolicy', WhenChanged: at }],
      rules: [], connection: [{ Name: 'Default', IsDefault: true, IPAllowList: ['203.0.113.10'], IPBlockList: [], EnableSafeList: false, WhenChanged: at }],
      outPolicies: [{ Name: 'Default', IsDefault: true, AutoForwardingMode: 'Automatic', RecipientLimitExternalPerHour: 0, RecipientLimitInternalPerHour: 0, RecipientLimitPerDay: 0, ActionWhenThresholdReached: 'BlockUserForToday', NotifyOutboundSpam: false, NotifyOutboundSpamRecipients: [], WhenChanged: at }],
      outRules: [], presetEop: [],
    },
    antimalware: { policies: [{ Name: 'Default', IsDefault: true, EnableFileFilter: true, FileTypes: ['ace', 'ani', 'exe'], FileTypeAction: 'Reject', ZapEnabled: true, QuarantineTag: 'AdminOnlyAccessPolicy', WhenChanged: at }], rules: [], presetEop: [] },
    safeattach: { policies: [{ Name: 'Built-In Protection Policy', IsBuiltInProtection: true, Enable: true, Action: 'Block', QuarantineTag: 'AdminOnlyAccessPolicy', WhenChanged: at }], rules: [], presetAtp: [], global: [{ EnableATPForSPOTeamsODB: true, EnableSafeDocs: false, AllowSafeDocsOpen: false }] },
    safelinks: { policies: [{ Name: 'Built-In Protection Policy', IsBuiltInProtection: true, EnableSafeLinksForEmail: true, EnableSafeLinksForTeams: true, EnableSafeLinksForOffice: true, ScanUrls: true, DeliverMessageAfterScan: true, EnableForInternalSenders: true, TrackClicks: true, AllowClickThrough: false, WhenChanged: at }], rules: [], presetAtp: [] },
    tabl: {
      senders: [{ Identity: 'RgAAAAA1', Value: 'partner.example', Action: 'Allow', ModifiedBy: 'admin@contoso.com', LastModifiedDateTime: '2026-06-01T10:00:00Z', ExpirationDate: '', LastUsedDate: '', Notes: 'Vendor invoices' }, { Identity: 'RgAAAAA2', Value: 'badsender.example', Action: 'Block', ModifiedBy: 'admin@contoso.com', LastModifiedDateTime: at, ExpirationDate: '2027-01-10T00:00:00Z', LastUsedDate: '2026-11-20T08:00:00Z', Notes: '' }],
      urls: [{ Identity: 'RgAAAAA3', Value: '*.partner.example/*', Action: 'Allow', ModifiedBy: 'admin@contoso.com', LastModifiedDateTime: at, ExpirationDate: '2026-12-01T00:00:00Z', LastUsedDate: '', Notes: '' }],
      files: [{ Identity: 'RgAAAAA4', Value: '768a813668695ef2483b2bde7cf5d1b2db0423a0d3e63e498f3ab6f2eb13ea3a', Action: 'Block', ModifiedBy: 'admin@contoso.com', LastModifiedDateTime: at, ExpirationDate: '', LastUsedDate: '', Notes: 'Known bad installer' }],
      ips: [],
      spoof: [{ Identity: 'a1b2', SpoofedUser: 'contoso.com', SendingInfrastructure: 'mailer.partner.example', SpoofType: 'Internal', Action: 'Allow' }],
    },
    emailauth: {
      dkim: [{ Domain: 'contoso.com', Name: 'contoso.com', Enabled: true, Status: 'Valid', Selector1KeySize: 2048, Selector2KeySize: 1024, Selector1CNAME: 'selector1-contoso-com._domainkey.contoso.onmicrosoft.com', WhenChanged: at }, { Domain: 'contoso.onmicrosoft.com', Name: 'contoso.onmicrosoft.com', Enabled: true, Status: 'Valid', Selector1KeySize: 2048, Selector2KeySize: 2048 }],
      arc: [{ ArcTrustedSealers: ['gateway.fabrikam.example'] }],
      accepted: [{ DomainName: 'contoso.com', DomainType: 'Authoritative', Default: true }, { DomainName: 'contoso.onmicrosoft.com', DomainType: 'Authoritative', Default: false, InitialDomain: true }],
    },
    advdelivery: {
      secOpsPolicy: [{ Name: 'SecOpsOverridePolicy', Enabled: true, SentTo: ['secops@contoso.com'], Comment: '' }],
      secOpsRule: [{ Name: '_Exe:SecOpsOverrid:1', SentTo: ['secops@contoso.com'], Mode: 'Enforce' }],
      secOpsNames: [{ DisplayName: 'SecOps team', PrimarySmtpAddress: 'secops@contoso.com' }],
      phishPolicy: [], phishRule: [], phishUrls: [],
    },
    enhanced: { inbound: [{ Name: 'From Northwind gateway', Enabled: true, ConnectorType: 'Partner', SenderIPAddresses: ['203.0.113.0/24'], EFSkipLastIP: false, EFSkipIPs: [], EFUsers: [], EFTestMode: false, RequireTls: true }] },
    quarantine: {
      policies: [
        { Name: 'AdminOnlyAccessPolicy', QuarantinePolicyType: 'QuarantinePolicy', EndUserQuarantinePermissionsValue: 0, EndUserQuarantinePermissions: 'PermissionToViewHeader: False, PermissionToDownload: False, PermissionToAllowSender: False, PermissionToBlockSender: False, PermissionToRequestRelease: False, PermissionToRelease: False, PermissionToPreview: False, PermissionToDelete: False', ESNEnabled: false, WhenChanged: at },
        { Name: 'DefaultFullAccessPolicy', QuarantinePolicyType: 'QuarantinePolicy', EndUserQuarantinePermissionsValue: 23, EndUserQuarantinePermissions: 'PermissionToViewHeader: False, PermissionToDownload: False, PermissionToAllowSender: True, PermissionToBlockSender: True, PermissionToRequestRelease: False, PermissionToRelease: True, PermissionToPreview: True, PermissionToDelete: True', ESNEnabled: false, WhenChanged: at },
      ],
      global: [{ Name: 'DefaultGlobalTag', QuarantinePolicyType: 'GlobalQuarantinePolicy', EndUserSpamNotificationFrequency: '3.00:00:00', OrganizationBrandingEnabled: false }],
      spamTags: [{ Name: 'Default', SpamQuarantineTag: 'DefaultFullAccessPolicy', HighConfidencePhishQuarantineTag: 'AdminOnlyAccessPolicy' }],
      phishTags: [{ Name: 'Office365 AntiPhish Default', SpoofQuarantineTag: 'DefaultFullAccessPolicy' }],
      malwareTags: [{ Name: 'Default', QuarantineTag: 'AdminOnlyAccessPolicy' }],
      safeAttachTags: [],
    },
  };
  sets.sender = {
    antiphish: sets.antiphish.policies, antispam: sets.antispam.policies, connection: sets.antispam.connection,
    tablSenders: sets.tabl.senders, tablIps: [{ Identity: 'RgAAAAA5', Value: '198.51.100.0/24', Action: 'Block', ExpirationDate: '' }], tablSpoof: sets.tabl.spoof,
    inbound: sets.enhanced.inbound, outbound: [{ Name: 'To Fabrikam over TLS', Enabled: true, RecipientDomains: ['fabrikam.example'], UseMXRecord: true, TlsSettings: 'DomainValidation', SmartHosts: [] }],
    accepted: sets.emailauth.accepted, arc: sets.emailauth.arc, dkim: sets.emailauth.dkim,
    remote: [{ Name: 'Default', DomainName: '*', AutoForwardEnabled: false, AutoReplyEnabled: true }],
  };
  const set = sets[area];
  if (!set) return { ok: false, message: `Unknown area ${area}.` };
  return { ok: true, source: 'demo', mode: 'threat', area, commands: [...Object.entries(set).map(([name, value]) => ({ ok: true, name, value })), ...(area === 'sender' ? [] : [{ ok: true, name: 'audit', value: audit }])] };
}
