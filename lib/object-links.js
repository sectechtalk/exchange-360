// Links from one object in an Ex360 table to every Microsoft portal where that object can be changed.
// Design rule: link to the portals that modify the object, not to Graph. When a portal can open the
// object directly (by its ID or name in the URL) the link goes straight there. When it cannot, the link opens that
// portal's page for that kind of object and says "find <name> here" (his choice on 2026-11-22).
// Pure: no DOM, so tests can check every URL.

const M365 = 'https://admin.cloud.microsoft';
const ENTRA = 'https://entra.microsoft.com';
const AZURE = 'https://portal.azure.com';
const INTUNE = 'https://intune.microsoft.com';
const EAC = 'https://admin.exchange.microsoft.com';
const DEFENDER = 'https://security.microsoft.com';
const PURVIEW = 'https://purview.microsoft.com';
const TEAMS = 'https://admin.teams.microsoft.com';

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const isGuid = value => GUID.test(String(value || '').trim());
const enc = value => encodeURIComponent(String(value).trim());

// short: the chip text on the row. name: the full tooltip. direct: true when the URL opens this object itself.
const direct = (short, name, url) => ({ short, name, url, direct: true });
const find = (short, page, url) => ({ short, page, url, direct: false });

// Portal pages for each kind of object, used when a portal has no direct link to one object.
export const FIND_PAGES = {
  mailbox: [find('Exchange admin center', 'Recipients > Mailboxes', `${EAC}/#/mailboxes`)],
  resource: [find('Exchange admin center', 'Recipients > Resources', `${EAC}/#/resources`)],
  group: [find('Exchange admin center', 'Recipients > Groups', `${EAC}/#/groups`)],
  dynamicGroup: [find('Exchange admin center', 'Recipients > Groups > Dynamic distribution list', `${EAC}/#/groups`)],
  contact: [find('Exchange admin center', 'Recipients > Contacts', `${EAC}/#/contacts`), find('Microsoft 365 admin center', 'Users > Contacts', `${M365}/#/contacts`)],
  publicFolder: [find('Exchange admin center', 'Public folders', `${EAC}/#/publicfolders`)],
  domain: [find('Microsoft Entra admin center', 'Domain names', `${ENTRA}/#view/Microsoft_AAD_IAM/DomainsManagementMenuBlade/~/CustomDomainNames`), find('Exchange admin center', 'Mail flow > Accepted domains', `${EAC}/#/accepteddomains`)],
  dkim: [find('Microsoft Defender portal', 'Email authentication settings > DKIM', `${DEFENDER}/authentication?viewid=DKIM`)],
  transportRule: [find('Exchange admin center', 'Mail flow > Rules', `${EAC}/#/transportrules`)],
  connector: [find('Exchange admin center', 'Mail flow > Connectors', `${EAC}/#/connectors`)],
  remoteDomain: [find('Exchange admin center', 'Mail flow > Remote domains', `${EAC}/#/remotedomains`)],
  antiSpam: [find('Microsoft Defender portal', 'Policies > Anti-spam', `${DEFENDER}/antispam`)],
  antiPhish: [find('Microsoft Defender portal', 'Policies > Anti-phishing', `${DEFENDER}/antiphishing`)],
  antiMalware: [find('Microsoft Defender portal', 'Policies > Anti-malware', `${DEFENDER}/antimalwarev2`)],
  safeLinks: [find('Microsoft Defender portal', 'Policies > Safe Links', `${DEFENDER}/safelinksv2`)],
  safeAttachments: [find('Microsoft Defender portal', 'Policies > Safe Attachments', `${DEFENDER}/safeattachmentv2`)],
  outbound: [find('Microsoft Defender portal', 'Policies > Anti-spam > Anti-spam outbound policy', `${DEFENDER}/antispam`)],
  connectionFilter: [find('Microsoft Defender portal', 'Policies > Anti-spam > Connection filter policy', `${DEFENDER}/antispam`)],
  presetPolicy: [find('Microsoft Defender portal', 'Policies > Preset security policies', `${DEFENDER}/presetSecurityPolicies`)],
  quarantinePolicy: [find('Microsoft Defender portal', 'Quarantine policies', `${DEFENDER}/quarantinePolicies`)],
  quarantineMessage: [find('Microsoft Defender portal', 'Quarantine', `${DEFENDER}/quarantine`)],
  message: [find('Exchange admin center', 'Mail flow > Message trace', `${EAC}/#/messagetrace`), find('Microsoft Defender portal', 'Message trace', `${DEFENDER}/messagetrace`)],
  roleGroup: [find('Exchange admin center', 'Roles > Admin roles', `${EAC}/#/adminroles`)],
  userRolePolicy: [find('Exchange admin center', 'Roles > User roles', `${EAC}/#/userroles`)],
  roleAssignment: [find('Exchange admin center', 'Roles > Admin roles (open the role group, Assigned roles)', `${EAC}/#/adminroles`)],
  migration: [find('Exchange admin center', 'Migration', `${EAC}/#/migration`)],
  inboxRule: [find('Outlook on the web', 'Settings > Mail > Rules (signed in as the mailbox owner)', 'https://outlook.office.com/mail/options/mail/rules')],
  dlp: [find('Microsoft Purview portal', 'Data loss prevention > Policies', `${PURVIEW}/datalossprevention/policies`)],
  label: [find('Microsoft Purview portal', 'Information protection > Sensitivity labels', `${PURVIEW}/informationprotection/informationprotectionlabels/sensitivitylabels`)],
  labelPolicy: [find('Microsoft Purview portal', 'Information protection > Publishing policies', `${PURVIEW}/informationprotection/labelpolicies`)],
  retention: [find('Microsoft Purview portal', 'Data lifecycle management > Retention policies', `${PURVIEW}/datalifecyclemanagement/retention`)],
  retentionLabel: [find('Microsoft Purview portal', 'Data lifecycle management > Retention labels', `${PURVIEW}/datalifecyclemanagement/retentionlabels`)],
  ediscovery: [find('Microsoft Purview portal', 'eDiscovery > Cases', `${PURVIEW}/ediscovery`)],
  purviewRole: [find('Microsoft Purview portal', 'Settings > Roles and scopes', `${PURVIEW}/permissions`)],
  entraRole: [find('Microsoft Entra admin center', 'Roles and administrators', `${ENTRA}/#view/Microsoft_AAD_IAM/RolesManagementMenuBlade/~/AllRoles`), find('Microsoft 365 admin center', 'Roles > Role assignments', `${M365}/#/rbac/directory`)],
  signIn: [find('Microsoft Entra admin center', 'Monitoring > Sign-in logs', `${ENTRA}/#view/Microsoft_AAD_IAM/SignInLogsList.ReactView`)],
  license: [find('Microsoft Entra admin center', 'Licenses > All products', `${ENTRA}/#view/Microsoft_AAD_IAM/LicensesMenuBlade/~/Products`)],
  healthService: [find('Microsoft 365 admin center', 'Health > Service health', `${M365}/#/servicehealth`)],
  journalRule: [find('Microsoft Purview portal', 'Data lifecycle management > Exchange (legacy) > Journal rules', `${PURVIEW}/datalifecyclemanagement/exchange/journalrules`)],
  tenantAllowBlock: [find('Microsoft Defender portal', 'Policies & rules > Threat policies > Tenant Allow/Block Lists', `${DEFENDER}/tenantAllowBlockList`)],
  advancedDelivery: [find('Microsoft Defender portal', 'Policies & rules > Threat policies > Advanced delivery', `${DEFENDER}/advanceddelivery`)],
  autoLabel: [find('Microsoft Purview portal', 'Information protection > Policies > Auto-labeling policies', `${PURVIEW}/informationprotection/autolabeling`)],
  // Opened in a signed-in browser 2026-11-29: the old .../sensitiveinfotypes route never finishes loading; the menu item
  // Information Protection > Classifiers > Sensitive info types (classic) opens .../multicloudsensitiveinfotypes. User tags
  // and Restricted entities were opened the same day and load as written.
  sit: [find('Microsoft Purview portal', 'Information Protection > Classifiers > Sensitive info types (classic)', `${PURVIEW}/informationprotection/dataclassification/multicloudsensitiveinfotypes`)],
  // Opened in a signed-in browser 2026-11-29: Policies & rules > Threat policies > Email authentication settings has two
  // tabs, ARC and DKIM. DNSSEC and inbound SMTP DANE are on neither, nor on the Exchange admin center accepted domain
  // flyout, nor on the Microsoft 365 admin center domain page (Overview, DNS records), so they are PowerShell only.
  arc: [find('Microsoft Defender portal', 'Policies & rules > Threat policies > Email authentication settings > ARC', `${DEFENDER}/authentication?viewid=ARC`)],
  restrictedEntity: [find('Microsoft Defender portal', 'Email & collaboration > Review > Restricted entities', `${DEFENDER}/restrictedentities`)],
  priorityAccount: [find('Microsoft Defender portal', 'Settings > Email & collaboration > User tags > Priority account', `${DEFENDER}/securitysettings/userTags`)],
};
// Where each kind of object is stored: the service that owns it, and so the portal that is its home. Every other
// portal shows a copy of some of its settings. Matched against a link's portal name.
const EXO = /Exchange admin center/i, DEF = /Defender/i, PUR = /Purview/i, ENT = /Entra/i, M365A = /Microsoft 365 admin center/i, OWA = /Outlook on the web/i;
export const HOME_PORTAL = {
  mailbox: EXO, resource: EXO, mailuser: EXO, contact: EXO, dynamicGroup: EXO, group: EXO, publicFolder: EXO, transportRule: EXO, connector: EXO,
  remoteDomain: EXO, domain: M365A, roleGroup: EXO, userRolePolicy: EXO, roleAssignment: EXO, migration: EXO, message: EXO,
  antiSpam: DEF, antiPhish: DEF, antiMalware: DEF, safeLinks: DEF, safeAttachments: DEF, outbound: DEF, connectionFilter: DEF, presetPolicy: DEF,
  quarantinePolicy: DEF, quarantineMessage: DEF, tenantAllowBlock: DEF, advancedDelivery: DEF, dkim: DEF, alert: DEF, incident: DEF,
  dlp: PUR, label: PUR, labelPolicy: PUR, retention: PUR, retentionLabel: PUR, ediscovery: PUR, purviewRole: PUR, journalRule: PUR, autoLabel: PUR, sit: PUR, restrictedEntity: DEF, priorityAccount: DEF, arc: DEF,
  user: ENT, m365group: ENT, entraRole: ENT, signIn: ENT, servicePrincipal: ENT, caPolicy: ENT,
  sku: M365A, license: M365A, healthService: M365A, healthIssue: M365A, inboxRule: OWA,
};

// The PowerShell that returns every setting of one object: no portal shows all of them. Exchange Online PowerShell
// (Connect-ExchangeOnline) unless marked Security & Compliance (Connect-IPPSSession) or Microsoft Graph (Connect-MgGraph).
const q = v => `'${String(v).replace(/'/g, "''")}'`;
const read = (cmd, id, param = '-Identity') => (id ? `${cmd} ${param} ${q(id)} | Format-List *` : `${cmd} | Format-List *`);
export const SHELLS = { exo: 'Exchange Online PowerShell (Connect-ExchangeOnline)', scc: 'Security & Compliance PowerShell (Connect-IPPSSession)', graph: 'Microsoft Graph PowerShell (Connect-MgGraph)' };
export function getCommand(kind, obj = {}) {
  const name = String(obj.name || '').trim();
  const id = String(obj.id || '').trim();
  const who = id || obj.upn || name;
  const type = String(obj.type || '');
  // A protection policy and the rule that says who it applies to (the rule names its policy in a property).
  const pair = (p, r, prop) => [read(p, name), `${r}${name ? ` | Where-Object ${prop} -eq ${q(name)}` : ''} | Format-List *`];
  const exo = lines => ({ shell: SHELLS.exo, lines: [].concat(lines) });
  const scc = lines => ({ shell: SHELLS.scc, lines: [].concat(lines) });
  switch (kind) {
    case 'mailbox': case 'resource': return exo([read('Get-Mailbox', who), read('Get-MailboxStatistics', who)]);
    case 'mailuser': return exo(read('Get-MailUser', who));
    case 'contact': return exo(read('Get-MailContact', who));
    case 'dynamicGroup': return exo(read('Get-DynamicDistributionGroup', who));
    case 'group': return exo(/GroupMailbox|Microsoft 365|Unified/i.test(type) ? read('Get-UnifiedGroup', who) : read('Get-DistributionGroup', who));
    case 'm365group': return exo(read('Get-UnifiedGroup', who));
    case 'publicFolder': return exo(read('Get-MailPublicFolder', who));
    case 'transportRule': return exo(read('Get-TransportRule', id || name));
    case 'connector': return exo(/outbound/i.test(type) ? read('Get-OutboundConnector', name) : /inbound/i.test(type) ? read('Get-InboundConnector', name) : [read('Get-InboundConnector', name), read('Get-OutboundConnector', name)]);
    case 'remoteDomain': return exo(read('Get-RemoteDomain', name));
    case 'domain': return exo(read('Get-AcceptedDomain', name));
    case 'dkim': return exo(read('Get-DkimSigningConfig', name));
    case 'roleGroup': return exo(read('Get-RoleGroup', name));
    case 'userRolePolicy': return exo(read('Get-RoleAssignmentPolicy', name));
    case 'antiSpam': return exo(pair('Get-HostedContentFilterPolicy', 'Get-HostedContentFilterRule', 'HostedContentFilterPolicy'));
    case 'outbound': return exo(pair('Get-HostedOutboundSpamFilterPolicy', 'Get-HostedOutboundSpamFilterRule', 'HostedOutboundSpamFilterPolicy'));
    case 'antiMalware': return exo(pair('Get-MalwareFilterPolicy', 'Get-MalwareFilterRule', 'MalwareFilterPolicy'));
    case 'antiPhish': return exo(pair('Get-AntiPhishPolicy', 'Get-AntiPhishRule', 'AntiPhishPolicy'));
    case 'safeLinks': return exo(pair('Get-SafeLinksPolicy', 'Get-SafeLinksRule', 'SafeLinksPolicy'));
    case 'safeAttachments': return exo(pair('Get-SafeAttachmentPolicy', 'Get-SafeAttachmentRule', 'SafeAttachmentPolicy'));
    case 'connectionFilter': return exo(read('Get-HostedConnectionFilterPolicy', name));
    case 'presetPolicy': return exo([read('Get-EOPProtectionPolicyRule', name), read('Get-ATPProtectionPolicyRule', name)]);
    case 'quarantinePolicy': return exo(read('Get-QuarantinePolicy', name));
    case 'tenantAllowBlock': return exo(['Sender', 'Url', 'FileHash', 'IP'].map(t => `Get-TenantAllowBlockListItems -ListType ${t}${name ? ` | Where-Object Value -eq ${q(name)}` : ''} | Format-List *`));
    case 'advancedDelivery': return exo(/secops/i.test(name) ? [read('Get-SecOpsOverridePolicy', ''), read('Get-ExoSecOpsOverrideRule', '')] : [read('Get-PhishSimOverridePolicy', ''), read('Get-ExoPhishSimOverrideRule', '')]);
    case 'journalRule': return exo(read('Get-JournalRule', name));
    case 'externalTag': return exo(read('Get-ExternalInOutlook', ''));
    case 'transportConfig': return exo(read('Get-TransportConfig', ''));
    case 'mrmPolicy': return exo(read('Get-RetentionPolicy', name));
    case 'inboxRule': return exo(`Get-InboxRule -Mailbox <mailbox>${name ? ` | Where-Object Name -eq ${q(name)}` : ''} | Format-List *`);
    case 'dlp': { const [pol, rule] = name.split(' > '); return scc([read('Get-DlpCompliancePolicy', pol), rule ? read('Get-DlpComplianceRule', rule) : `Get-DlpComplianceRule${pol ? ` -Policy ${q(pol)}` : ''} | Format-List *`]); }
    case 'label': return scc(read('Get-Label', name));
    case 'labelPolicy': return scc(read('Get-LabelPolicy', name));
    case 'autoLabel': return scc([read('Get-AutoSensitivityLabelPolicy', name), `Get-AutoSensitivityLabelRule${name ? ` -Policy ${q(name)}` : ''} | Format-List *`]);
    case 'retention': return scc([read('Get-RetentionCompliancePolicy', name), `Get-RetentionComplianceRule${name ? ` -Policy ${q(name)}` : ''} | Format-List *`]);
    case 'retentionLabel': return scc(read('Get-ComplianceTag', name));
    case 'arc': return exo(read('Get-ArcConfig', ''));
    case 'dnssec': return exo(name ? `Get-DnssecStatusForVerifiedDomain -DomainName ${q(name)} | Format-List *` : "Get-AcceptedDomain | ForEach-Object { Get-DnssecStatusForVerifiedDomain -DomainName $_.DomainName } | Format-List *");
    case 'dane': return exo(name ? `Get-SmtpDaneInboundStatus -DomainName ${q(name)} | Format-List *` : "Get-AcceptedDomain | ForEach-Object { Get-SmtpDaneInboundStatus -DomainName $_.DomainName } | Format-List *");
    case 'sit': return scc(read('Get-DlpSensitiveInformationType', name));
    case 'restrictedEntity': return exo(name ? `Get-BlockedSenderAddress -SenderAddress ${q(name)} | Format-List *` : 'Get-BlockedSenderAddress | Format-List *');
    case 'priorityAccount': return exo(name ? read('Get-User', who) : 'Get-User -IsVIP -ResultSize Unlimited | Format-List *');
    case 'ediscovery': return scc(/hold/i.test(type) ? read('Get-CaseHoldPolicy', name) : read('Get-ComplianceCase', name));
    case 'user': return { shell: SHELLS.graph, lines: [who ? `Get-MgUser -UserId ${q(who)} -Property * | Format-List *` : 'Get-MgUser -All | Format-List *'] };
    default: return null;
  }
}

// Settings that no portal shows: only PowerShell changes them.
export const POWERSHELL_ONLY = {
  authPolicy: 'Set-AuthenticationPolicy',
  managementScope: 'Set-ManagementScope',
  appAccessPolicy: 'Set-ApplicationAccessPolicy',
  externalTag: 'Set-ExternalInOutlook',
  transportConfig: 'Set-TransportConfig',
  // The classic Exchange admin center (admin.exchange.microsoft.com/ecp/) returns 404 (checked in a signed-in browser
  // 2026-11-23), and the new one has no page for these, so PowerShell is the only place left.
  mrmPolicy: 'Set-RetentionPolicy',
  owaPolicy: 'Set-OwaMailboxPolicy',
  // No portal page has these (checked live 2026-11-29, see FIND_PAGES.arc). Ex360 never runs them; it only names them.
  dnssec: 'Enable-DnssecForVerifiedDomain or Disable-DnssecForVerifiedDomain (one domain at a time; enabling gives the domain a new MX target that you then publish at your DNS host)',
  dane: 'Enable-SmtpDaneInbound or Disable-SmtpDaneInbound (one domain at a time; DNSSEC must be enabled for the domain first)',
};

// Exchange admin center flyouts that open one object by ID. Route patterns read from the Exchange admin center's
// own route table and opened in a signed-in browser on 2026-11-25: ResourceDetails, MailboxDetails and ContactDetails
// take the Entra object ID (ExternalDirectoryObjectId); GroupDetails takes the Entra object ID, or the Exchange Guid for a
// dynamic distribution list (tab 7); ruleDetails and userroledetails take the Exchange Guid.
export const EAC_LINKS = {
  mailbox: id => `${EAC}/#/mailboxes/:/MailboxDetails/${id}`,
  resource: id => `${EAC}/#/resources/:/ResourceDetails/${id}`,
  contact: (id, flavor) => `${EAC}/#/contacts/:/ContactDetails/${flavor}/${id}`,
  dynamicGroup: id => `${EAC}/#/groups/:/GroupDetails/${id}/7`,
  transportRule: id => `${EAC}/#/transportrules/:/ruleDetails/${id}/viewinflyoutpanel`,
  userRolePolicy: id => `${EAC}/#/userroles/:/userroledetails/${id}`,
};
export const GUEST_NOTE = 'Guest mail users are managed in Entra. The Exchange admin center shows one only when you click its name in Recipients > Contacts.';
// The Exchange admin center opens a contact only under its kind: mailContact, mailUser or guestMailUser.
export function contactFlavor(type) {
  const t = String(type || '');
  if (/Guest/i.test(t)) return 'guestMailUser';
  if (/MailUser/i.test(t)) return 'mailUser';
  return 'mailContact';
}

function userLinks(id, upn) {
  return [
    direct('Microsoft 365 admin center', 'Microsoft 365 admin center: user details (licenses, mail, sign-in block)', `${M365}/#/users/:/UserDetails/${id}`),
    direct('Entra', 'Microsoft Entra admin center: user overview (properties, groups, roles, authentication methods)', `${ENTRA}/#view/Microsoft_AAD_UsersAndTenants/UserProfileMenuBlade/~/overview/userId/${id}`),
    direct('Azure portal', 'Azure portal: Microsoft Entra user overview', `${AZURE}/#view/Microsoft_AAD_UsersAndTenants/UserProfileMenuBlade/~/overview/userId/${id}`),
    direct('Intune', 'Microsoft Intune admin center: the user\'s devices and app protection', `${INTUNE}/#view/Microsoft_AAD_UsersAndTenants/UserProfileMenuBlade/~/overview/userId/${id}`),
    direct('Defender', 'Microsoft Defender portal: user page (alerts, activity)', `${DEFENDER}/user?aad=${id}${upn ? `&upn=${enc(upn)}` : ''}`),
  ];
}
// The Microsoft 365 admin center opens one group only under the tab it lives on, and the last path part
// says which kind it is (read live 2026-11-22). A wrong pair opens the right name with the wrong owners and
// settings, so an unknown kind falls back to the Active teams & groups list.
const M365_GROUP_TABS = { m365: ['UnifiedGroup', 0], security: ['CombinedSecurityGroup', 1], distribution: ['DistributionList', 2] };
export function groupFlavor(m365, type) {
  if (m365) return 'm365';
  const t = String(type || '');
  if (/^(m365|security|distribution)$/.test(t)) return t;
  if (/Unified|GroupMailbox/i.test(t)) return 'm365';
  if (/Security/i.test(t)) return 'security';
  if (/Distribution|RoomList/i.test(t)) return 'distribution';
  return '';
}
function groupLinks(id, m365, type) {
  const tab = M365_GROUP_TABS[groupFlavor(m365, type)];
  const out = [
    tab
      ? direct('Microsoft 365 admin center', 'Microsoft 365 admin center: group details (members, owners, settings)', `${M365}/#/groups/_/${tab[0]}/:/GroupDetails/${id}/${tab[1]}`)
      : find('Microsoft 365 admin center', 'Teams & groups > Active teams & groups', `${M365}/#/groups`),
    ...(tab ? [direct('Exchange admin center', 'Exchange admin center: group details (members, owners, delivery settings)', `${EAC}/#/groups/:/GroupDetails/${id}/${tab[1]}`)] : []),
    direct('Entra', 'Microsoft Entra admin center: group overview', `${ENTRA}/#view/Microsoft_AAD_IAM/GroupDetailsMenuBlade/~/Overview/groupId/${id}`),
    direct('Azure portal', 'Azure portal: Microsoft Entra group overview', `${AZURE}/#view/Microsoft_AAD_IAM/GroupDetailsMenuBlade/~/Overview/groupId/${id}`),
  ];
  if (m365) out.push(direct('Teams admin center', 'Teams admin center: the team for this group (only when the group has a team)', `${TEAMS}/teams/manage/${id}`));
  return out;
}

/**
 * kind: mailbox | resource | user | group | m365group | dynamicGroup | contact | publicFolder | address | domain |
 *       sku | servicePrincipal | caPolicy | entraRole | healthIssue | healthService | alert | incident | signIn,
 *       any key of FIND_PAGES, or any key of POWERSHELL_ONLY.
 * obj: { id, upn, name, skuId, appId, type } as the kind needs (type: a group's RecipientTypeDetails, or m365 | security | distribution).
 * Returns { links: [{ short, name|page, url, direct }], note } — links is never empty unless note says why.
 */
function rawPortalLinks(kind, obj = {}) {
  const id = String(obj.id || '').trim();
  const guid = isGuid(id);
  const findOf = key => (FIND_PAGES[key] || []).slice();
  switch (kind) {
    case 'mailbox':
      return { links: [...(guid ? [direct('Exchange admin center', 'Exchange admin center: mailbox properties (general, delegation, mail flow, email apps)', EAC_LINKS.mailbox(id)), ...userLinks(id, obj.upn)] : []), ...findOf('mailbox')], note: guid ? '' : 'Exchange did not return this mailbox\'s Entra object ID, so only the find-it pages are linked.' };
    case 'user':
      return { links: [...(guid ? userLinks(id, obj.upn) : []), ...findOf('mailbox')], note: guid ? '' : 'Exchange did not return this mailbox\'s Entra object ID, so only the find-it pages are linked.' };
    case 'resource':
      return { links: [...(guid ? [direct('Exchange admin center', 'Exchange admin center: room or equipment properties (booking, delegates, capacity)', EAC_LINKS.resource(id)), ...userLinks(id, obj.upn)] : []), ...findOf('resource')], note: guid ? '' : 'Exchange did not return this resource\'s Entra object ID, so only the find-it pages are linked.' };
    case 'mailuser': {
      // Mail users and guest mail users are Entra users too, so the Entra pages open them as well.
      const flavor = contactFlavor(obj.type || 'MailUser');
      // A guest mail user's Exchange admin center flyout opens only from a click in Recipients > Contacts: the same URL
      // opened fresh shows a blank page (checked in a signed-in browser 2026-11-29). The flyout itself says guests are
      // managed in Entra, so Entra is the guest's home and the Exchange admin center gets its find-it link.
      if (flavor === 'guestMailUser') {
        return { links: [...(guid ? userLinks(id, obj.upn).filter(l => l.short !== 'Intune') : []), ...findOf('contact')], note: GUEST_NOTE };
      }
      return { links: [...(guid ? [direct('Exchange admin center', 'Exchange admin center: contact properties', EAC_LINKS.contact(id, flavor)), ...userLinks(id, obj.upn).filter(l => l.short !== 'Intune')] : []), ...findOf('contact')], note: '' };
    }
    case 'dynamicGroup':
      return { links: [...(guid ? [direct('Exchange admin center', 'Exchange admin center: dynamic distribution list properties (membership rule, owners, delivery)', EAC_LINKS.dynamicGroup(id))] : []), ...findOf('dynamicGroup')], note: '' };
    case 'transportRule':
      return { links: [...(guid ? [direct('Exchange admin center', 'Exchange admin center: mail flow rule (conditions, actions, exceptions)', EAC_LINKS.transportRule(id))] : []), ...findOf('transportRule')], note: '' };
    case 'userRolePolicy':
      return { links: [...(guid ? [direct('Exchange admin center', 'Exchange admin center: user role policy (the roles it gives)', EAC_LINKS.userRolePolicy(id))] : []), ...findOf('userRolePolicy')], note: '' };
    case 'ediscovery':
      if (!guid) return { links: findOf('ediscovery'), note: '' };
      return { links: [direct('Microsoft Purview portal', 'Microsoft Purview portal: eDiscovery case', `${PURVIEW}/ediscovery/casespage/${id}${obj.name ? `?casename=${enc(obj.name)}` : ''}`), ...findOf('ediscovery')], note: '' };
    case 'group': case 'm365group':
      return { links: [...(guid ? groupLinks(id, kind === 'm365group', obj.type) : []), ...findOf('group')], note: guid ? '' : 'Exchange did not return this group\'s Entra object ID, so only the find-it pages are linked.' };
    case 'contact':
      if (!guid) return { links: findOf('contact'), note: '' };
      return { links: [direct('Exchange admin center', 'Exchange admin center: contact properties', EAC_LINKS.contact(id, contactFlavor(obj.type))), ...findOf('contact')], note: '' };
    case 'address': {
      // People Exchange names by address only (delegates, members): no object ID, so the find-it pages.
      return { links: [...findOf('mailbox'), find('Microsoft 365 admin center', 'Users > Active users', `${M365}/#/users`)], note: '' };
    }
    case 'domain': {
      const name = String(obj.name || '').trim().toLowerCase();
      if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(name)) return { links: findOf('domain'), note: '' };
      return { links: [direct('Microsoft 365 admin center', 'Microsoft 365 admin center: domain details (DNS records, services)', `${M365}/#/Domains/Details/${enc(name)}`), ...findOf('domain')], note: '' };
    }
    case 'sku': {
      const skuId = String(obj.skuId || '').trim();
      return { links: [...(isGuid(skuId) ? [direct('Microsoft 365 admin center', 'Microsoft 365 admin center: license details (assign and remove)', `${M365}/#/licensedetailpage?skuid=${skuId}`)] : []), ...findOf('license')], note: '' };
    }
    case 'servicePrincipal':
      if (!guid) return { links: [find('Microsoft Entra admin center', 'Enterprise applications', `${ENTRA}/#view/Microsoft_AAD_IAM/StartboardApplicationsMenuBlade/~/AppAppsPreview`)], note: '' };
      return { links: [
        direct('Entra', 'Microsoft Entra admin center: enterprise application', `${ENTRA}/#view/Microsoft_AAD_IAM/ManagedAppMenuBlade/~/Overview/objectId/${id}${isGuid(obj.appId) ? `/appId/${String(obj.appId).trim()}` : ''}`),
        direct('Azure portal', 'Azure portal: enterprise application', `${AZURE}/#view/Microsoft_AAD_IAM/ManagedAppMenuBlade/~/Overview/objectId/${id}${isGuid(obj.appId) ? `/appId/${String(obj.appId).trim()}` : ''}`),
      ], note: '' };
    case 'caPolicy':
      if (!guid) return { links: [find('Microsoft Entra admin center', 'Conditional Access > Policies', `${ENTRA}/#view/Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade/~/Policies`)], note: '' };
      return { links: [
        direct('Entra', 'Microsoft Entra admin center: Conditional Access policy', `${ENTRA}/#view/Microsoft_AAD_ConditionalAccess/PolicyBlade/policyId/${id}`),
        direct('Azure portal', 'Azure portal: Conditional Access policy', `${AZURE}/#view/Microsoft_AAD_ConditionalAccess/PolicyBlade/policyId/${id}`),
      ], note: '' };
    case 'healthIssue':
      if (!/^[A-Za-z]{2,}\d+$/.test(id)) return { links: findOf('healthService'), note: '' };
      return { links: [direct('Microsoft 365 admin center', 'Microsoft 365 admin center: service health issue', `${M365}/#/servicehealth/:/alerts/${enc(id)}`)], note: '' };
    case 'alert':
      if (!/^[\w-]{6,}$/.test(id)) return { links: [find('Microsoft Defender portal', 'Incidents & alerts > Alerts', `${DEFENDER}/alerts`)], note: '' };
      return { links: [direct('Defender', 'Microsoft Defender portal: alert', `${DEFENDER}/alerts/${enc(id)}`)], note: '' };
    case 'incident':
      if (!/^\d+$/.test(id)) return { links: [find('Microsoft Defender portal', 'Incidents & alerts > Incidents', `${DEFENDER}/incidents`)], note: '' };
      return { links: [direct('Defender', 'Microsoft Defender portal: incident', `${DEFENDER}/incidents/${id}`)], note: '' };
    default:
      if (POWERSHELL_ONLY[kind]) return { links: [], note: `No portal shows this. Change it in Exchange Online PowerShell with ${POWERSHELL_ONLY[kind]}.` };
      if (FIND_PAGES[kind]) return { links: findOf(kind), note: '' };
      return { links: [], note: 'No portal page is known for this object.' };
  }
}

// The Entra admin center, Azure portal and Intune admin center open a #view link in whichever directory the browser used
// last. Someone who also signs in to another tenant (a lab tenant, a customer tenant as a guest) then gets "The group could
// not be found" (404) for an object that does exist. '#@<tenant>/view/...' makes the portal sign in to this tenant first
// (checked 2026-11-28: the sign-in goes to login.microsoftonline.com/<tenant>/). Set once from /api/session.
let tenantHint = '';
export function setTenantHint(value) {
  const v = String(value || '').trim();
  tenantHint = /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(v) || isGuid(v) ? v : '';
}
const DIRECTORY_PORTALS = /^(https:\/\/(?:entra\.microsoft\.com|portal\.azure\.com|intune\.microsoft\.com))\/#view\//;
// The Microsoft Defender portal opens in this tenant with ?tid=<tenant ID> (the form the portal itself puts in its links,
// for example https://security.microsoft.com/quarantinePolicies?tid=...). Set once from /api/session.
let tenantId = '';
export function setTenantId(value) {
  const v = String(value || '').trim();
  tenantId = isGuid(v) ? v : '';
}
const DEFENDER_PORTAL = /^https:\/\/security\.microsoft\.com(\/|$)/;
function withDefenderTenant(url) {
  if (!tenantId || !DEFENDER_PORTAL.test(url) || /[?&]tid=/.test(url)) return url;
  const [base, ...hash] = url.split('#');
  return `${base}${base.includes('?') ? '&' : '?'}tid=${tenantId}${hash.length ? `#${hash.join('#')}` : ''}`;
}
export function withTenant(url) {
  if (typeof url !== 'string') return url;
  const fixed = withDefenderTenant(url);
  if (!tenantHint) return fixed;
  return fixed.replace(DIRECTORY_PORTALS, `$1/#@${tenantHint}/view/`);
}

// Every portal that shows an object, its home portal first and marked home: true (the direct link when there is one).
// command: the PowerShell that returns every setting, when one exists.
export function portalLinks(kind, obj = {}) {
  const raw = rawPortalLinks(kind, obj);
  const out = { ...raw, links: raw.links.map(l => ({ ...l, url: withTenant(l.url) })) };
  const home = kind === 'mailuser' && contactFlavor(obj.type || 'MailUser') === 'guestMailUser' ? ENT : HOME_PORTAL[kind];
  let links = out.links.map(l => ({ ...l }));
  if (home) {
    const label = l => `${l.short || ''} ${l.name || ''}`;
    const i = [links.findIndex(l => l.direct && home.test(label(l))), links.findIndex(l => home.test(label(l)))].find(n => n >= 0);
    if (i !== undefined) { const [h] = links.splice(i, 1); links = [{ ...h, home: true }, ...links]; }
  }
  return { ...out, links, command: getCommand(kind, obj) };
}

// The words shown for one link: a direct link names the portal; a find link says where to look and for what.
export function linkTitle(link, label) {
  if (link.direct) return `Open ${label ? `${label} ` : ''}in ${link.name}`;
  return `${link.short}: find ${label ? `"${label}" ` : 'it '}here, under ${link.page}`;
}

// Recipient rows from the Single recipient search: source user | group | contact | exo | demo.
export function recipientKind(row = {}) {
  const type = String(row.type || '');
  if (row.source === 'contact' || /Contact/.test(type)) return 'contact';
  if (/MailUser/.test(type)) return 'mailuser';
  if (/PublicFolder/.test(type)) return 'publicFolder';
  if (/Dynamic/.test(type)) return 'dynamicGroup';
  if (/GroupMailbox|Unified/.test(type)) return 'm365group';
  if (row.source === 'group' || /Group|RoomList/.test(type)) return 'group';
  if (/Room|Equipment/.test(type)) return 'resource';
  return 'mailbox';
}
