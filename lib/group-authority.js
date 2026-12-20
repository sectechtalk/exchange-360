// Organization > Mail-enabled groups > Group types and PIM.
// Which service holds the master copy (source of authority) of each group type, and why only cloud security groups
// and Microsoft 365 groups can be managed in Microsoft Entra PIM for Groups. Owner request, 2026-12-02.
// Static and pure: the page needs no sign-in and reads nothing from the tenant.
// "Checked live" means opened in the real portal in example.com on 2026-12-02 (look only, nothing changed).
// Everything else comes from Microsoft Learn and is marked "Not confirmed live".

export const LIVE = 'Checked live';
export const UNCONFIRMED = 'Not confirmed live';
export const CHECKED_ON = '2 December 2026';

export const GROUP_AUTHORITY_HEADERS = ['Group type', 'Master copy (source of authority)', 'Where membership is changed', 'Copies in other services', 'PIM for Groups', 'How we know'];

export const GROUP_AUTHORITY = [
  {
    type: 'Security group (cloud)',
    master: 'Microsoft Entra ID',
    membership: 'Microsoft Entra admin center or Microsoft 365 admin center. Both edit the same Entra object.',
    copies: 'None. It has no mailbox, so Exchange Online holds no copy.',
    pim: 'Yes',
    source: UNCONFIRMED,
  },
  {
    type: 'Microsoft 365 group',
    master: 'Microsoft Entra ID',
    membership: 'Microsoft Entra ID decides who is in it, whichever admin center, Teams or Outlook you use to change it.',
    copies: 'Exchange Online keeps its own copy of the group object so mail works. The workloads live elsewhere: the group mailbox and calendar in Exchange Online, files in SharePoint, the team in Teams.',
    pim: 'Yes',
    source: UNCONFIRMED,
  },
  {
    type: 'Dynamic membership group (security or Microsoft 365)',
    master: 'Microsoft Entra ID',
    membership: 'Nobody adds people by hand. A membership rule in Entra decides who is in it.',
    copies: 'Same as the security or Microsoft 365 group it is.',
    pim: 'No. PIM needs assigned membership.',
    source: UNCONFIRMED,
  },
  {
    type: 'On-premises AD security group (sec.local)',
    master: 'On-premises Active Directory (sec.local)',
    membership: 'Active Directory on premises. Entra Connect copies the change to Entra.',
    copies: 'Microsoft Entra ID shows a read-only copy. You cannot change its members there.',
    pim: 'No. Its membership is controlled on premises.',
    source: UNCONFIRMED,
  },
  {
    type: 'Mail-enabled security group',
    master: 'Exchange Online',
    membership: 'Exchange admin center or Exchange Online PowerShell.',
    copies: 'Microsoft Entra ID shows a copy you cannot edit there.',
    pim: 'No. Entra is not the master copy.',
    source: UNCONFIRMED,
  },
  {
    type: 'Distribution list',
    master: 'Exchange Online',
    membership: 'Exchange admin center or Exchange Online PowerShell.',
    copies: 'Microsoft Entra ID shows a copy you cannot edit there.',
    pim: 'No. Entra is not the master copy, and it is not a security group.',
    source: UNCONFIRMED,
  },
  {
    type: 'Dynamic distribution group',
    master: 'Exchange Online',
    membership: 'A recipient filter in Exchange, worked out each time a message is sent.',
    copies: 'Not a group in Microsoft Entra ID.',
    pim: 'No.',
    source: UNCONFIRMED,
  },
  {
    type: 'Exchange role group (Exchange admin center > Roles > Admin roles)',
    master: 'Exchange Online',
    membership: 'Exchange admin center > Roles > Admin roles, or Add-RoleGroupMember. A plain Entra security group (for example a PIM group) can only be added with Add-RoleGroupMember; the portal picker does not offer it (both checked live).',
    copies: 'Not a group in Microsoft Entra ID.',
    pim: 'No, but its member can be a PIM-managed Entra security group, added with Add-RoleGroupMember.',
    source: UNCONFIRMED,
  },
];

// The plain-words version, as the owner approved it on 2026-12-02.
export const GROUP_AUTHORITY_PLAIN = [
  ['Security group', 'The object lives only in Entra. The Microsoft 365 admin center and the Entra portal both edit that same object. It has no mailbox, so Exchange doesn\'t hold a copy. The exception is an on-prem AD security group: it lives in sec.local and is copied into Entra as read-only, so it\'s managed on-prem.'],
  ['Microsoft 365 group', 'The group object also lives in Entra. Who\'s in it is decided there. Its workloads live in other services: the shared mailbox and calendar in Exchange Online, files in SharePoint, and the team in Teams. Exchange keeps its own copy of the group object so mail works, but Entra holds the master copy.'],
  ['Mail-enabled security groups and distribution lists', 'They are the reverse. Exchange is the master copy, and Entra shows a copy you can\'t edit there. That\'s why PIM can\'t manage them.'],
];

export const PIM_RULE = 'PIM for Groups can only manage a group whose master copy is in Microsoft Entra ID and whose members are assigned by hand: a cloud security group or a Microsoft 365 group. The group does not have to be role-assignable. Eligibility is always managed in Microsoft Entra PIM; Microsoft Graph and PowerShell are other ways to reach the same Entra service.';

// Opened in the real portals in example.com, look only.
export const GROUP_AUTHORITY_LIVE = [
  {
    where: 'Microsoft Entra admin center > ID Governance > Privileged Identity Management > Groups',
    url: 'https://entra.microsoft.com/#view/Microsoft_Azure_PIMCommon/CommonMenuBlade/~/aadgroup',
    seen: 'There is no "Discover groups" or "Manage groups" step any more. Every Entra group is already listed, with a "Show only PIM enabled groups" toggle. Click the group\'s name, then under Manage you get Roles, "Assignments (Preview)" and Settings.',
  },
  {
    where: 'PIM > Groups > (group) > Settings > Member > Edit',
    url: 'https://entra.microsoft.com/#view/Microsoft_Azure_PIMCommon/CommonMenuBlade/~/aadgroup',
    seen: '"Edit role setting - Member" has the tabs Activation, Assignment and Notification. Activation holds "Activation maximum duration (hours)", "On activation, require" (None, Azure MFA, or Microsoft Entra Conditional Access authentication context), "Require justification on activation", "Require ticket information on activation" and "Require approval to activate" with "Select approver(s)".',
  },
  {
    where: 'Exchange admin center > Roles > Admin roles > Add role group > Admins > Members',
    url: 'https://admin.exchange.microsoft.com/#/adminroles',
    seen: 'The Members picker does not offer plain (not mail-enabled) security groups. Searching for them returned nothing; it lists only users and mail-enabled groups. So an Entra PIM group cannot be added to an Exchange role group in the portal.',
  },
  {
    where: 'Exchange Online PowerShell: Add-RoleGroupMember',
    url: 'https://admin.exchange.microsoft.com/#/adminroles',
    seen: 'Add-RoleGroupMember "Exchange Data Recovery role" -Member "PIM-Exchange Data Recovery" succeeded, and Get-RoleGroupMember "Exchange Data Recovery role" lists the plain Entra security group (RecipientType Group). Get-Group cannot find it, because it is not an Exchange recipient. The portal pickers still do not offer it, so PowerShell is the only way to add it.',
  },
];

export const GROUP_AUTHORITY_UNCONFIRMED = [
  'That a mail-enabled security group cannot be turned on in PIM for Groups. Microsoft Learn says "any Microsoft Entra security group" except dynamic and on-premises synced groups, and does not name mail-enabled groups either way. Not tried in the portal yet.',
  'Every "Master copy" and "PIM for Groups" value in the table above, except where the Live checks pane says otherwise, comes from Microsoft Learn and has not been opened live.',
];

export const GROUP_AUTHORITY_LEARN = [
  ['Privileged Identity Management (PIM) for Groups', 'https://learn.microsoft.com/entra/id-governance/privileged-identity-management/concept-pim-for-groups'],
  ['Compare types of groups in Microsoft 365', 'https://learn.microsoft.com/microsoft-365/admin/create-groups/compare-groups'],
];

export function groupAuthorityRows() {
  return GROUP_AUTHORITY.map(g => [g.type, g.master, g.membership, g.copies, g.pim, g.source]);
}
