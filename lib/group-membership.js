// Single recipient > Group and DL Memberships. Owner request, 2026-12-02 (his words: "I was looking specifically
// *ONLY* for Group and DL Memberships and not for paths to access to admin things."). Scope: one recipient's
// membership of distribution lists, mail-enabled security groups, Microsoft 365 groups, dynamic distribution lists and
// dynamic Microsoft 365 groups (direct, nested and dynamic), the owners, hidden from the GAL, joining and leaving, and
// groups synced from on-premises AD (sec.local), which are read-only in the cloud.
//
// One list of scenarios feeds four pages: the scenario matrix, the wizard (which runs each change in the UI), the
// PowerShell-only page (every scenario end to end, elevation included) and the Memberships table's row actions.
// The same functions write the PowerShell the wizard shows and the PowerShell page prints, so they never drift.
// Pure: no DOM, no network. Browser and Node both import this file.
//
// "Checked live" = opened in the real portal in example.com on 2 December 2026, look only, nothing saved.
// Everything else is from Microsoft Learn (a hint only) and says "Not confirmed live" until it is run.

export const CHECKED_ON = '2 December 2026';
export const LIVE = 'Checked live';
export const UNCONFIRMED = 'Not confirmed live';

// Entity 360's local elevation API (e360 PR #95). It answers only on this PC, to http://localhost:8360.
export const E360_DEFAULT_URL = 'http://localhost:3600';
// The wizard writes only to objects whose names start with this, unless EX360_GROUP_WRITE_PREFIX is set to empty.
export const DEFAULT_WRITE_PREFIX = 'LAB-';
export const CONFIRM_WORD = 'change-group-membership';

export const GROUP_TYPES = {
  dl: { label: 'Distribution list', eac: 'Distribution list', details: ['MailUniversalDistributionGroup', 'MailNonUniversalGroup'] },
  mesg: { label: 'Mail-enabled security group', eac: 'Mail-enabled security', details: ['MailUniversalSecurityGroup'] },
  m365: { label: 'Microsoft 365 group', eac: 'Microsoft 365', details: ['GroupMailbox'] },
  ddl: { label: 'Dynamic distribution list', eac: 'Dynamic distribution list', details: ['DynamicDistributionGroup'] },
  dynm365: { label: 'Dynamic Microsoft 365 group', eac: 'Microsoft 365', details: ['GroupMailbox'] },
  synced: { label: 'Synced from on-premises AD (sec.local)', eac: 'any tab, Sync status column', details: [] },
};
export const TYPE_KEYS = Object.keys(GROUP_TYPES);

// Which kind of group an Exchange recipient (plus the Graph flags merged in) is.
export function groupTypeOf(row = {}) {
  if (row.synced || row.IsDirSynced === true || row.onPremisesSyncEnabled === true) return 'synced';
  const d = String(row.RecipientTypeDetails || row.type || '');
  if (d === 'DynamicDistributionGroup') return 'ddl';
  if (d === 'GroupMailbox') return (row.dynamic || (row.groupTypes || []).includes('DynamicMembership')) ? 'dynm365' : 'm365';
  if (d === 'MailUniversalSecurityGroup') return 'mesg';
  if (d === 'MailUniversalDistributionGroup' || d === 'MailNonUniversalGroup') return 'dl';
  return TYPE_KEYS.includes(d) ? d : '';
}

// ---- Roles and elevation -------------------------------------------------------------------------------------
// Entra role template ids (the same in every tenant). The wizard asks Entity 360 which of these you are eligible for.
export const ENTRA_ROLES = {
  exchangeRecipient: { name: 'Exchange Recipient Administrator', id: '31392ffb-586c-42d1-9346-e59415a2cc4e' },
  exchange: { name: 'Exchange Administrator', id: '29232cdf-9323-42fd-ade2-1d097af3e4de' },
  groups: { name: 'Groups Administrator', id: 'fdd7a751-b60b-444a-984c-02652fe8fa1c' },
  global: { name: 'Global Administrator', id: '62e90394-69f5-4237-9190-012177145e10' },
};
const R = ENTRA_ROLES;
// What each kind of change needs. exo: the Exchange cmdlets (and parameters) Get-Command must show after you connect,
// because Exchange Online loads only what your roles allow. activate: Entra roles to activate in PIM, least first.
export const NEEDS = {
  read: { words: 'Any Exchange admin role that can read recipients (View-Only Recipients is enough). No elevation for reading.', exo: [{ cmdlet: 'Get-Recipient', params: [] }], activate: [] },
  dlMembers: { words: 'An owner of the group (Owners on the Members tab), with no admin role at all. Or Exchange role Distribution Groups (role groups Recipient Management or Organization Management), which Entra roles Exchange Recipient Administrator and Exchange Administrator give. An admin who is not an owner also needs -BypassSecurityGroupManagerCheck, which Learn says needs Organization Management or the Role Management role.', exo: [{ cmdlet: 'Add-DistributionGroupMember', params: ['BypassSecurityGroupManagerCheck'] }, { cmdlet: 'Remove-DistributionGroupMember', params: ['BypassSecurityGroupManagerCheck'] }], activate: [R.exchange, R.global] },
  dlSettings: { words: 'An owner of the group, or Exchange role Distribution Groups (Recipient Management or Organization Management). An admin who is not an owner also needs -BypassSecurityGroupManagerCheck.', exo: [{ cmdlet: 'Set-DistributionGroup', params: ['ManagedBy', 'BypassSecurityGroupManagerCheck'] }], activate: [R.exchange, R.global] },
  dlHidden: { words: 'Exchange role Mail Recipients or Distribution Groups (Recipient Management or Organization Management).', exo: [{ cmdlet: 'Set-DistributionGroup', params: ['HiddenFromAddressListsEnabled'] }], activate: [R.exchangeRecipient, R.exchange, R.global] },
  dlJoin: { words: 'An owner of the group, or Exchange role Distribution Groups.', exo: [{ cmdlet: 'Set-DistributionGroup', params: ['MemberJoinRestriction', 'MemberDepartRestriction'] }], activate: [R.exchangeRecipient, R.exchange, R.global] },
  m365Members: { words: 'An owner of the group, or Exchange role Distribution Groups / Mail Recipients in Exchange Online, or Entra role Groups Administrator in the Entra or Microsoft 365 admin center.', exo: [{ cmdlet: 'Add-UnifiedGroupLinks', params: [] }, { cmdlet: 'Remove-UnifiedGroupLinks', params: [] }], activate: [R.exchangeRecipient, R.groups, R.exchange, R.global] },
  m365Settings: { words: 'An owner of the group, or Exchange role Mail Recipients (Recipient Management), or Entra role Groups Administrator.', exo: [{ cmdlet: 'Set-UnifiedGroup', params: ['HiddenFromAddressListsEnabled', 'AccessType'] }], activate: [R.exchangeRecipient, R.groups, R.exchange, R.global] },
  ddl: { words: 'Exchange role Distribution Groups (Recipient Management or Organization Management). Owners of a dynamic distribution list cannot change its filter.', exo: [{ cmdlet: 'Set-DynamicDistributionGroup', params: ['RecipientFilter', 'ManagedBy', 'HiddenFromAddressListsEnabled'] }], activate: [R.exchangeRecipient, R.exchange, R.global] },
  dynm365: { words: 'Entra role Groups Administrator (or an owner of the group). The rule is an Entra setting: Exchange Online cannot change it. Ex360 needs the delegated Microsoft Graph permission Group.ReadWrite.All to save it.', exo: [], activate: [R.groups, R.global] },
  synced: { words: 'Rights in on-premises Active Directory (sec.local) over the group: Account Operators, a delegated OU right, or the group\'s Managed by. No cloud role can change it.', exo: [], activate: [] },
};
export const ELEVATION_ROLE_NAMES = [...new Set(Object.values(NEEDS).flatMap(n => n.activate.map(r => r.name)))];

// ---- PowerShell writers ---------------------------------------------------------------------------------------
// PowerShell single-quoted string: the only escape is '' for '. Line breaks become spaces.
export const psq = v => `'${String(v ?? '').replace(/[\r\n]+/g, ' ').replace(/['‘’]/g, "''")}'`;
// A value inside an OPATH single-quoted string, itself inside a double-quoted PowerShell string:
// ' doubled for OPATH, and ` " $ escaped for PowerShell.
const opath = v => String(v ?? '').replace(/'/g, "''").replace(/`/g, '``').replace(/"/g, '`"').replace(/\$/g, '`$');
// A whole OPATH filter inside a double-quoted PowerShell string: the filter's own quotes stay as written
// (checked live 5 December 2026: doubling them gives "Invalid filter syntax"); only ` " $ are escaped.
const psdq = v => String(v ?? '').replace(/[\r\n]+/g, ' ').replace(/`/g, '``').replace(/"/g, '`"').replace(/\$/g, '`$');
// One or more recipients, from p.members (array, or text split on commas and new lines) or p.member.
const memberList = p => {
  const raw = Array.isArray(p.members) ? p.members : String(p.members ?? '').split(/[,\r\n]+/);
  const list = raw.map(v => String(v).trim()).filter(Boolean);
  if (!list.length && String(p.member ?? '').trim()) list.push(String(p.member).trim());
  return list.length ? list.map(psq).join(',') : "'<recipient1>','<recipient2>'";
};
// Bulk writers: a dynamic Microsoft 365 group refuses member changes with this message.
const DYN_RULE_MSG = 'managed automatically by using a rule';
const ph = (v, placeholder) => (String(v ?? '').trim() ? psq(String(v).trim()) : `'<${placeholder}>'`);
const bypass = p => (p.bypass ? ' -BypassSecurityGroupManagerCheck' : '');
const bool = v => (v ? '$true' : '$false');

// p = { member, group, owner, value, filter, rule, from, upn, tenantId, bypass }
export const PS = {
  connect: p => `Connect-ExchangeOnline -UserPrincipalName ${ph(p.upn, 'you@yourdomain.com')} -ShowBanner:$false`,
  direct: p => [
    `$r  = Get-Recipient -Identity ${ph(p.member, 'recipient')}`,
    "$dn = $r.DistinguishedName -replace \"'\", \"''\"",
    "Get-Recipient -Filter \"Members -eq '$dn'\" -RecipientTypeDetails MailUniversalDistributionGroup,MailNonUniversalGroup,MailUniversalSecurityGroup,GroupMailbox -ResultSize Unlimited |",
    '  Sort-Object DisplayName | Format-Table DisplayName, PrimarySmtpAddress, RecipientTypeDetails, HiddenFromAddressListsEnabled, IsDirSynced',
  ].join('\n'),
  nested: p => [
    `$r = Get-Recipient -Identity ${ph(p.member, 'recipient')}`,
    '# Walk up from the direct groups: a group inside a group makes the recipient an indirect member.',
    '$seen = @{}; $queue = [System.Collections.Queue]::new(); $queue.Enqueue(@{ Dn = $r.DistinguishedName; Path = @() })',
    'while ($queue.Count -and $seen.Count -lt 200) {',
    '  $item = $queue.Dequeue(); $dn = $item.Dn -replace "\'", "\'\'"',
    "  foreach ($g in Get-Recipient -Filter \"Members -eq '$dn'\" -RecipientTypeDetails MailUniversalDistributionGroup,MailNonUniversalGroup,MailUniversalSecurityGroup,GroupMailbox -ResultSize Unlimited) {",
    '    if ($seen.ContainsKey($g.Guid)) { continue }',
    "    $seen[$g.Guid] = [pscustomobject]@{ Group = $g.DisplayName; Email = $g.PrimarySmtpAddress; Type = $g.RecipientTypeDetails; Membership = if ($item.Path.Count) { 'Nested via ' + ($item.Path -join ' > ') } else { 'Direct' } }",
    '    $queue.Enqueue(@{ Dn = $g.DistinguishedName; Path = $item.Path + $g.DisplayName })',
    '  }',
    '}',
    '$seen.Values | Sort-Object Membership, Group | Format-Table -AutoSize',
  ].join('\n'),
  dynamic: p => [
    `$r = Get-Recipient -Identity ${ph(p.member, 'recipient')}`,
    '# Dynamic distribution lists: test each filter against this one recipient.',
    'foreach ($d in Get-DynamicDistributionGroup -ResultSize Unlimited) {',
    "  $hit = Get-Recipient -RecipientPreviewFilter \"($($d.RecipientFilter)) -and (PrimarySmtpAddress -eq '$($r.PrimarySmtpAddress)')\" -OrganizationalUnit $d.RecipientContainer -ResultSize 1 -ErrorAction SilentlyContinue",
    "  if ($hit) { [pscustomobject]@{ Group = $d.DisplayName; Email = $d.PrimarySmtpAddress; Filter = $d.RecipientFilter } }",
    '}',
    '# Dynamic Microsoft 365 groups are Entra groups with a membership rule (Microsoft Graph PowerShell):',
    '# Only Entra users can be in one: mail contacts and groups are skipped (Graph answers 404 for them).',
    "if ($r.RecipientTypeDetails -notmatch 'Contact|Group') {",
    "  Connect-MgGraph -Scopes 'GroupMember.Read.All' -NoWelcome",
    `  Get-MgUserTransitiveMemberOfAsGroup -UserId $r.ExternalDirectoryObjectId -All | Where-Object { $_.GroupTypes -contains 'DynamicMembership' } |`,
    '    Format-Table DisplayName, Mail, MembershipRule',
    '}',
  ].join('\n'),
  addMember: p => `Add-DistributionGroupMember -Identity ${ph(p.group, 'group')} -Member ${ph(p.member, 'recipient')}${bypass(p)}`,
  removeMember: p => `Remove-DistributionGroupMember -Identity ${ph(p.group, 'group')} -Member ${ph(p.member, 'recipient')}${bypass(p)} -Confirm:$false`,
  replaceMembers: p => `Update-DistributionGroupMember -Identity ${ph(p.group, 'group')} -Members ${memberList(p)}${bypass(p)} -Confirm:$false`,
  verifyMembers: p => `Get-DistributionGroupMember -Identity ${ph(p.group, 'group')} -ResultSize Unlimited | Format-Table DisplayName, PrimarySmtpAddress, RecipientTypeDetails`,
  addM365Member: p => `Add-UnifiedGroupLinks -Identity ${ph(p.group, 'group')} -LinkType Members -Links ${ph(p.member, 'user')}`,
  removeM365Member: p => `Remove-UnifiedGroupLinks -Identity ${ph(p.group, 'group')} -LinkType Members -Links ${ph(p.member, 'user')} -Confirm:$false`,
  verifyM365: p => `Get-UnifiedGroupLinks -Identity ${ph(p.group, 'group')} -LinkType Members | Format-Table DisplayName, PrimarySmtpAddress\nGet-UnifiedGroupLinks -Identity ${ph(p.group, 'group')} -LinkType Owners | Format-Table DisplayName, PrimarySmtpAddress`,
  addOwner: p => `Set-DistributionGroup -Identity ${ph(p.group, 'group')} -ManagedBy @{Add=${ph(p.member, 'recipient')}}${bypass(p)}`,
  removeOwner: p => `Set-DistributionGroup -Identity ${ph(p.group, 'group')} -ManagedBy @{Remove=${ph(p.member, 'recipient')}}${bypass(p)}`,
  verifyOwners: p => `(Get-DistributionGroup -Identity ${ph(p.group, 'group')}).ManagedBy`,
  addM365Owner: p => (p.dynamic
    ? [
      '# A dynamic group\'s members follow its rule, so only the owner is added (checked live 5 December 2026).',
      `Add-UnifiedGroupLinks -Identity ${ph(p.group, 'group')} -LinkType Owners -Links ${ph(p.member, 'user')}`,
    ]
    : [
      '# An owner of a Microsoft 365 group must also be a member. Add as member first, then as owner.',
      `Add-UnifiedGroupLinks -Identity ${ph(p.group, 'group')} -LinkType Members -Links ${ph(p.member, 'user')}`,
      `Add-UnifiedGroupLinks -Identity ${ph(p.group, 'group')} -LinkType Owners -Links ${ph(p.member, 'user')}`,
    ]).join('\n'),
  removeM365Owner: p => `Remove-UnifiedGroupLinks -Identity ${ph(p.group, 'group')} -LinkType Owners -Links ${ph(p.member, 'user')} -Confirm:$false`,
  ddlOwner: p => `Set-DynamicDistributionGroup -Identity ${ph(p.group, 'group')} -ManagedBy ${ph(p.member, 'owner')}`,
  ddlOwnerUndo: p => [
    '# Put back the owner that the check before the change showed, or clear the owner:',
    `Set-DynamicDistributionGroup -Identity ${ph(p.group, 'group')} -ManagedBy ${String(p.from ?? '').trim() ? psq(String(p.from).trim()) : '$null'}`,
  ].join('\n'),
  ddlFilter: p => `Set-DynamicDistributionGroup -Identity ${ph(p.group, 'group')} -RecipientFilter "${psdq(p.filter || "(RecipientTypeDetails -eq 'UserMailbox') -and (Department -eq 'Sales')")}"`,
  ddlPreview: p => [
    `$d = Get-DynamicDistributionGroup -Identity ${ph(p.group, 'group')}`,
    "Get-Recipient -RecipientPreviewFilter $d.RecipientFilter -OrganizationalUnit $d.RecipientContainer -ResultSize Unlimited | Format-Table DisplayName, PrimarySmtpAddress, RecipientTypeDetails",
    '# Is one recipient in it?',
    `Get-Recipient -RecipientPreviewFilter "($($d.RecipientFilter)) -and (PrimarySmtpAddress -eq '${opath(p.member || '<recipient address>')}')" -OrganizationalUnit $d.RecipientContainer`,
  ].join('\n'),
  dynRule: p => [
    "Connect-MgGraph -Scopes 'Group.ReadWrite.All' -NoWelcome",
    `$g = Get-MgGroup -Filter "displayName eq '${String(p.group || '<group name>').replace(/'/g, "''")}'" -Property Id,DisplayName,GroupTypes,MembershipRule`,
    '$g | Format-List DisplayName, GroupTypes, MembershipRule',
    `Update-MgGroup -GroupId $g.Id -MembershipRule ${psq(p.rule || '(user.department -eq "Sales") -and (user.accountEnabled -eq true)')} -MembershipRuleProcessingState 'On'`,
    '# Check after a few minutes (dynamic groups refresh in the background):',
    'Get-MgGroupMember -GroupId $g.Id -All | ForEach-Object { $_.AdditionalProperties.userPrincipalName }',
  ].join('\n'),
  hideDl: p => `Set-DistributionGroup -Identity ${ph(p.group, 'group')} -HiddenFromAddressListsEnabled ${bool(p.value !== false)}`,
  hideM365: p => `Set-UnifiedGroup -Identity ${ph(p.group, 'group')} -HiddenFromAddressListsEnabled ${bool(p.value !== false)}`,
  hideDdl: p => `Set-DynamicDistributionGroup -Identity ${ph(p.group, 'group')} -HiddenFromAddressListsEnabled ${bool(p.value !== false)}`,
  verifyHidden: p => `Get-Recipient -Identity ${ph(p.group, 'group')} | Format-List DisplayName, RecipientTypeDetails, HiddenFromAddressListsEnabled`,
  join: p => `Set-DistributionGroup -Identity ${ph(p.group, 'group')} -MemberJoinRestriction ${psq(p.value || 'Closed')}${bypass(p)}`,
  depart: p => `Set-DistributionGroup -Identity ${ph(p.group, 'group')} -MemberDepartRestriction ${psq(p.value || 'Closed')}${bypass(p)}`,
  verifyJoin: p => `Get-DistributionGroup -Identity ${ph(p.group, 'group')} | Format-List DisplayName, MemberJoinRestriction, MemberDepartRestriction`,
  privacy: p => `Set-UnifiedGroup -Identity ${ph(p.group, 'group')} -AccessType ${psq(p.value || 'Private')}\nGet-UnifiedGroup -Identity ${ph(p.group, 'group')} | Format-List DisplayName, AccessType`,
  synced: p => [
    '# Run on a domain-joined PC or server with the RSAT Active Directory module, signed in with rights in sec.local.',
    `Add-ADGroupMember -Identity ${ph(p.group, 'sAMAccountName of the group')} -Members ${ph(p.member, 'sAMAccountName of the user')}`,
    `# Remove instead: Remove-ADGroupMember -Identity ${ph(p.group, 'group')} -Members ${ph(p.member, 'user')} -Confirm:$false`,
    '# Then, on the Entra Connect server, sync now instead of waiting up to 30 minutes:',
    'Start-ADSyncSyncCycle -PolicyType Delta',
  ].join('\n'),
  syncedHidden: p => [
    '# Only if the sec.local schema has the Exchange attributes. Otherwise this attribute does not exist on premises.',
    `Set-ADGroup -Identity ${ph(p.group, 'group')} -Replace @{ msExchHideFromAddressLists = ${bool(p.value !== false)} }`,
    'Start-ADSyncSyncCycle -PolicyType Delta',
  ].join('\n'),
  removeAll: p => [
    `$r  = Get-Recipient -Identity ${ph(p.member, 'recipient')}`,
    "$dn = $r.DistinguishedName -replace \"'\", \"''\"",
    "foreach ($g in Get-Recipient -Filter \"Members -eq '$dn'\" -RecipientTypeDetails MailUniversalDistributionGroup,MailNonUniversalGroup,MailUniversalSecurityGroup,GroupMailbox -ResultSize Unlimited) {",
    "  if ($g.IsDirSynced) { Write-Warning \"$($g.DisplayName) is synced from on-premises AD: remove there.\"; continue }",
    '  try {',
    "    if ($g.RecipientTypeDetails -eq 'GroupMailbox') { Remove-UnifiedGroupLinks -Identity $g.ExternalDirectoryObjectId -LinkType Members -Links $r.PrimarySmtpAddress -Confirm:$false -ErrorAction Stop }",
    `    else { Remove-DistributionGroupMember -Identity $g.Guid.ToString() -Member $r.PrimarySmtpAddress${p.bypass ? ' -BypassSecurityGroupManagerCheck' : ''} -Confirm:$false -ErrorAction Stop }`,
    '    "Removed from $($g.DisplayName)"',
    `  } catch { if ($_.Exception.Message -match '${DYN_RULE_MSG}') { "Skipped $($g.DisplayName): its members follow a dynamic rule." } else { Write-Warning "$($g.DisplayName): $($_.Exception.Message)" } }`,
    '}',
  ].join('\n'),
  copy: p => [
    `$from = Get-Recipient -Identity ${ph(p.from, 'recipient to copy from')}`,
    `$to   = Get-Recipient -Identity ${ph(p.member, 'recipient to add')}`,
    "$dn   = $from.DistinguishedName -replace \"'\", \"''\"",
    "foreach ($g in Get-Recipient -Filter \"Members -eq '$dn'\" -RecipientTypeDetails MailUniversalDistributionGroup,MailNonUniversalGroup,MailUniversalSecurityGroup,GroupMailbox -ResultSize Unlimited) {",
    "  if ($g.IsDirSynced) { Write-Warning \"$($g.DisplayName) is synced from on-premises AD: add there.\"; continue }",
    '  try {',
    "    if ($g.RecipientTypeDetails -eq 'GroupMailbox') { Add-UnifiedGroupLinks -Identity $g.ExternalDirectoryObjectId -LinkType Members -Links $to.PrimarySmtpAddress -ErrorAction Stop }",
    `    else { Add-DistributionGroupMember -Identity $g.Guid.ToString() -Member $to.PrimarySmtpAddress${p.bypass ? ' -BypassSecurityGroupManagerCheck' : ''} -ErrorAction Stop }`,
    '    "Added to $($g.DisplayName)"',
    `  } catch { if ($_.Exception.Message -match '${DYN_RULE_MSG}') { "Skipped $($g.DisplayName): its members follow a dynamic rule." } else { Write-Warning "$($g.DisplayName): $($_.Exception.Message)" } }`,
    '}',
    '# A Microsoft 365 group takes only users and mailboxes: a mail contact is refused and shows as a warning.',
    '# Dynamic lists and dynamic Microsoft 365 groups follow their filter or rule; they are not copied.',
  ].join('\n'),
};

// ---- The scenarios ----------------------------------------------------------------------------------------------
// portal.can: 'Yes' | 'No' | 'Partly'. portal.steps: exact labels, checked live where live: true.
// wizard: the operation the wizard runs (server/Invoke-Ex360GroupChange.ps1), or null when the wizard shows the
// steps instead (on-premises AD, or Entra settings Ex360 has no write permission for yet).
const EAC_GROUPS = 'https://admin.cloud.microsoft/exchange#/groups';
const ENTRA_GROUPS = 'https://entra.microsoft.com/#view/Microsoft_AAD_IAM/GroupsManagementMenuBlade/~/AllGroups';
const eacOpen = tab => [`Open ${EAC_GROUPS}`, `Select the "${tab}" tab`, 'Select the group name to open its pane'];

export const SCENARIOS = [
  {
    id: 'view-direct', title: 'See the groups this recipient is directly in', area: 'See', types: ['dl', 'mesg', 'm365', 'synced'], need: 'read', elevation: 'No',
    portal: { can: 'Partly', where: 'Exchange admin center', live: true, steps: ['Open the group, Members tab, "Members (n)"', 'The Exchange admin center lists members per group, not groups per member: open Ex360 Memberships for the per-recipient list'] },
    ps: PS.direct, wizard: 'read', live: true,
  },
  {
    id: 'view-nested', title: 'See groups reached through a group inside a group (nested)', area: 'See', types: ['dl', 'mesg', 'synced'], need: 'read', elevation: 'No',
    portal: { can: 'Partly', where: 'Entra admin center', live: true, url: ENTRA_GROUPS, steps: [`Open ${ENTRA_GROUPS}`, 'Open the group > Members', '"Direct members" and "All members" tabs (All members includes nested members)'] },
    ps: PS.nested, wizard: 'read', live: true, note: 'A Microsoft 365 group cannot contain another group, so nesting only happens through distribution lists and mail-enabled security groups.',
  },
  {
    id: 'view-dynamic', title: 'See dynamic lists and dynamic Microsoft 365 groups that include this recipient', area: 'See', types: ['ddl', 'dynm365'], need: 'read', elevation: 'No',
    portal: { can: 'No', where: 'Exchange admin center', live: true, steps: ['A dynamic distribution list pane has no member list. Members tab shows "Recipient filter" only.', 'Ex360 tests each filter against this one recipient'] },
    ps: PS.dynamic, wizard: 'read', live: true,
  },
  {
    id: 'dl-add', title: 'Add this recipient to a distribution list or mail-enabled security group', area: 'Members', types: ['dl', 'mesg'], need: 'dlMembers', elevation: 'Only if you are not an owner and hold no Exchange recipient role',
    portal: { can: 'Yes', where: 'Exchange admin center', live: true, url: EAC_GROUPS, steps: [...eacOpen('Distribution list or Mail-enabled security'), 'Members tab > "View all and manage members"', '"Add members"', '"Search for a member", tick the recipient', 'Add'] },
    ps: PS.addMember, verify: PS.verifyMembers, undo: PS.removeMember, wizard: 'add-member', live: true,
    note: 'Mail contacts, mail users, mailboxes and other mail-enabled groups can all be members.',
  },
  {
    id: 'dl-remove', title: 'Remove this recipient from a distribution list or mail-enabled security group', area: 'Members', types: ['dl', 'mesg'], need: 'dlMembers', elevation: 'Only if you are not an owner and hold no Exchange recipient role',
    portal: { can: 'Yes', where: 'Exchange admin center', live: true, url: EAC_GROUPS, steps: [...eacOpen('Distribution list or Mail-enabled security'), 'Members tab > "View all and manage members"', 'Tick the recipient', '"Remove members"'] },
    ps: PS.removeMember, verify: PS.verifyMembers, undo: PS.addMember, wizard: 'remove-member', live: true,
  },
  {
    id: 'dl-replace', title: 'Replace every member of a distribution list at once', area: 'Members', types: ['dl', 'mesg'], need: 'dlMembers', elevation: 'Only if you are not an owner and hold no Exchange recipient role',
    portal: { can: 'No', where: 'Exchange admin center', live: true, steps: ['The Members pane adds and removes one selection at a time; there is no replace-all'] },
    ps: PS.replaceMembers, verify: PS.verifyMembers, wizard: null, live: true, note: 'PowerShell only. The wizard does not offer this because it removes everyone not listed.',
  },
  {
    id: 'nest', title: 'Put a group inside a distribution list (nesting)', area: 'Members', types: ['dl', 'mesg'], need: 'dlMembers', elevation: 'Only if you are not an owner and hold no Exchange recipient role',
    portal: { can: 'Yes', where: 'Exchange admin center', live: true, url: EAC_GROUPS, steps: [...eacOpen('Distribution list'), 'Members tab > "View all and manage members" > "Add members"', 'Search for the group name, tick it, Add'] },
    ps: p => PS.addMember({ ...p, member: p.member || '<group to nest>' }), verify: PS.verifyMembers, undo: PS.removeMember, wizard: 'add-member', live: true,
    note: 'A Microsoft 365 group cannot hold another group. A synced group can be nested only on premises.',
  },
  {
    id: 'm365-add', title: 'Add this person to a Microsoft 365 group', area: 'Members', types: ['m365'], need: 'm365Members', elevation: 'Only if you are not an owner and hold no Exchange recipient role or Groups Administrator',
    portal: { can: 'Yes', where: 'Exchange admin center', live: true, url: EAC_GROUPS, steps: [...eacOpen('Microsoft 365'), 'Members tab > "View all and manage members"', '"Add members"', '"Search for a member", tick the person', 'Add'] },
    ps: PS.addM365Member, verify: PS.verifyM365, undo: PS.removeM365Member, wizard: 'm365-add-member', live: true,
    note: 'Members of a Microsoft 365 group are people (users and guests). Groups and contacts cannot be members.',
  },
  {
    id: 'm365-remove', title: 'Remove this person from a Microsoft 365 group', area: 'Members', types: ['m365'], need: 'm365Members', elevation: 'Only if you are not an owner and hold no Exchange recipient role or Groups Administrator',
    portal: { can: 'Yes', where: 'Exchange admin center', live: true, url: EAC_GROUPS, steps: [...eacOpen('Microsoft 365'), 'Members tab > "View all and manage members"', 'Tick the person', '"Remove members"'] },
    ps: PS.removeM365Member, verify: PS.verifyM365, undo: PS.addM365Member, wizard: 'm365-remove-member', live: true,
    note: 'If the person is also an owner, remove them as owner first (owners must be members).',
  },
  {
    id: 'dl-owner-add', title: 'Make this recipient an owner of a distribution list', area: 'Owners', types: ['dl', 'mesg'], need: 'dlSettings', elevation: 'Only if you are not an owner and hold no Exchange recipient role',
    portal: { can: 'Yes', where: 'Exchange admin center', live: true, url: EAC_GROUPS, steps: [...eacOpen('Distribution list or Mail-enabled security'), 'Members tab > "View all and manage owners"'] },
    ps: PS.addOwner, verify: PS.verifyOwners, undo: PS.removeOwner, wizard: 'add-owner', live: true,
    note: 'An owner can add and remove members without any admin role, from Outlook or the Exchange admin center.',
  },
  {
    id: 'dl-owner-remove', title: 'Remove this recipient as an owner of a distribution list', area: 'Owners', types: ['dl', 'mesg'], need: 'dlSettings', elevation: 'Only if you are not an owner and hold no Exchange recipient role',
    portal: { can: 'Yes', where: 'Exchange admin center', live: true, url: EAC_GROUPS, steps: [...eacOpen('Distribution list or Mail-enabled security'), 'Members tab > "View all and manage owners"'] },
    ps: PS.removeOwner, verify: PS.verifyOwners, undo: PS.addOwner, wizard: 'remove-owner', live: true,
    note: 'Exchange Online may refuse to remove the last owner of a mail-enabled security group.',
  },
  {
    id: 'm365-owner-add', title: 'Make this person an owner of a Microsoft 365 group', area: 'Owners', types: ['m365', 'dynm365'], need: 'm365Members', elevation: 'Only if you are not an owner and hold no Exchange recipient role or Groups Administrator',
    portal: { can: 'Yes', where: 'Exchange admin center', live: true, url: EAC_GROUPS, steps: [...eacOpen('Microsoft 365'), 'Members tab > "View all and manage owners"'] },
    ps: PS.addM365Owner, verify: PS.verifyM365, undo: PS.removeM365Owner, wizard: 'm365-add-owner', live: true,
  },
  {
    id: 'm365-owner-remove', title: 'Remove this person as an owner of a Microsoft 365 group', area: 'Owners', types: ['m365', 'dynm365'], need: 'm365Members', elevation: 'Only if you are not an owner and hold no Exchange recipient role or Groups Administrator',
    portal: { can: 'Yes', where: 'Exchange admin center', live: true, url: EAC_GROUPS, steps: [...eacOpen('Microsoft 365'), 'Members tab > "View all and manage owners"'] },
    ps: PS.removeM365Owner, verify: PS.verifyM365, undo: PS.addM365Owner, wizard: 'm365-remove-owner', live: true,
    note: 'They stay a member. A group with no owners can still be managed by admins.',
  },
  {
    id: 'ddl-owner', title: 'Set the owner of a dynamic distribution list', area: 'Owners', types: ['ddl'], need: 'ddl', elevation: 'Only if you hold no Exchange recipient role',
    portal: { can: 'Yes', where: 'Exchange admin center', live: true, url: EAC_GROUPS, steps: [...eacOpen('Dynamic distribution list'), 'General tab > "Add group owners" (shown when it has none), or Members tab > "View all and manage owners"'] },
    ps: PS.ddlOwner, verify: p => `(Get-DynamicDistributionGroup -Identity ${ph(p.group, 'group')}).ManagedBy`, undo: PS.ddlOwnerUndo, wizard: 'ddl-owner', live: true,
    note: 'The owner of a dynamic list cannot change who is in it: the filter decides.',
  },
  {
    id: 'ddl-check', title: 'Check whether this recipient is in a dynamic distribution list', area: 'Dynamic', types: ['ddl'], need: 'read', elevation: 'No',
    portal: { can: 'No', where: 'Exchange admin center', live: true, steps: ['Members tab shows "Recipient filter" only, with no member list'] },
    ps: PS.ddlPreview, wizard: 'ddl-preview', live: true,
  },
  {
    id: 'ddl-filter', title: 'Get this recipient into or out of a dynamic distribution list (change the filter)', area: 'Dynamic', types: ['ddl'], need: 'ddl', elevation: 'Only if you hold no Exchange recipient role',
    portal: { can: 'Partly', where: 'Exchange admin center', live: true, url: EAC_GROUPS, steps: [...eacOpen('Dynamic distribution list'), 'Members tab > "Recipient filter"', 'A filter written in PowerShell shows "Use the Shell to change the filter." and cannot be edited in the portal'] },
    ps: PS.ddlFilter, verify: PS.ddlPreview, wizard: 'ddl-filter', live: true,
    note: 'You never add a person to a dynamic list. Change the filter, or change the person\'s attribute the filter reads (Department, Office and so on).',
  },
  {
    id: 'dynm365-rule', title: 'Get this person into or out of a dynamic Microsoft 365 group (change the rule)', area: 'Dynamic', types: ['dynm365'], need: 'dynm365', elevation: 'Yes, Groups Administrator, unless you own the group',
    portal: { can: 'Yes', where: 'Entra admin center', live: true, url: ENTRA_GROUPS, steps: [`Open ${ENTRA_GROUPS}`, 'Open the group > "Dynamic membership rules"', '"Configure Rules": change the expression, or "Rule syntax" > Edit', '"Validate Rules" tab to test a user', '"Save rule"'] },
    ps: PS.dynRule, wizard: 'dynm365-rule', live: true,
    note: '"Add members" does not work on a dynamic group. Change the rule or the person\'s attribute it reads.',
  },
  {
    id: 'synced', title: 'Change membership of a group synced from on-premises AD (sec.local)', area: 'Synced', types: ['synced'], need: 'synced', elevation: 'No cloud elevation. Needs rights in sec.local.',
    portal: { can: 'No', where: 'Entra admin center', live: true, url: ENTRA_GROUPS, steps: ['Entra group > Members: "Add members" is greyed out, with the banner "Some groups can\'t be managed in ..."', 'Change it in Active Directory Users and Computers on premises, then let Entra Connect sync'] },
    ps: PS.synced, wizard: null, live: false,
  },
  {
    id: 'hide-dl', title: 'Hide or show a distribution list in the global address list', area: 'Settings', types: ['dl', 'mesg'], need: 'dlHidden', elevation: 'Only if you hold no Exchange recipient role',
    portal: { can: 'Yes', where: 'Exchange admin center', live: true, url: EAC_GROUPS, steps: [...eacOpen('Distribution list or Mail-enabled security'), 'Settings tab > "Hide this group from the global address list"', 'Save'] },
    ps: PS.hideDl, verify: PS.verifyHidden, wizard: 'hide', live: true,
  },
  {
    id: 'hide-m365', title: 'Hide or show a Microsoft 365 group in the global address list', area: 'Settings', types: ['m365', 'dynm365'], need: 'm365Settings', elevation: 'Only if you are not an owner and hold no Exchange recipient role or Groups Administrator',
    portal: { can: 'Yes', where: 'Exchange admin center', live: true, url: EAC_GROUPS, steps: [...eacOpen('Microsoft 365'), 'Settings tab > "Hide this group from the global address list"', 'Save'] },
    ps: PS.hideM365, verify: PS.verifyHidden, wizard: 'hide', live: true, note: 'The same tab also has "Hide this group from Outlook".',
  },
  {
    id: 'hide-ddl', title: 'Hide or show a dynamic distribution list in the global address list', area: 'Settings', types: ['ddl'], need: 'ddl', elevation: 'Only if you hold no Exchange recipient role',
    portal: { can: 'Yes', where: 'Exchange admin center', live: true, url: EAC_GROUPS, steps: [...eacOpen('Dynamic distribution list'), 'Settings tab > "Hide this group from the global address list"', 'Save'] },
    ps: PS.hideDdl, verify: PS.verifyHidden, wizard: 'hide', live: true,
  },
  {
    id: 'hide-synced', title: 'Hide or show a synced group in the global address list', area: 'Synced', types: ['synced'], need: 'synced', elevation: 'No cloud elevation. Needs rights in sec.local.',
    portal: { can: 'No', where: 'On-premises AD', live: false, steps: ['Set msExchHideFromAddressLists on the group in sec.local (Attribute Editor), then let Entra Connect sync'] },
    ps: PS.syncedHidden, wizard: null, live: false, note: 'Works only if sec.local has the Exchange schema attributes. Not checked yet.',
  },
  {
    id: 'join', title: 'Set who may join a distribution list on their own', area: 'Join and leave', types: ['dl'], need: 'dlJoin', elevation: 'Only if you are not an owner and hold no Exchange recipient role',
    portal: { can: 'Yes', where: 'Exchange admin center', live: true, url: EAC_GROUPS, steps: [...eacOpen('Distribution list'), 'Settings tab > "Membership approvals" > "Edit membership approvals"', '"Joining the group": Open / Closed / Owner approval', 'Save'] },
    ps: PS.join, verify: PS.verifyJoin, wizard: 'join', live: true,
    note: 'Open = anyone joins; Closed = only owners add; Owner approval = ApprovalRequired in PowerShell. A mail-enabled security group must stay Closed.',
  },
  {
    id: 'depart', title: 'Set who may leave a distribution list on their own', area: 'Join and leave', types: ['dl'], need: 'dlJoin', elevation: 'Only if you are not an owner and hold no Exchange recipient role',
    portal: { can: 'Yes', where: 'Exchange admin center', live: true, url: EAC_GROUPS, steps: [...eacOpen('Distribution list'), 'Settings tab > "Membership approvals" > "Edit membership approvals"', '"Leaving the group": Open / Closed', 'Save'] },
    ps: PS.depart, verify: PS.verifyJoin, wizard: 'depart', live: true,
  },
  {
    id: 'privacy', title: 'Set whether people can join a Microsoft 365 group on their own (Private or Public)', area: 'Join and leave', types: ['m365'], need: 'm365Settings', elevation: 'Only if you are not an owner and hold no Exchange recipient role or Groups Administrator',
    portal: { can: 'Yes', where: 'Exchange admin center', live: true, url: EAC_GROUPS, steps: [...eacOpen('Microsoft 365'), 'Settings tab > "Privacy": Private / Public', 'Save'] },
    ps: PS.privacy, wizard: 'privacy', live: true, note: 'Public: anyone in the organization can join. Private: owners add members.',
  },
  {
    id: 'remove-all', title: 'Remove this recipient from every group it is directly in (leaver)', area: 'Bulk', types: ['dl', 'mesg', 'm365'], need: 'dlMembers', elevation: 'Usually, unless you own every group',
    portal: { can: 'No', where: 'Exchange admin center', live: true, steps: ['The Exchange admin center works one group at a time'] },
    ps: PS.removeAll, wizard: 'remove-all', live: true, note: 'Synced groups are skipped and listed; dynamic memberships end when the attribute or the account changes.',
  },
  {
    id: 'copy', title: 'Give this recipient the same group memberships as someone else', area: 'Bulk', types: ['dl', 'mesg', 'm365'], need: 'dlMembers', elevation: 'Usually, unless you own every group',
    portal: { can: 'No', where: 'Exchange admin center', live: true, steps: ['The Exchange admin center works one group at a time'] },
    ps: PS.copy, wizard: 'copy', live: true, note: 'Synced and dynamic groups are listed, not copied.',
  },
];
export const SCENARIO_IDS = new Set(SCENARIOS.map(s => s.id));
export const scenario = id => SCENARIOS.find(s => s.id === id) || null;

// Scenarios that apply to one group type, for the wizard's "What do you want to do?" list.
export function scenariosFor(type) { return SCENARIOS.filter(s => s.types.includes(type)); }

// ---- The matrix -------------------------------------------------------------------------------------------------
export const MATRIX_HEADERS = ['Scenario', 'Group types', 'Portal can do it', 'Where in the portal', 'PowerShell', 'Role needed', 'Elevation', 'Wizard', 'How we know'];
export function matrixRows() {
  return SCENARIOS.map(s => [
    s.title,
    s.types.map(t => GROUP_TYPES[t].label).join(', '),
    s.portal.can,
    `${s.portal.where}: ${s.portal.steps.join(' > ')}`,
    { code: s.ps({}), text: s.ps({}) },
    NEEDS[s.need].words,
    s.elevation,
    s.wizard ? (s.wizard === 'read' ? 'Memberships page' : 'Yes') : 'Shows the steps',
    `Portal steps: ${s.portal.live ? LIVE : UNCONFIRMED}. PowerShell: ${s.live ? LIVE : UNCONFIRMED}.`,
  ]);
}

// ---- Elevation in PowerShell (Microsoft Graph PIM cmdlets, same as Entity 360's /elevation-api.html) ------------
export function psElevate({ role = R.exchangeRecipient, reason = '', hours = 1, tenantId = '' } = {}) {
  const dur = `PT${Math.max(1, Math.min(8, Number(hours) || 1))}H`;
  return [
    `# Elevate: activate ${role.name} in PIM as yourself (your MFA, your reason).`,
    '# First time only: Install-Module Microsoft.Graph.Identity.Governance -Scope CurrentUser',
    `Connect-MgGraph${tenantId ? ` -TenantId ${psq(tenantId)}` : ''} -Scopes 'RoleEligibilitySchedule.Read.Directory','RoleAssignmentSchedule.ReadWrite.Directory' -NoWelcome`,
    "$meId = (Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/me?$select=id').id",
    '# What you can activate:',
    "Invoke-MgFilterRoleManagementDirectoryRoleEligibilityScheduleInstanceByCurrentUser -On 'principal' -ExpandProperty roleDefinition |",
    "  Select-Object @{n='Role';e={$_.RoleDefinition.DisplayName}}, RoleDefinitionId, EndDateTime",
    '$params = @{',
    "  action           = 'selfActivate'",
    '  principalId      = $meId',
    `  roleDefinitionId = '${role.id}'`,
    "  directoryScopeId = '/'",
    `  justification    = ${psq(reason || '<your reason>')}`,
    `  scheduleInfo     = @{ startDateTime = (Get-Date).ToUniversalTime().ToString('o'); expiration = @{ type = 'afterDuration'; duration = '${dur}' } }`,
    '}',
    '$req = New-MgRoleManagementDirectoryRoleAssignmentScheduleRequest -BodyParameter $params',
    '$req | Select-Object Id, Status',
    "# 'Provisioned' = active now. 'PendingApproval' = an approver must approve first.",
  ].join('\n');
}
export function psDeactivate(role = R.exchangeRecipient) {
  return [
    `# When you are done: deactivate ${role.name} (allowed after 5 minutes active).`,
    `New-MgRoleManagementDirectoryRoleAssignmentScheduleRequest -BodyParameter @{ action = 'selfDeactivate'; principalId = $meId; roleDefinitionId = '${role.id}'; directoryScopeId = '/' } | Select-Object Id, Status`,
  ].join('\n');
}
export function psRightsCheck(needKey) {
  const checks = NEEDS[needKey]?.exo || [];
  if (!checks.length) return '# No Exchange Online cmdlet to check for this scenario.';
  const list = checks.map(c => `@{ Cmdlet = ${psq(c.cmdlet)}; Params = @(${c.params.map(psq).join(', ')}) }`).join(', ');
  return ['# Do your Exchange roles allow it? Exchange Online loads only the cmdlets and parameters your roles allow.',
    `foreach ($c in @(${list})) {`,
    '  $cmd = Get-Command $c.Cmdlet -ErrorAction SilentlyContinue',
    "  [pscustomobject]@{ Cmdlet = $c.Cmdlet; Allowed = [bool]$cmd; MissingParameters = (@($c.Params | Where-Object { -not $cmd -or -not $cmd.Parameters.ContainsKey($_) }) -join ', ') }",
    '}'].join('\n');
}

// Every scenario end to end in PowerShell only: connect, check rights, elevate if needed, change, verify, undo, deactivate.
export function psEndToEnd(id, p = {}) {
  const s = scenario(id);
  if (!s) return '';
  const need = NEEDS[s.need];
  const role = need.activate[0];
  const parts = [`# ${s.title}`, `# Applies to: ${s.types.map(t => GROUP_TYPES[t].label).join(', ')}`, `# Role: ${need.words}`, ''];
  if (s.need === 'synced') return [...parts, s.ps(p)].join('\n');
  if (s.need === 'dynm365') {
    parts.push('# Step 1. Elevate only if you do not own the group and do not hold Groups Administrator.', psElevate({ role, reason: p.reason, tenantId: p.tenantId }), '', '# Step 2. Change the rule.', s.ps(p), '', '# Step 3. Deactivate.', psDeactivate(role));
    return parts.join('\n');
  }
  parts.push('# Step 1. Connect to Exchange Online as yourself.', PS.connect(p), '', '# Step 2. Check your rights.', psRightsCheck(s.need));
  if (role) parts.push('', '# Step 3. Only if Step 2 shows a missing cmdlet or parameter: elevate, then connect again.', psElevate({ role, reason: p.reason, tenantId: p.tenantId }),
    '# Exchange Online picks up a newly active Entra role within minutes. Connect again once it is active:', 'Disconnect-ExchangeOnline -Confirm:$false', PS.connect(p));
  parts.push('', `# Step ${role ? 4 : 3}. ${s.wizard === 'read' || s.need === 'read' ? 'Read.' : 'Make the change.'}`, s.ps(p));
  if (s.verify) parts.push('', '# Check it worked.', s.verify(p));
  if (s.undo) parts.push('', '# To undo:', `# ${s.undo(p).split('\n').join('\n# ')}`);
  if (role) parts.push('', '# Last step. Deactivate the role if you activated it.', psDeactivate(role));
  return parts.join('\n');
}
export function psModule(p = {}) {
  return ['<#', '  Ex360 Group and DL Memberships: every scenario in PowerShell only, elevation included.',
    `  Written by Exchange 360. Portal steps checked live ${CHECKED_ON}. Run each block on its own, in PowerShell 7.`,
    '  Requires: ExchangeOnlineManagement; Microsoft.Graph.Identity.Governance and Microsoft.Graph.Groups for elevation and dynamic groups;',
    '  the RSAT ActiveDirectory module for groups synced from sec.local.', '#>', '',
    ...SCENARIOS.flatMap(s => [`#region ${s.id}`, psEndToEnd(s.id, p), '#endregion', ''])].join('\n');
}

// ---- Wizard: what a change does, validated the same way the server validates it -----------------------------
export const WIZARD_OPS = {
  'add-member': { types: ['dl', 'mesg'], need: 'dlMembers', ps: PS.addMember, verify: PS.verifyMembers, words: p => `Add ${p.member} to ${p.group}` },
  'remove-member': { types: ['dl', 'mesg'], need: 'dlMembers', ps: PS.removeMember, verify: PS.verifyMembers, words: p => `Remove ${p.member} from ${p.group}` },
  'm365-add-member': { types: ['m365'], need: 'm365Members', ps: PS.addM365Member, verify: PS.verifyM365, words: p => `Add ${p.member} to ${p.group}` },
  'm365-remove-member': { types: ['m365'], need: 'm365Members', ps: PS.removeM365Member, verify: PS.verifyM365, words: p => `Remove ${p.member} from ${p.group}` },
  'add-owner': { types: ['dl', 'mesg'], need: 'dlSettings', ps: PS.addOwner, verify: PS.verifyOwners, words: p => `Make ${p.member} an owner of ${p.group}` },
  'remove-owner': { types: ['dl', 'mesg'], need: 'dlSettings', ps: PS.removeOwner, verify: PS.verifyOwners, words: p => `Remove ${p.member} as an owner of ${p.group}` },
  'm365-add-owner': { types: ['m365', 'dynm365'], need: 'm365Members', ps: PS.addM365Owner, verify: PS.verifyM365, words: p => `Make ${p.member} an owner of ${p.group}` },
  'm365-remove-owner': { types: ['m365', 'dynm365'], need: 'm365Members', ps: PS.removeM365Owner, verify: PS.verifyM365, words: p => `Remove ${p.member} as an owner of ${p.group}` },
  'ddl-owner': { types: ['ddl'], need: 'ddl', ps: PS.ddlOwner, words: p => `Make ${p.member} the owner of ${p.group}` },
  'ddl-preview': { types: ['ddl'], need: 'read', ps: PS.ddlPreview, words: p => `Check whether ${p.member} is in ${p.group}`, read: true },
  'ddl-filter': { types: ['ddl'], need: 'ddl', ps: PS.ddlFilter, verify: PS.ddlPreview, words: p => `Change the filter of ${p.group}` },
  'dynm365-rule': { types: ['dynm365'], need: 'dynm365', ps: PS.dynRule, words: p => `Change the membership rule of ${p.group}`, graph: true },
  hide: { types: ['dl', 'mesg', 'm365', 'dynm365', 'ddl'], need: 'dlHidden', ps: (p, type) => (type === 'm365' || type === 'dynm365' ? PS.hideM365(p) : type === 'ddl' ? PS.hideDdl(p) : PS.hideDl(p)), verify: PS.verifyHidden, words: p => `${p.value === false ? 'Show' : 'Hide'} ${p.group} ${p.value === false ? 'in' : 'from'} the global address list` },
  join: { types: ['dl'], need: 'dlJoin', ps: PS.join, verify: PS.verifyJoin, words: p => `Set joining ${p.group} to ${p.value}` },
  depart: { types: ['dl'], need: 'dlJoin', ps: PS.depart, verify: PS.verifyJoin, words: p => `Set leaving ${p.group} to ${p.value}` },
  privacy: { types: ['m365'], need: 'm365Settings', ps: PS.privacy, words: p => `Make ${p.group} ${p.value}` },
  'remove-all': { types: ['dl', 'mesg', 'm365'], need: 'dlMembers', ps: PS.removeAll, words: p => `Remove ${p.member} from every group it is directly in`, bulk: true },
  copy: { types: ['dl', 'mesg', 'm365'], need: 'dlMembers', ps: PS.copy, words: p => `Give ${p.member} the memberships of ${p.from}`, bulk: true },
};
// The need for 'hide' depends on the group type.
export function needFor(op, type) {
  if (op === 'hide') return type === 'm365' || type === 'dynm365' ? 'm365Settings' : type === 'ddl' ? 'ddl' : 'dlHidden';
  return WIZARD_OPS[op]?.need || 'read';
}
export function psForOp(op, p = {}, type = '') {
  const def = WIZARD_OPS[op];
  if (!def) return '';
  return def.ps({ ...p, dynamic: Boolean(p.dynamic) || type === 'dynm365' }, type);
}

const VALUES = { join: ['Open', 'Closed', 'ApprovalRequired'], depart: ['Open', 'Closed'], privacy: ['Private', 'Public'] };
const SAFE = /^[^\r\n\0]{1,256}$/;
// Validate one change. Returns '' when fine, else the reason in plain words. prefix: '' allows any name.
export function checkChange(body = {}, { prefix = DEFAULT_WRITE_PREFIX, type = '', groupName = '', memberName = '' } = {}) {
  const def = WIZARD_OPS[body.op];
  if (!def) return 'Pick a change the wizard knows.';
  const bulk = Boolean(def.bulk);
  if (!bulk && !SAFE.test(String(body.group || ''))) return 'Pick the group.';
  if (['hide', 'join', 'depart', 'privacy', 'ddl-filter', 'dynm365-rule'].includes(body.op)) {
    if (body.op === 'hide' && typeof body.value !== 'boolean') return 'Choose hide or show.';
    if (VALUES[body.op] && !VALUES[body.op].includes(body.value)) return `Choose one of: ${VALUES[body.op].join(', ')}.`;
    if (body.op === 'ddl-filter' && !/^[^\r\n\0]{3,4000}$/.test(String(body.filter || ''))) return 'Write the new recipient filter.';
    if (body.op === 'dynm365-rule' && !/^[^\r\n\0]{3,3072}$/.test(String(body.rule || ''))) return 'Write the new membership rule.';
  } else if (!SAFE.test(String(body.member || ''))) return 'Pick the recipient.';
  if (body.op === 'copy' && !SAFE.test(String(body.from || ''))) return 'Pick the recipient to copy from.';
  if (type && !def.types.includes(type)) return type === 'synced'
    ? 'This group is synced from on-premises AD (sec.local). Change it there: the cloud copy is read-only.'
    : `"${def.words(body)}" does not apply to a ${GROUP_TYPES[type]?.label || type}.`;
  if (prefix) {
    const p = prefix.toLowerCase();
    const off = [];
    if (!bulk && groupName && !groupName.toLowerCase().startsWith(p)) off.push(`the group "${groupName}"`);
    if (memberName && !memberName.toLowerCase().startsWith(p) && !['hide', 'join', 'depart', 'privacy', 'ddl-filter', 'dynm365-rule'].includes(body.op)) off.push(`"${memberName}"`);
    if (off.length) return `Ex360 only changes objects whose names start with ${prefix} (EX360_GROUP_WRITE_PREFIX). Not ${off.join(' or ')}.`;
  }
  return '';
}

// ---- Memberships table ------------------------------------------------------------------------------------------
// Portal column names from the Exchange admin center Groups list (checked live): Group name, Group email, Sync status,
// Membership type. Ex360 adds Membership (Direct / Nested via / Dynamic), Owner and Hidden from GAL.
export const MEMBERSHIP_HEADERS = ['Group name', 'Group email', 'Group type', 'Membership', 'Membership type', 'Sync status', 'Owner', 'Hidden from GAL'];
// rows from the server: { name, email, type, via: [names], dynamic, owner, hidden, synced }
export function membershipRows(rows = []) {
  return rows.map(r => [
    r.name || r.email || '',
    r.email || '',
    GROUP_TYPES[r.type]?.label || r.type || '',
    r.dynamic ? 'Dynamic (filter or rule)' : r.via?.length ? `Nested via ${r.via.join(' > ')}` : r.owner && !r.member ? 'Owner only' : 'Direct',
    r.dynamic ? 'Dynamic' : 'Assigned',
    r.synced ? 'Synced from on-premises' : 'Cloud',
    r.owner ? 'Yes' : 'No',
    r.hidden ? 'Yes' : 'No',
  ]);
}

// Merge the Exchange read (direct, nested, owned, dynamic lists) with Graph flags (dynamic Microsoft 365 groups,
// on-premises sync). exo: { direct:[], nested:[{...,via}], owned:[], ddl:[] }; graph: [{ id, groupTypes, onPremisesSyncEnabled, membershipRule }]
export function mergeMemberships(exo = {}, graph = []) {
  const flags = new Map((graph || []).map(g => [String(g.id || '').toLowerCase(), g]));
  const out = new Map();
  const key = g => String(g.ExternalDirectoryObjectId || g.Guid || g.PrimarySmtpAddress || g.DisplayName || '').toLowerCase();
  const add = (g, extra) => {
    const k = key(g);
    if (!k) return;
    const f = flags.get(String(g.ExternalDirectoryObjectId || '').toLowerCase()) || {};
    const prior = out.get(k) || {};
    const merged = { ...g, groupTypes: f.groupTypes || [], onPremisesSyncEnabled: f.onPremisesSyncEnabled };
    out.set(k, {
      id: g.ExternalDirectoryObjectId || g.Guid || '',
      name: g.DisplayName || g.Name || '', email: g.PrimarySmtpAddress || '',
      type: groupTypeOf({ ...merged, dynamic: (f.groupTypes || []).includes('DynamicMembership') }),
      hidden: g.HiddenFromAddressListsEnabled === true, synced: g.IsDirSynced === true || f.onPremisesSyncEnabled === true,
      member: prior.member || Boolean(extra.member), owner: prior.owner || Boolean(extra.owner),
      dynamic: prior.dynamic || Boolean(extra.dynamic) || (f.groupTypes || []).includes('DynamicMembership'),
      via: prior.member && !prior.via?.length ? [] : (extra.via || prior.via || []),
    });
  };
  for (const g of exo.direct || []) add(g, { member: true });
  for (const g of exo.nested || []) add(g, { member: true, via: g.via || [] });
  for (const g of exo.ddl || []) add(g, { member: true, dynamic: true });
  for (const g of exo.owned || []) add(g, { owner: true });
  return [...out.values()].sort((a, b) => (a.via?.length || 0) - (b.via?.length || 0) || a.name.localeCompare(b.name));
}

// Which elevation rows from Entity 360 help with a need, best first.
export function usefulElevations(needKey, rows = []) {
  const want = (NEEDS[needKey]?.activate || []).map(r => r.name.toLowerCase());
  return (rows || []).filter(r => r.type === 'Entra role' && want.includes(String(r.name || '').toLowerCase()))
    .sort((a, b) => want.indexOf(String(a.name).toLowerCase()) - want.indexOf(String(b.name).toLowerCase()));
}

export const MEMBERSHIP_LEARN = [
  ['Add-DistributionGroupMember', 'https://learn.microsoft.com/powershell/module/exchangepowershell/add-distributiongroupmember'],
  ['Add-UnifiedGroupLinks', 'https://learn.microsoft.com/powershell/module/exchangepowershell/add-unifiedgrouplinks'],
  ['Set-DynamicDistributionGroup', 'https://learn.microsoft.com/powershell/module/exchangepowershell/set-dynamicdistributiongroup'],
  ['Dynamic membership rules for groups in Microsoft Entra ID', 'https://learn.microsoft.com/entra/identity/users/groups-dynamic-membership'],
  ['Manage distribution groups in Exchange Online', 'https://learn.microsoft.com/exchange/recipients-in-exchange-online/manage-distribution-groups/manage-distribution-groups'],
  ['Understanding management role groups (BypassSecurityGroupManagerCheck)', 'https://learn.microsoft.com/exchange/understanding-management-role-groups-exchange-2013-help'],
  ['PIM: activate a Microsoft Entra role with Microsoft Graph', 'https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-how-to-activate-role'],
];

// ---- Demo (Contoso), for the demo tenant and signed-out previews --------------------------------------------------
export function demoMemberships() {
  return mergeMemberships({
    direct: [
      { DisplayName: 'Sales', PrimarySmtpAddress: 'sales@contoso.com', RecipientTypeDetails: 'MailUniversalDistributionGroup', ExternalDirectoryObjectId: '11111111-0000-4000-8000-000000000001', HiddenFromAddressListsEnabled: false },
      { DisplayName: 'Sales Team', PrimarySmtpAddress: 'salesteam@contoso.com', RecipientTypeDetails: 'GroupMailbox', ExternalDirectoryObjectId: '11111111-0000-4000-8000-000000000002', HiddenFromAddressListsEnabled: false },
      { DisplayName: 'File Share Readers', PrimarySmtpAddress: 'fsreaders@contoso.com', RecipientTypeDetails: 'MailUniversalSecurityGroup', ExternalDirectoryObjectId: '11111111-0000-4000-8000-000000000003', HiddenFromAddressListsEnabled: true },
      { DisplayName: 'HQ Staff (sec.local)', PrimarySmtpAddress: 'hqstaff@contoso.com', RecipientTypeDetails: 'MailUniversalDistributionGroup', ExternalDirectoryObjectId: '11111111-0000-4000-8000-000000000004', IsDirSynced: true },
    ],
    nested: [{ DisplayName: 'All Staff', PrimarySmtpAddress: 'allstaff@contoso.com', RecipientTypeDetails: 'MailUniversalDistributionGroup', ExternalDirectoryObjectId: '11111111-0000-4000-8000-000000000005', via: ['Sales'] }],
    ddl: [{ DisplayName: 'Seattle Office', PrimarySmtpAddress: 'seattle@contoso.com', RecipientTypeDetails: 'DynamicDistributionGroup', ExternalDirectoryObjectId: '11111111-0000-4000-8000-000000000006' }],
    owned: [{ DisplayName: 'Sales', PrimarySmtpAddress: 'sales@contoso.com', RecipientTypeDetails: 'MailUniversalDistributionGroup', ExternalDirectoryObjectId: '11111111-0000-4000-8000-000000000001' }],
  }, [{ id: '11111111-0000-4000-8000-000000000007', groupTypes: ['Unified', 'DynamicMembership'] }]);
}
export function demoGroupDetail(group = '') {
  const m365 = /team/i.test(group);
  return {
    DisplayName: m365 ? 'Sales Team' : 'Sales', PrimarySmtpAddress: m365 ? 'salesteam@contoso.com' : 'sales@contoso.com',
    RecipientTypeDetails: m365 ? 'GroupMailbox' : 'MailUniversalDistributionGroup', IsDirSynced: false, HiddenFromAddressListsEnabled: false,
    ...(m365 ? { AccessType: 'Private' } : { MemberJoinRestriction: 'Closed', MemberDepartRestriction: 'Closed' }),
    Members: [{ DisplayName: 'Adele Vance', PrimarySmtpAddress: 'adele.vance@contoso.com', RecipientTypeDetails: 'UserMailbox' }, { DisplayName: 'Megan Bowen', PrimarySmtpAddress: 'megan.bowen@contoso.com', RecipientTypeDetails: 'UserMailbox' }],
    Owners: [{ DisplayName: 'Megan Bowen', PrimarySmtpAddress: 'megan.bowen@contoso.com', RecipientTypeDetails: 'UserMailbox' }],
  };
}
