// Holds and recovery (Organization > Compliance): every mailbox in the tenant, including inactive and soft-deleted ones,
// with every kind of hold on it, named, and what can still be recovered and for how long. Owner ask, 2026-11-30: "Even
// if this is something that runs a report and takes a minute to run, I want to know all the locations where this data
// needs to be located." So every value says which read it came from, and SOURCES lists every place hold and recovery
// data lives, including the ones this page does not read.
//
// Read-only. The restore and recover commands are shown for the admin to run; Ex360 never runs them. Pure functions so
// the page, the server and the tests share them.

const DAY = 24 * 60 * 60 * 1000;
export const SOFT_DELETE_DAYS = 30; // Exchange keeps a soft-deleted mailbox, and Entra a deleted user, for 30 days.
export const DELAY_HOLD_DAYS = 30; // A delay hold keeps content up to 30 days after the last hold is removed.
export const MAX_FOLDER_READS = 250; // Default number of mailboxes whose Recoverable Items subfolders are read.
// Recoverable Items subfolders can only be read one mailbox at a time (Get-MailboxFolderStatistics), so the page lets
// the person choose how many. The Recoverable Items TOTAL comes from mailbox statistics for every mailbox regardless.
// seconds: a planning estimate (about 1 second per mailbox), not a measurement.
export const FOLDER_CHOICES = [
  { value: 250, label: '250 mailboxes (default)' },
  { value: 500, label: '500 mailboxes' },
  { value: 1000, label: '1,000 mailboxes' },
  { value: 10000, label: 'Every mailbox (up to 10,000)' },
];
export const FOLDER_ORDER = [
  'Inactive mailboxes first.',
  'Then every mailbox on a hold: litigation hold, a hold GUID on the mailbox (eDiscovery or retention policy), retention label hold, delay hold, or an organization-wide retention policy that covers it.',
  'Then every other mailbox.',
  'Within each group, the largest Recoverable Items folder first (from mailbox statistics, read for every mailbox).',
];
export function folderLimit(value) {
  const n = Number(value);
  return FOLDER_CHOICES.some(c => c.value === n) ? n : MAX_FOLDER_READS;
}
export const FOLDER_TIERS = { 1: 'Inactive', 2: 'On a hold', 3: 'No hold' };

const PURVIEW = 'https://purview.microsoft.com';
const EAC = 'https://admin.exchange.microsoft.com';
const M365 = 'https://admin.cloud.microsoft';
const ENTRA = 'https://entra.microsoft.com';

// Portal pages, opened live in the SecTechTalk tenant on 2026-11-30 (built-in browser, look only). The column names
// are what each page showed that day.
export const PORTAL_PAGES = {
  mailboxes: { name: 'Exchange admin center > Recipients > Mailboxes', url: `${EAC}/#/mailboxes`, columns: 'Display name, Email address, Recipient type, Archive status, Last modified time', checked: true },
  litigation: { name: 'Exchange admin center > Mailboxes > select the mailbox > Others > Manage litigation hold', url: `${EAC}/#/mailboxes`, checked: true },
  inactive: { name: 'Microsoft Purview > Data lifecycle management > Inactive mailboxes', url: `${PURVIEW}/datalifecyclemanagement/inactivemailbox`, columns: 'Name, Email address, Inactive since', checked: true },
  retention: { name: 'Microsoft Purview > Data lifecycle management > Retention policies', url: `${PURVIEW}/datalifecyclemanagement/retention`, columns: 'Name, Created by, Last modified', checked: true },
  labels: { name: 'Microsoft Purview > Data lifecycle management > Retention labels', url: `${PURVIEW}/datalifecyclemanagement/labels`, checked: false },
  mrm: { name: 'Microsoft Purview > Data lifecycle management > Exchange (legacy) > MRM Retention policies', url: `${PURVIEW}/datalifecyclemanagement/exchange/retentionpolicies`, checked: true },
  cases: { name: 'Microsoft Purview > eDiscovery > Cases (case > Hold policies)', url: `${PURVIEW}/ediscovery/casespage`, columns: 'Case name, Status, Created, Last modified, Modified by, Number, Description', checked: true },
  holdReport: { name: 'Microsoft Purview > eDiscovery > Hold report (preview)', url: `${PURVIEW}/ediscovery/holdreportspage`, columns: 'Case name, Hold name, Location, Location type, Policy status, Location error', checked: true },
  deletedUsers: { name: 'Microsoft 365 admin center > Users > Deleted users', url: `${M365}/#/deletedusers`, columns: 'Display name, Username, Deleted on', checked: true },
  deletedGroups: { name: 'Microsoft 365 admin center > Teams & groups > Deleted groups', url: `${M365}/#/deletedgroups`, columns: 'Group name, Group email, Type, Deleted on, Restore deadline', checked: true },
  entraDeleted: { name: 'Microsoft Entra admin center > Users > Deleted users', url: `${ENTRA}/#view/Microsoft_AAD_UsersAndTenants/UserManagementMenuBlade/~/DeletedUsers`, columns: 'Display name, User principal name, deletion date, permanent deletion date, Object ID (headers were cut off in the pane)', checked: true },
};

// Every place hold and recovery data lives. read: 'exo' / 'ipps' / 'graph' is the read this page runs (its name is the
// key in the result); 'none' means this page does not read it and shows the command for you to run.
export const SOURCES = [
  { id: 'mailboxes', read: 'exo', where: 'Exchange Online: each mailbox\'s own properties', command: 'Get-Mailbox -ResultSize Unlimited', fields: 'LitigationHoldEnabled, LitigationHoldDate, LitigationHoldOwner, LitigationHoldDuration, InPlaceHolds, ComplianceTagHoldApplied, DelayHoldApplied, DelayReleaseHoldApplied, RetentionHoldEnabled, RetentionPolicy, ElcProcessingDisabled, SingleItemRecoveryEnabled, RetainDeletedItemsFor, RecoverableItemsQuota, ArchiveStatus', tells: 'Litigation hold, the GUIDs of eDiscovery holds and Purview retention policies placed on the mailbox, retention label hold, delay holds, MRM, and how long deleted items are kept.', portal: 'mailboxes' },
  { id: 'groupMailboxes', read: 'exo', where: 'Exchange Online: Microsoft 365 group mailboxes', command: 'Get-Mailbox -GroupMailbox -ResultSize Unlimited', fields: 'The same hold properties as user mailboxes', tells: 'Holds on group and Teams channel content (retention policies for Microsoft 365 groups use the grp prefix).', portal: 'deletedGroups' },
  { id: 'inactive', read: 'exo', where: 'Exchange Online: inactive mailboxes', command: 'Get-Mailbox -InactiveMailboxOnly -ResultSize Unlimited', fields: 'WhenSoftDeleted, IsInactiveMailbox, ExchangeGuid, DistinguishedName and every hold property', tells: 'Mailboxes whose user was deleted while a hold applied. They are kept as long as a hold lasts and can be searched, recovered or restored.', portal: 'inactive' },
  { id: 'softDeleted', read: 'exo', where: 'Exchange Online: soft-deleted mailboxes', command: 'Get-Mailbox -SoftDeletedMailbox -ResultSize Unlimited', fields: 'WhenSoftDeleted, IsInactiveMailbox, ExchangeGuid', tells: 'Mailboxes whose user was deleted in the last 30 days. Without a hold they are gone for good 30 days after deletion.', portal: 'deletedUsers' },
  { id: 'org', read: 'exo', where: 'Exchange Online: organization configuration', command: 'Get-OrganizationConfig | Format-List InPlaceHolds', fields: 'InPlaceHolds', tells: 'Organization-wide Purview retention policies. They apply to every mailbox (or every group) and do not show on the mailbox unless it is excluded.', portal: 'retention' },
  { id: 'stats', read: 'exo', where: 'Exchange Online: mailbox statistics', command: 'Get-EXOMailboxStatistics (every active mailbox, one pipeline); Get-MailboxStatistics -IncludeSoftDeletedRecipients (inactive)', fields: 'TotalItemSize, TotalDeletedItemSize, ItemCount, DeletedItemCount', tells: 'How much sits in Recoverable Items for every mailbox, against RecoverableItemsQuota (30 GB, or 100 GB on hold).', portal: 'mailboxes' },
  { id: 'recoverable', read: 'exo', where: 'Inside each mailbox: the Recoverable Items folder and its subfolders', command: 'Get-MailboxFolderStatistics -Identity <mailbox> -FolderScope RecoverableItems [-IncludeSoftDeletedRecipients]', fields: 'Name, FolderSize, ItemsInFolder (Deletions, Versions, Purges, DiscoveryHolds, SubstrateHolds, Audits, Calendar Logging)', tells: 'Where held content physically is: DiscoveryHolds keeps what a hold preserved, Purges what the user purged, Versions the originals of edited items.', portal: 'mailboxes' },
  { id: 'restores', read: 'exo', where: 'Exchange Online: mailbox restore requests', command: 'Get-MailboxRestoreRequest', fields: 'Name, Status, SourceMailbox, TargetMailbox, RequestGuid', tells: 'Restores already running or finished from a soft-deleted or inactive mailbox.', portal: 'mailboxes' },
  { id: 'retentionPolicies', read: 'ipps', where: 'Microsoft Purview: retention policies', command: 'Get-RetentionCompliancePolicy, then -Identity <each> -DistributionDetail', fields: 'Name, Guid, Enabled, Mode, DistributionStatus, ExchangeLocation, ExchangeLocationException, ModernGroupLocation, AdaptiveScopeLocation, RestrictiveRetention', tells: 'The names behind mbx, skp and grp GUIDs, who each policy covers, and whether it is locked (Preservation Lock).', portal: 'retention' },
  { id: 'retentionRules', read: 'ipps', where: 'Microsoft Purview: retention policy settings', command: 'Get-RetentionComplianceRule', fields: 'Policy, RetentionDuration, RetentionComplianceAction, ExpirationDateOption, PublishComplianceTag', tells: 'How long each policy keeps content and whether it deletes afterwards.', portal: 'retention' },
  { id: 'premiumCases', read: 'ipps', where: 'Microsoft Purview: eDiscovery Premium cases', command: 'Get-ComplianceCase -CaseType AdvancedEdiscovery', fields: 'Name, Identity, Status', tells: 'Premium cases, read on their own so a refused read is listed, never hidden.', portal: 'cases' },
  { id: 'caseHolds', read: 'ipps', where: 'Microsoft Purview: eDiscovery hold policies', command: 'Get-ComplianceCase, then Get-CaseHoldPolicy -Case <each> -DistributionDetail', fields: 'Name, Guid, CaseId, Enabled, DistributionStatus, ExchangeLocation', tells: 'The names behind UniH GUIDs, and which mailboxes each case hold names.', portal: 'holdReport' },
  { id: 'caseHoldRules', read: 'ipps', where: 'Microsoft Purview: eDiscovery hold queries', command: 'Get-CaseHoldRule -Policy <each hold>', fields: 'Policy, ContentMatchQuery, Disabled', tells: 'Whether a case hold keeps everything or only items that match a query.', portal: 'holdReport' },
  { id: 'cases', read: 'ipps', where: 'Microsoft Purview: eDiscovery cases', command: 'Get-ComplianceCase', fields: 'Name, Identity, Status, CaseType', tells: 'The case each hold belongs to, and whether the case is still active.', portal: 'cases' },
  { id: 'mrmPolicies', read: 'exo', where: 'Exchange: MRM retention policies', command: 'Get-RetentionPolicy', fields: 'Name, Guid, IsDefault, RetentionPolicyTagLinks', tells: 'The MRM retention policies and their tags, for the policy history.', portal: 'mrm' },
  { id: 'mrmTags', read: 'exo', where: 'Exchange: MRM retention tags', command: 'Get-RetentionPolicyTag', fields: 'Name, Guid, Type, RetentionEnabled, AgeLimitForRetention, RetentionAction', tells: 'What each MRM tag does, for the policy history.', portal: 'mrm' },
  { id: 'labels', read: 'ipps', where: 'Microsoft Purview: retention labels', command: 'Get-ComplianceTag', fields: 'Name, RetentionAction, RetentionDuration, IsRecordLabel, Regulatory', tells: 'The labels that can set ComplianceTagHoldApplied when someone applies them to an item or folder.', portal: 'labels' },
  { id: 'deletedUsers', read: 'graph', where: 'Microsoft Entra: deleted users (directory recycle bin)', command: 'GET /directory/deletedItems/microsoft.graph.user', fields: 'displayName, userPrincipalName, mail, deletedDateTime', tells: 'Users deleted in the last 30 days. Restoring the user brings a soft-deleted mailbox back intact.', portal: 'entraDeleted' },
  { id: 'deletedGroups', read: 'graph', where: 'Microsoft Entra: deleted Microsoft 365 groups', command: 'GET /directory/deletedItems/microsoft.graph.group', fields: 'displayName, mail, groupTypes, deletedDateTime', tells: 'Groups deleted in the last 30 days, with their group mailbox.', portal: 'deletedGroups' },
  { id: 'items', read: 'none', where: 'Inside each mailbox: individual deleted items', command: 'Get-RecoverableItems -Identity <mailbox> -ResultSize 100', fields: 'Subject, LastParentPath, LastModifiedTime, ItemClass', tells: 'The deleted items a user or admin can still restore. Item level, so it is not read for every mailbox.', portal: 'mailboxes' },
  { id: 'archive', read: 'none', where: 'Inside each archive: its own Recoverable Items folder', command: 'Get-MailboxFolderStatistics -Identity <mailbox> -Archive -FolderScope RecoverableItems', fields: 'Name, FolderAndSubfolderSize', tells: 'Held content in the archive. Holds cover the archive too.', portal: 'mailboxes' },
  { id: 'holdChanges', read: 'none', where: 'Microsoft Purview: audit log', command: 'Search-UnifiedAuditLog -StartDate <last saved run> -EndDate (Get-Date) -Operations <hold cmdlets: Set-Mailbox, *-RetentionCompliancePolicy, *-RetentionComplianceRule, *-CaseHoldPolicy, *-CaseHoldRule, Remove-Mailbox, ...>', fields: 'CreationDate, UserIds, Operations, AuditData (ObjectId, Parameters)', tells: 'Who changed a hold and when. Read by Saved runs (daily and weekly), for the time since the last saved run; Run the report does not read it. Purview > Audit shows the same records.', portal: 'mailboxes' },
  { id: 'holdRemovals', read: 'none', where: 'Microsoft Purview: hold removal history', command: 'Invoke-HoldRemovalAction -Action GetHolds -ExchangeLocation <mailbox>', fields: 'HoldId, Name, Workload', tells: 'Every hold Purview still sees on one mailbox. Not run by Ex360 because the same cmdlet can also remove holds.', portal: 'holdReport' },
  { id: 'searches', read: 'none', where: 'Microsoft Purview: eDiscovery searches', command: 'Get-ComplianceSearch | Format-Table Name, Status, Items', fields: 'Name, ExchangeLocation, Status, Items', tells: 'Searches you can run against active, inactive and held content to recover it by export.', portal: 'cases' },
];

// Where the content itself is kept, for each recovery case.
export const CONTENT_PLACES = [
  ['Deleted Items folder', 'Items the user deleted', 'Until the user empties it or MRM moves it (Default MRM Policy: 30 days)', 'The user restores it in Outlook'],
  ['Recoverable Items > Deletions', 'Items deleted from Deleted Items, or Shift+Deleted', 'RetainDeletedItemsFor (14 days by default, up to 30)', 'Outlook: Recover items deleted from this folder. Admin: Restore-RecoverableItems'],
  ['Recoverable Items > Purges', 'Items the user purged', 'Removed at the next mailbox clean-up unless a hold applies', 'Admin only, while a hold keeps them: eDiscovery search and export'],
  ['Recoverable Items > DiscoveryHolds', 'Items a litigation hold, eDiscovery hold or retention policy preserved', 'As long as the hold lasts', 'eDiscovery search and export, or Restore-RecoverableItems'],
  ['Recoverable Items > Versions', 'Originals of items that were changed while on hold', 'As long as the hold lasts', 'eDiscovery search and export'],
  ['Recoverable Items > SubstrateHolds', 'Teams chat and other substrate content kept by retention', 'As long as the retention policy lasts', 'eDiscovery search and export'],
  ['Soft-deleted mailbox', 'The whole mailbox after its user is deleted', '30 days after deletion', 'Restore the user (Microsoft 365 admin center > Deleted users), or New-MailboxRestoreRequest into another mailbox'],
  ['Inactive mailbox', 'The whole mailbox when its user was deleted while on hold', 'As long as any hold on it lasts', 'eDiscovery search, New-Mailbox -InactiveMailbox (recover), New-MailboxRestoreRequest (restore into another mailbox)'],
  ['Deleted Microsoft 365 group', 'The group and its group mailbox', '30 days after deletion', 'Microsoft 365 admin center > Deleted groups > Restore group'],
];

const arr = v => (Array.isArray(v) ? v : v == null || v === '' ? [] : [v]);
const low = v => String(v ?? '').toLowerCase();
const bare = v => low(v).replace(/[{}-]/g, '');
const yes = v => v === true || /^true$/i.test(String(v));
const time = v => { const t = Date.parse(v || ''); return Number.isFinite(t) ? t : NaN; };

// Size text from Exchange ("1.2 GB (1,288,490,188 bytes)") to bytes.
export function bytesOf(text) {
  const m = String(text ?? '').match(/\(([\d,]+) bytes\)/);
  if (m) return Number(m[1].replace(/,/g, ''));
  const n = Number(text);
  return Number.isFinite(n) ? n : NaN;
}
export function sizeWords(bytes) {
  if (!Number.isFinite(bytes)) return '';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let v = bytes;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
  return `${v >= 10 || i === 0 ? Math.round(v) : v.toFixed(1)} ${units[i]}`;
}

// RetainDeletedItemsFor / LitigationHoldDuration come back as "14.00:00:00", "30", or "Unlimited".
export function daysOf(text) {
  const t = String(text ?? '').trim();
  if (!t || /unlimited/i.test(t)) return null;
  const m = t.match(/^(\d+)(?:\.|$)/);
  return m ? Number(m[1]) : null;
}

// Retention action suffix on mbx/skp/grp values (Learn, "Identify Exchange mailbox hold types in eDiscovery").
export const ACTION_WORDS = { 1: 'Deletes only, or publishes retention labels (keeps nothing by itself)', 2: 'Keeps content (no delete)', 3: 'Keeps content, then deletes it' };

// One InPlaceHolds value in words, named from Purview when the read allows it.
export function decodeHold(raw, names = {}) {
  const value = String(raw ?? '').trim();
  const excluded = value.startsWith('-');
  const body = value.replace(/^-/, '');
  const [idPart, suffix] = body.split(':');
  const action = suffix ? Number(suffix) : null;
  let kind;
  let prefix = '';
  if (/^mbx/i.test(idPart)) { kind = 'Purview retention policy (Exchange)'; prefix = 'mbx'; }
  else if (/^skp/i.test(idPart)) { kind = 'Purview retention policy (Teams or Skype chats)'; prefix = 'skp'; }
  else if (/^grp/i.test(idPart)) { kind = 'Purview retention policy (Microsoft 365 groups)'; prefix = 'grp'; }
  else if (/^unih/i.test(idPart)) { kind = 'eDiscovery case hold'; prefix = 'UniH'; }
  else if (/^cld/i.test(idPart)) { kind = 'Cloud attachment hold'; prefix = 'cld'; }
  else kind = 'In-Place Hold (retired eDiscovery)';
  const guid = bare(idPart.slice(prefix.length));
  const named = prefix === 'UniH' || prefix === 'cld' ? names.holds?.get(guid) : names.policies?.get(guid);
  const keeps = action === 1 ? false : true;
  return { value, excluded, kind, prefix, guid, action, actionWords: action ? ACTION_WORDS[action] || '' : '', keeps, name: named?.name || '', case: named?.case || '', known: Boolean(named) };
}

const holdLabel = h => `${h.name || `Unnamed ${h.kind.toLowerCase()}`}${h.case ? ` (case ${h.case})` : ''}`;

function readOf(result, name) {
  const c = arr(result?.commands).find(x => x && x.name === name);
  if (!c) return { ok: false, missing: true, rows: [], error: result && result.ok === false ? (result.message || result.label || 'Not read.') : 'Not read.' };
  return { ok: c.ok !== false, rows: c.ok === false ? [] : arr(c.value), error: c.ok === false ? String(c.error || c.message || 'The read failed.') : '' };
}

function nameMaps(ipps) {
  const policies = new Map();
  const holds = new Map();
  const cases = new Map();
  for (const c of [...readOf(ipps, 'cases').rows, ...readOf(ipps, 'premiumCases').rows]) cases.set(bare(c.Identity), c.Name);
  for (const p of readOf(ipps, 'retentionPolicies').rows) policies.set(bare(p.Guid), { name: p.Name, enabled: p.Enabled });
  for (const h of readOf(ipps, 'caseHolds').rows) holds.set(bare(h.Guid), { name: h.Name, case: cases.get(bare(h.CaseId)) || '' });
  return { policies, holds, cases };
}

function folderRow(folders) {
  const pick = n => folders.find(f => low(f.Name).replace(/\s/g, '') === n);
  // Learn (Recoverable Items folder in Exchange Online): use FolderSize per folder; FolderAndSubfolderSize can include the
  // internal DiscoveryHolds search-processing folders, which do not count toward the quota.
  const size = n => bytesOf(pick(n)?.FolderSize ?? pick(n)?.FolderAndSubfolderSize);
  const items = n => Number(pick(n)?.ItemsInFolder ?? pick(n)?.ItemsInFolderAndSubfolders ?? NaN);
  const root = pick('recoverableitems');
  return {
    total: bytesOf(root?.FolderAndSubfolderSize ?? root?.FolderSize),
    items: Number(root?.ItemsInFolderAndSubfolders ?? NaN),
    parts: ['deletions', 'purges', 'discoveryholds', 'versions', 'substrateholds', 'audits'].map(n => ({ name: pick(n)?.Name || n, bytes: size(n), items: items(n) })).filter(p => Number.isFinite(p.bytes) || Number.isFinite(p.items)),
  };
}

// The whole report from the three reads. exo / ipps: { commands: [{ name, ok, value | error }] } from the PowerShell
// modes 'holds' and 'holdsipps'. graph: { deletedUsers, deletedGroups } each { ok, value | message }.
export function shapeHolds({ exo = {}, ipps = {}, graph = {}, now = Date.now() } = {}) {
  const names = nameMaps(ipps);
  const org = readOf(exo, 'org');
  const orgValues = arr(org.rows[0]?.InPlaceHolds).map(String);
  const orgHolds = orgValues.map(v => decodeHold(v, names));
  const statsBy = new Map(readOf(exo, 'stats').rows.map(s => [bare(s.ExchangeGuid || s.MailboxGuid), s]));
  const foldersBy = new Map(readOf(exo, 'recoverable').rows.filter(r => r && r.ok !== false).map(r => [bare(r.ExchangeGuid), arr(r.folders)]));
  const folderErrors = new Map(readOf(exo, 'recoverable').rows.filter(r => r && r.ok === false).map(r => [bare(r.ExchangeGuid), String(r.error || '')]));
  const plan = exo?.recoverablePlan || null;
  const planned = new Set(arr(plan?.read).map(bare));

  const rows = [];
  const seen = new Set();
  const add = (m, state) => {
    const key = bare(m.ExchangeGuid) || low(m.PrimarySmtpAddress) || low(m.DistinguishedName);
    if (seen.has(key)) return;
    seen.add(key);
    const group = state === 'group';
    const own = arr(m.InPlaceHolds).map(v => decodeHold(v, names));
    const excludedFrom = new Set(own.filter(h => h.excluded).map(h => h.guid));
    const placed = own.filter(h => !h.excluded);
    const deletedAt = time(m.WhenSoftDeleted);
    const ageDays = Number.isFinite(deletedAt) ? Math.floor((now - deletedAt) / DAY) : null;
    const inactive = state === 'inactive' || yes(m.IsInactiveMailbox);
    const softDeleted = !inactive && (state === 'softDeleted' || Number.isFinite(deletedAt));
    // A soft-deleted (not inactive) mailbox had no hold when its user was deleted, so organization-wide policies are not
    // counted for it. Inactive mailboxes stay covered by organization-wide policies.
    const orgApplies = softDeleted ? [] : orgHolds.filter(h => !h.excluded && !excludedFrom.has(h.guid) && (group ? h.prefix === 'grp' : h.prefix !== 'grp'));
    const daysLeft = softDeleted && ageDays != null ? Math.max(0, SOFT_DELETE_DAYS - ageDays) : null;
    const stats = statsBy.get(bare(m.ExchangeGuid));
    const folders = foldersBy.get(bare(m.ExchangeGuid));
    const deletedBytes = bytesOf(stats?.TotalDeletedItemSize);
    const quotaBytes = bytesOf(m.RecoverableItemsQuota);
    const lit = yes(m.LitigationHoldEnabled);
    const keepingHolds = [...placed, ...orgApplies].filter(h => h.keeps);
    const onHold = lit || keepingHolds.length > 0 || yes(m.ComplianceTagHoldApplied) || yes(m.DelayHoldApplied) || yes(m.DelayReleaseHoldApplied);
    // Without the organization-wide read, a mailbox with no hold of its own may still be kept by one: unknown, not "no".
    const holdUnknown = !onHold && !org.ok;
    const orgUnread = !org.ok; // what keeps it is incomplete even when it has a hold of its own
    rows.push({
      state: inactive ? 'inactive' : softDeleted ? 'softDeleted' : group ? 'group' : 'active',
      displayName: m.DisplayName || m.Name || '', email: String(m.PrimarySmtpAddress || ''), upn: String(m.UserPrincipalName || ''),
      type: String(m.RecipientTypeDetails || (group ? 'GroupMailbox' : '')), exchangeGuid: String(m.ExchangeGuid || ''), dn: String(m.DistinguishedName || ''),
      archive: String(m.ArchiveStatus || ''), autoExpanding: yes(m.AutoExpandingArchiveEnabled),
      litigation: lit, litigationDate: m.LitigationHoldDate || '', litigationOwner: String(m.LitigationHoldOwner || ''), litigationDays: daysOf(m.LitigationHoldDuration),
      holds: placed, excluded: own.filter(h => h.excluded), orgHolds: orgApplies,
      tagHold: yes(m.ComplianceTagHoldApplied), delayHold: yes(m.DelayHoldApplied), delayReleaseHold: yes(m.DelayReleaseHoldApplied),
      retentionHold: yes(m.RetentionHoldEnabled), mrm: String(m.RetentionPolicy || ''), elcOff: yes(m.ElcProcessingDisabled),
      singleItemRecovery: m.SingleItemRecoveryEnabled == null ? null : yes(m.SingleItemRecoveryEnabled), retainDays: daysOf(m.RetainDeletedItemsFor),
      deletedBytes, quotaBytes, itemBytes: bytesOf(stats?.TotalItemSize), folders: folders ? folderRow(folders) : null, folderError: folderErrors.get(bare(m.ExchangeGuid)) || '',
      folderStatus: folders ? 'read' : folderErrors.has(bare(m.ExchangeGuid)) ? 'error' : (state === 'group' || softDeleted) ? 'notRead' : plan && !planned.has(bare(m.ExchangeGuid)) ? 'skipped' : 'notRead',
      deletedAt: Number.isFinite(deletedAt) ? new Date(deletedAt).toISOString() : '', daysLeft, onHold, holdUnknown, orgUnread,
      changed: m.WhenChanged || '',
    });
  };
  const mailboxes = readOf(exo, 'mailboxes');
  const groups = readOf(exo, 'groupMailboxes');
  const inactive = readOf(exo, 'inactive');
  const soft = readOf(exo, 'softDeleted');
  inactive.rows.forEach(m => add(m, 'inactive'));
  soft.rows.forEach(m => add(m, yes(m.IsInactiveMailbox) ? 'inactive' : 'softDeleted'));
  mailboxes.rows.forEach(m => add(m, 'active'));
  groups.rows.forEach(m => add(m, 'group'));

  // Entra deleted users, matched to a soft-deleted or inactive mailbox by address.
  // "No mailbox" needs every read that could hold the user's mailbox; otherwise it is not checked.
  const boxReadsFailed = ['inactive', 'softDeleted', 'mailboxes'].filter(id => !readOf(exo, id).ok);
  const mailboxByAddr = new Map();
  for (const r of rows) for (const a of [r.email, r.upn]) if (a) mailboxByAddr.set(low(a), r);
  const graphRead = v => (v && v.ok !== false ? { ok: true, rows: arr(v.value) } : { ok: false, rows: [], error: v ? String(v.message || v.label || 'The read failed.') : 'Not read.' });
  const gUsers = graphRead(graph.deletedUsers);
  const gGroups = graphRead(graph.deletedGroups);
  const deletedUsers = gUsers.rows.map(u => {
    const at = time(u.deletedDateTime);
    const age = Number.isFinite(at) ? Math.floor((now - at) / DAY) : null;
    // A deleted user's UPN gets the object ID prepended (<id><upn>); match on mail first.
    const upn = String(u.userPrincipalName || '').replace(/^[0-9a-f]{32}/i, '');
    const box = mailboxByAddr.get(low(u.mail)) || mailboxByAddr.get(low(upn));
    return { id: u.id || '', name: u.displayName || '', upn: String(u.userPrincipalName || ''), mail: String(u.mail || ''), deletedAt: Number.isFinite(at) ? new Date(at).toISOString() : '', daysLeft: age == null ? null : Math.max(0, SOFT_DELETE_DAYS - age), mailbox: box ? box.state : boxReadsFailed.length ? 'notChecked' : 'none', notRead: box ? [] : boxReadsFailed, address: String(u.mail || upn || ''), mailboxName: box?.displayName || '' };
  });
  const deletedGroups = gGroups.rows.map(g => {
    const at = time(g.deletedDateTime);
    const age = Number.isFinite(at) ? Math.floor((now - at) / DAY) : null;
    return { id: g.id || '', name: g.displayName || '', mail: String(g.mail || ''), type: arr(g.groupTypes).includes('Unified') ? 'Microsoft 365' : arr(g.groupTypes).join(', ') || 'Security or distribution', deletedAt: Number.isFinite(at) ? new Date(at).toISOString() : '', daysLeft: age == null ? null : Math.max(0, SOFT_DELETE_DAYS - age) };
  });

  const rulesBy = new Map();
  for (const r of readOf(ipps, 'retentionRules').rows) { const k = low(r.Policy); if (!rulesBy.has(k)) rulesBy.set(k, []); rulesBy.get(k).push(r); }
  const policies = readOf(ipps, 'retentionPolicies').rows.map(p => {
    const rules = rulesBy.get(low(p.Name)) || rulesBy.get(low(p.Guid)) || [];
    const loc = arr(p.ExchangeLocation).map(String);
    const orgWide = loc.some(l => /^all$/i.test(l)) || orgValues.some(v => bare(v.replace(/^-/, '').replace(/^(mbx|skp|grp)/i, '').split(':')[0]) === bare(p.Guid));
    return {
      name: p.Name, guid: String(p.Guid || ''), enabled: p.Enabled !== false && !/false/i.test(String(p.Enabled)), mode: String(p.Mode || ''), distribution: String(p.DistributionStatus || ''),
      exchange: loc, exceptions: arr(p.ExchangeLocationException).map(String), groups: arr(p.ModernGroupLocation).map(String), adaptive: arr(p.AdaptiveScopeLocation).map(String),
      locked: yes(p.RestrictiveRetention), orgWide, detailError: String(p.DetailError || ''), rulesRead: readOf(ipps, 'retentionRules').ok,
      keep: rules.map(r => `${r.RetentionDuration ?? ''}${/unlimited/i.test(String(r.RetentionDuration)) ? '' : ' days'} ${r.RetentionComplianceAction ? `(${r.RetentionComplianceAction})` : ''}`.trim()).filter(Boolean).join('; ') || (rules.some(r => r.PublishComplianceTag) ? 'Publishes retention labels' : ''),
    };
  });
  const caseRulesRead = readOf(ipps, 'caseHoldRules');
  const caseRules = new Map();
  for (const r of caseRulesRead.rows) for (const k of [low(r.Policy), bare(r.Policy), bare(r.PolicyGuid)].filter(Boolean)) if (!caseRules.has(k)) caseRules.set(k, r);
  // caseType: which case read found the hold ('standard' or 'premium'), so a failed Premium read only affects Premium holds.
  const caseTypeOf = new Map([...readOf(ipps, 'cases').rows.map(c => [bare(c.Identity), /advanced/i.test(String(c.CaseType)) ? 'premium' : 'standard']), ...readOf(ipps, 'premiumCases').rows.map(c => [bare(c.Identity), 'premium'])]);
  const seenHolds = new Set();
  const caseHolds = readOf(ipps, 'caseHolds').rows.filter(h => { const k = bare(h.Guid) || low(h.Name); if (seenHolds.has(k)) return false; seenHolds.add(k); return true; }).map(h => ({
    name: h.Name, guid: String(h.Guid || ''), case: names.cases.get(bare(h.CaseId)) || '', enabled: h.Enabled !== false && !/false/i.test(String(h.Enabled)),
    caseType: caseTypeOf.get(bare(h.CaseId)) || (/^(standard|premium)$/.test(String(h.CaseSource)) ? String(h.CaseSource) : ''),
    distribution: String(h.DistributionStatus || ''), exchange: arr(h.ExchangeLocation).map(String), query: String((caseRules.get(low(h.Name)) || caseRules.get(bare(h.Guid)))?.ContentMatchQuery || ''),
    queryRead: caseRulesRead.ok, detailError: String(h.DetailError || ''),
  }));
  const restores = readOf(exo, 'restores').rows.map(r => ({ name: r.Name || '', status: String(r.Status || ''), source: String(r.SourceMailbox || ''), target: String(r.TargetMailbox || ''), guid: String(r.RequestGuid || '') }));

  const reads = SOURCES.filter(s => s.read !== 'none').map(s => {
    const r = s.read === 'graph' ? (s.id === 'deletedUsers' ? gUsers : gGroups) : readOf(s.read === 'exo' ? exo : ipps, s.id);
    return { id: s.id, ok: r.ok, count: r.rows.length, error: r.error || '' };
  });
  // Saved runs also search the audit log (holdChanges); Run the report does not.
  const audit = readOf(exo, 'holdChanges');
  if (!audit.missing) reads.push({ id: 'holdChanges', ok: audit.ok, count: audit.rows.length, error: audit.error || '' });
  // Saved runs also search the audit log for policy and hold cmdlets, for the history.
  const policyAudit = readOf(exo, 'policyHistory');
  if (!policyAudit.missing) reads.push({ id: 'policyHistory', ok: policyAudit.ok, count: policyAudit.rows.length, error: policyAudit.error || '' });
  const out = { rows, orgHolds, policies, caseHolds, deletedUsers, deletedGroups, restores, reads, auditRows: audit.missing ? null : audit.rows, policyAuditRows: policyAudit.missing ? null : policyAudit.rows, policyAuditMeta: exo?.policyHistoryMeta || null, truncated: Boolean(exo?.recoverableTruncated), folderLimit: plan?.limit || MAX_FOLDER_READS, plan };
  out.findings = findingsFor(out);
  return out;
}

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const nameList = (list, max = 6) => `${list.slice(0, max).join(', ')}${list.length > max ? ` and ${list.length - max} more` : ''}`;

// Severity: high (data will be lost soon), medium (needs a look), info (good to know).
export function findingsFor(report) {
  const f = [];
  // commandKind: 'read' (safe to run) or 'change' (changes the tenant), from the command itself, never from its first character.
  const push = (severity, title, detail, portal, command = '', commandKind = 'read') => f.push({ severity, title, detail, portal: PORTAL_PAGES[portal] || null, command, commandKind });
  const { rows } = report;
  for (const r of rows.filter(x => x.state === 'softDeleted')) {
    if (r.onHold) continue;
    push(r.daysLeft != null && r.daysLeft <= 7 ? 'high' : 'medium', `${r.displayName}: deleted ${r.daysLeft == null ? '' : `${SOFT_DELETE_DAYS - r.daysLeft} days ago `}${r.holdUnknown ? 'and hold status unknown' : 'with no hold'}`,
      `${r.daysLeft == null ? 'The deletion date was not returned.' : `${plural(r.daysLeft, 'day')} until the mailbox is permanently deleted.`}${r.holdUnknown ? ' No hold of its own was found; organization-wide holds were not read, so whether one keeps it is unknown. Treat the deadline as real.' : ''} Restore the user in Microsoft 365 admin center > Users > Deleted users to bring the mailbox back intact, or copy its content into another mailbox with New-MailboxRestoreRequest.`,
      'deletedUsers', restoreCommands(r)[0]?.command || '', restoreCommands(r)[0]?.kind || 'change');
  }
  for (const r of rows.filter(x => x.state === 'inactive')) {
    const keepers = [r.litigation ? 'litigation hold' : '', ...r.holds.filter(h => h.keeps).map(holdLabel), ...r.orgHolds.filter(h => h.keeps).map(h => `${holdLabel(h)} (organization-wide)`)].filter(Boolean);
    // A retention label hold keeps the labelled items, not the whole mailbox; a delay hold ends by itself.
    const partial = [r.tagHold ? 'a retention label hold (it keeps labelled items, not unlabelled ones, and can stay set after the last labelled item is gone)' : '', r.delayHold || r.delayReleaseHold ? 'a delay hold (it ends by itself)' : ''].filter(Boolean);
    if (r.orgUnread && !keepers.length) push('medium', `${r.displayName}: inactive mailbox, organization-wide holds not read`, `${partial.length ? `Found on it: ${partial.join('; ')}. ` : 'No hold of its own was found. '}Organization-wide holds were not read (Get-OrganizationConfig failed), so what keeps this mailbox is not known. Check Purview > Data lifecycle management > Inactive mailboxes before changing any retention policy.`, 'inactive');
    else if (r.orgUnread) push('info', `${r.displayName}: inactive mailbox`, `Inactive since ${r.deletedAt ? r.deletedAt.slice(0, 10) : 'an unknown date'}, kept by ${nameList(keepers)}${partial.length ? `; also ${partial.join('; ')}` : ''}. Organization-wide holds were not read, so other holds may keep it too.`, 'inactive');
    else if (!keepers.length && r.tagHold) push('medium', `${r.displayName}: inactive mailbox, retention label hold is its only hold`, `${LABEL_HOLD_WORDS}${r.delayHold || r.delayReleaseHold ? ' A delay hold is also on it and ends by itself.' : ''}`, 'inactive');
    else if (!keepers.length) push('high', `${r.displayName}: inactive mailbox with no hold that keeps content`, `Only ${r.delayHold || r.delayReleaseHold ? 'a delay hold' : 'nothing Ex360 can see'} keeps it. When that ends, the mailbox is permanently deleted.`, 'inactive');
    else if (keepers.length === 1 && r.orgHolds.length && !r.litigation && !r.holds.some(h => h.keeps)) push('medium', `${r.displayName}: inactive, kept only by an organization-wide retention policy`, `Kept by ${keepers[0]}.${r.tagHold ? ' A retention label hold is also set: it keeps labelled items only, and can stay set after the last labelled item is gone.' : ''} If that policy is changed, scoped down or deleted, this inactive mailbox is permanently deleted. A litigation hold on the inactive mailbox would keep it on its own.`, 'inactive');
    else push('info', `${r.displayName}: inactive mailbox`, `Inactive since ${r.deletedAt ? r.deletedAt.slice(0, 10) : 'an unknown date'}, kept by ${nameList(keepers)}. You can search it in eDiscovery, recover it into a new mailbox, or restore its content into an existing one. The commands are in its details.`, 'inactive');
  }
  const unknown = new Map();
  for (const r of rows) for (const h of [...r.holds, ...r.orgHolds, ...r.excluded]) if (!h.known && h.prefix && h.prefix !== 'cld') unknown.set(h.value, (unknown.get(h.value) || []).concat(r.displayName));
  for (const [value, who] of unknown) push('medium', `Hold ${value} could not be named`, `It is on ${nameList([...new Set(who)])}. Either the Purview read was refused, or the policy or case hold was deleted and the mailbox still carries its GUID (Purview removes it at its next sync). Select this finding to see the command that looks it up.`, /^-?unih/i.test(value) ? 'holdReport' : 'retention', /^-?unih/i.test(value) ? `Get-CaseHoldPolicy -Identity ${psQuote(value.replace(/^-?unih/i, '').split(':')[0])} | Format-List Name, CaseId, Enabled` : `Get-RetentionCompliancePolicy -Identity ${psQuote(value.replace(/^-?(mbx|skp|grp)/i, '').split(':')[0])} | Format-List Name, Enabled, ExchangeLocation`);
  const delay = rows.filter(r => r.delayHold || r.delayReleaseHold).map(r => r.displayName);
  if (delay.length) push('info', `Delay hold on ${plural(delay.length, 'mailbox', 'mailboxes')}`, `${nameList(delay)}. A hold was removed in the last ${DELAY_HOLD_DAYS} days, so Recoverable Items cannot be purged yet. It clears by itself.`, 'mailboxes', 'Get-Mailbox -Identity <mailbox> | Format-List DelayHoldApplied, DelayReleaseHoldApplied');
  for (const r of rows.filter(x => Number.isFinite(x.deletedBytes) && Number.isFinite(x.quotaBytes) && x.quotaBytes > 0 && x.deletedBytes >= x.quotaBytes * 0.8)) {
    push(r.deletedBytes >= r.quotaBytes * 0.95 ? 'high' : 'medium', `${r.displayName}: Recoverable Items ${Math.round((r.deletedBytes / r.quotaBytes) * 100)}% full`, `${sizeWords(r.deletedBytes)} of ${sizeWords(r.quotaBytes)}. When it is full the person cannot delete items. ${r.onHold ? 'On hold, auto-expanding archiving moves held items to the archive if it is turned on.' : ''}`.trim(), 'mailboxes', `Get-MailboxFolderStatistics -Identity ${r.email || '<mailbox>'} -FolderScope RecoverableItems | Format-Table Name, FolderAndSubfolderSize, ItemsInFolderAndSubfolders`);
  }
  const sirOff = rows.filter(r => r.singleItemRecovery === false && r.state !== 'softDeleted' && r.state !== 'inactive').map(r => r.displayName);
  if (sirOff.length) push('medium', `Single item recovery is off on ${plural(sirOff.length, 'mailbox', 'mailboxes')}`, `${nameList(sirOff)}. Purged items are removed at once instead of being kept for the deleted item retention period. Exchange Online turns it on for new mailboxes.`, 'mailboxes', 'Get-Mailbox -ResultSize Unlimited | Where-Object { -not $_.SingleItemRecoveryEnabled } | Format-Table DisplayName, SingleItemRecoveryEnabled');
  const short = rows.filter(r => r.retainDays != null && r.retainDays < 30 && (r.state === 'active' || r.state === 'group')).map(r => r.displayName);
  if (short.length) push('info', `Deleted items are kept ${rows.find(r => r.retainDays != null && r.retainDays < 30)?.retainDays} days on ${plural(short.length, 'mailbox', 'mailboxes')}`, `${nameList(short)}. Users can recover items deleted from Deleted Items for that many days. Exchange Online allows up to 30.`, 'mailboxes', 'Get-Mailbox -ResultSize Unlimited | Format-Table DisplayName, RetainDeletedItemsFor');
  const elc = rows.filter(r => r.elcOff).map(r => r.displayName);
  if (elc.length) push('medium', `Retention processing is turned off on ${plural(elc.length, 'mailbox', 'mailboxes')}`, `${nameList(elc)}: ElcProcessingDisabled is True, so neither MRM nor Purview retention policies act on the mailbox.`, 'mailboxes');
  const rh = rows.filter(r => r.retentionHold).map(r => r.displayName);
  if (rh.length) push('info', `Retention hold (MRM paused) on ${plural(rh.length, 'mailbox', 'mailboxes')}`, `${nameList(rh)}. MRM tags do not move or delete items while it is on. It is not a legal hold: deleted items are not kept because of it.`, 'mrm');
  const unknownHold = rows.filter(r => r.state === 'active' && r.holdUnknown).map(r => r.displayName);
  if (unknownHold.length) push('medium', `Hold status unknown on ${plural(unknownHold.length, 'mailbox', 'mailboxes')}`, `${nameList(unknownHold)}. No hold of their own was found, but organization-wide holds were not read (Get-OrganizationConfig failed), so an organization-wide retention policy may still keep them.`, 'retention');
  const unheld = rows.filter(r => (r.state === 'active') && !r.onHold && !r.holdUnknown).map(r => r.displayName);
  if (unheld.length) push('info', `${plural(unheld.length, 'mailbox', 'mailboxes')} with no hold`, `${nameList(unheld)}. If one of these users is deleted, the mailbox is soft-deleted for ${SOFT_DELETE_DAYS} days and then gone for good. Place a hold or retention policy before offboarding anyone whose mail must be kept.`, 'retention');
  for (const u of report.deletedUsers.filter(x => x.mailbox === 'notChecked')) push(u.daysLeft != null && u.daysLeft <= 7 ? 'high' : 'medium', `${u.name}: deleted user, mailbox not checked`, `Deleted ${u.deletedAt ? u.deletedAt.slice(0, 10) : ''}${u.daysLeft != null ? `, ${plural(u.daysLeft, 'day')} left in the Entra recycle bin` : ''}. These mailbox reads failed: ${u.notRead.join(', ')}, so a mailbox for this user may still exist. Select this finding for a read-only command for each failed read, and run them before the deadline. An empty result for this address does not prove the mailbox is gone: its address may have changed, so the commands also search by display name.`, 'deletedUsers', notCheckedCommands(u));
  for (const u of report.deletedUsers.filter(x => x.mailbox === 'none')) push('info', `${u.name}: deleted user with no mailbox found`, `Deleted ${u.deletedAt ? u.deletedAt.slice(0, 10) : ''}${u.daysLeft != null ? `, ${plural(u.daysLeft, 'day')} left in the Entra recycle bin` : ''}. No soft-deleted or inactive mailbox has this address, so either the user had no mailbox or it was already removed.`, 'deletedUsers');
  for (const g of report.deletedGroups) push(g.daysLeft != null && g.daysLeft <= 7 ? 'high' : 'medium', `${g.name}: deleted group`, `${g.type} group${g.daysLeft != null ? `, ${plural(g.daysLeft, 'day')} left to restore it with its mailbox` : ''}.`, 'deletedGroups');
  // An empty detailed read is not a refusal: say which happened.
  const unverified = [...report.policies, ...report.caseHolds].filter(x => x.detailError);
  if (unverified.length) {
    const empty = unverified.filter(x => /returned nothing/i.test(x.detailError)).map(x => x.name);
    const refused = unverified.filter(x => !/returned nothing/i.test(x.detailError)).map(x => x.name);
    const why = [refused.length ? `Microsoft refused the read with -DistributionDetail for ${nameList(refused)}` : '', empty.length ? `the read with -DistributionDetail returned nothing for ${nameList(empty)}` : ''].filter(Boolean).join('; ');
    push('medium', `Locations unverified for ${plural(unverified.length, 'policy', 'policies')}`, `${why.charAt(0).toUpperCase()}${why.slice(1)}, so their locations and distribution status may be inaccurate. Check them in Purview before acting on them.`);
  }
  for (const p of report.policies.filter(x => x.distribution && !/^success$/i.test(x.distribution))) push('medium', `Retention policy "${p.name}": distribution ${p.distribution}`, 'Until it shows Success, the policy may not be on every mailbox it names.', 'retention', `Get-RetentionCompliancePolicy -Identity ${psQuote(p.name)} -DistributionDetail | Format-List DistributionStatus, DistributionResults`);
  for (const h of report.caseHolds.filter(x => x.distribution && !/^success$/i.test(x.distribution))) push('medium', `eDiscovery hold "${h.name}": distribution ${h.distribution}`, 'Until it shows Success, the hold may not be on every mailbox it names. The Hold report shows a Location error for each one.', 'holdReport');
  for (const r of report.restores.filter(x => /fail/i.test(x.status))) push('medium', `Restore request ${r.name} failed`, `From ${r.source || 'unknown'} to ${r.target || 'unknown'}.`, 'mailboxes', `Get-MailboxRestoreRequestStatistics -Identity ${psQuote(r.name)} -IncludeReport | Format-List Status, FailureType, Message`);
  const order = { high: 0, medium: 1, info: 2 };
  return f.sort((a, b) => order[a.severity] - order[b.severity]);
}

/**
 * Pane headings for the page. A read that failed (or a Purview read with Compliance PowerShell not connected) is
 * "Not read", never 0: sections start collapsed, so the heading is all most people see.
 */
export const IPPS_READS = new Set(['retentionPolicies', 'retentionRules', 'cases', 'premiumCases', 'caseHolds', 'caseHoldRules', 'labels']);
// ComplianceTagHoldApplied: Microsoft treats the mailbox as on hold, but it keeps labelled items only and does not go
// back to False by itself when the last labelled item is gone.
export const LABEL_HOLD_WORDS = 'Retention label hold is set. Microsoft treats the mailbox as on hold. Labelled items are kept, but unlabelled items are not kept by this hold. This setting can stay on after the last labelled item is gone, so check for labelled items before relying on it.';

/** A value for PowerShell: one line, single-quoted, every single-quote character (straight or curly) doubled, so directory text is never code. */
/** Text with line breaks and other control characters turned into spaces (for # comments and names in commands). */
export const oneLine = v => String(v ?? '').replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, ' ').trim();
export const psQuote = v => `'${oneLine(v).replace(/['\u2018\u2019\u201A\u201B]/g, q => q + q)}'`;

/** Read-only checks for a deleted user whose mailbox was not checked: one per failed read, by address and by display name. */
export function notCheckedCommands(u = {}) {
  const how = { softDeleted: '-SoftDeletedMailbox ', inactive: '-InactiveMailboxOnly ', mailboxes: '' };
  const lines = [];
  for (const id of arr(u.notRead)) {
    if (!(id in how)) continue;
    if (u.address) lines.push(`Get-Mailbox ${how[id]}-Identity ${psQuote(u.address)} | Format-List DisplayName, PrimarySmtpAddress, WhenSoftDeleted`);
    if (u.name) lines.push(`Get-Mailbox ${how[id]}-ResultSize Unlimited | Where-Object DisplayName -eq ${psQuote(u.name)} | Format-List DisplayName, PrimarySmtpAddress, WhenSoftDeleted`);
  }
  return lines.join('\n');
}

/** Kept by in words: every hold known to keep it, and that organization-wide holds were not read when they were not. */
export function keptByWords(row = {}, holdName = holdLabel) {
  const list = [row.litigation ? `Litigation hold${row.litigationDays ? ` (${row.litigationDays} days)` : ''}` : '', ...arr(row.holds).filter(h => h.keeps).map(holdName), ...arr(row.orgHolds).filter(h => h.keeps).map(h => `${holdName(h)} (organization-wide)`), row.tagHold ? 'Retention label hold (keeps labelled items only)' : '', row.delayHold || row.delayReleaseHold ? 'Delay hold' : ''].filter(Boolean);
  if (row.orgUnread) list.push('organization-wide holds not read');
  return list.join('; ') || 'Nothing that keeps content';
}

/** The note under Holds on this mailbox when no policy or case hold is listed there. */
export function holdsNote(row = {}) {
  const found = [row.litigation ? 'litigation hold' : '', row.tagHold ? 'a retention label hold (keeps labelled items only)' : '', row.delayHold || row.delayReleaseHold ? 'a delay hold' : ''].filter(Boolean);
  const orgWords = ' Organization-wide holds were not read, so one may still apply.';
  if (found.length) return `No policy or case holds are listed. On it: ${found.join(', ')}.${row.orgUnread ? orgWords : ''}`;
  return row.orgUnread ? `No holds found on the mailbox itself.${orgWords}` : 'No holds.';
}

/** The status line above the page, with Not read for failed reads and "at least" for totals that may be missing mailboxes. */
export function holdsStatusWords(report, heads, seconds) {
  const rows = arr(report?.rows);
  const atLeast = n => (heads.boxGap.length ? `at least ${n}` : String(n));
  const unknown = rows.filter(x => x.holdUnknown).length;
  return `Read ${atLeast(rows.length)} mailboxes${seconds != null ? ` in ${seconds} seconds` : ''}: ${atLeast(rows.filter(x => x.onHold).length)} on hold, ${unknown ? `${unknown} hold status unknown (organization-wide holds not read), ` : ''}${heads.inactive === 'Not read' ? 'inactive not read' : `${heads.inactive} inactive`}, ${heads.softDeleted === 'Not read' ? 'soft-deleted not read' : `${heads.softDeleted} soft-deleted`}. ${arr(report?.findings).length} finding${arr(report?.findings).length === 1 ? '' : 's'}.`;
}

/** On hold in words: Yes, No, or Unknown when organization-wide holds were not read. */
export const holdWords = row => (row.onHold ? 'Yes' : row.holdUnknown ? 'Unknown: organization-wide holds not read' : 'No');

export function holdsHeadings(report, compliance) {
  const purviewOff = Boolean(compliance && compliance !== true);
  const reads = arr(report?.reads);
  const notRead = id => (IPPS_READS.has(id) && purviewOff) || reads.some(x => x.id === id && !x.ok);
  const count = (id, n) => (notRead(id) ? 'Not read' : String(n));
  const caseGap = purviewOff ? [] : ['cases', 'premiumCases'].map(id => reads.find(x => x.id === id)).filter(x => x && !x.ok);
  const holdsNotRead = notRead('caseHolds') || notRead('cases');
  const n = arr(report?.caseHolds).length;
  const rows = arr(report?.rows);
  const boxGap = ['mailboxes', 'groupMailboxes', 'inactive', 'softDeleted'].filter(notRead);
  const notReadWhy = id => `Not read: ${reads.find(x => x.id === id)?.error || 'the read failed'}`;
  return {
    purviewOff, notRead, notReadWhy, caseGap, holdsNotRead, boxGap,
    mailboxes: boxGap.length ? `at least ${rows.length} (some mailbox reads failed)` : String(rows.length),
    inactive: count('inactive', rows.filter(x => x.state === 'inactive').length),
    softDeleted: count('softDeleted', rows.filter(x => x.state === 'softDeleted').length),
    deletedUsers: count('deletedUsers', arr(report?.deletedUsers).length),
    policies: count('retentionPolicies', arr(report?.policies).length),
    caseHolds: holdsNotRead ? 'Not read' : caseGap.length ? `at least ${n} (some cases not read)` : String(n),
    org: count('org', arr(report?.orgHolds).length),
    restores: count('restores', arr(report?.restores).length),
    deletedGroups: count('deletedGroups', arr(report?.deletedGroups).length),
  };
}

// Commands shown for one mailbox. kind: 'read' (safe to run) or 'change' (changes the tenant: run it yourself after
// checking). Ex360 never runs any of them.
export function restoreCommands(r = {}) {
  const id = r.exchangeGuid || r.email || '<mailbox>';
  const who = r.email || r.upn || id;
  const list = [];
  if (r.state === 'softDeleted') {
    list.push({ kind: 'change', title: 'Bring the mailbox back by restoring the user (within 30 days)', command: `# Microsoft 365 admin center > Users > Deleted users > select ${oneLine(r.displayName) || 'the user'} > Restore user\n# Or Microsoft Graph PowerShell:\nRestore-MgDirectoryDeletedItem -DirectoryObjectId <deleted user object ID>` });
    list.push({ kind: 'change', title: 'Copy its content into another mailbox', command: `New-MailboxRestoreRequest -SourceMailbox ${psQuote(id)} -TargetMailbox <target mailbox> -TargetRootFolder ${psQuote(`Restored ${oneLine(r.displayName) || 'mailbox'}`)} -AllowLegacyDNMismatch` });
    list.push({ kind: 'read', title: 'See it', command: `Get-Mailbox -SoftDeletedMailbox -Identity ${psQuote(id)} | Format-List DisplayName, WhenSoftDeleted, LitigationHoldEnabled, InPlaceHolds` });
  } else if (r.state === 'inactive') {
    list.push({ kind: 'read', title: 'See its holds', command: `Get-Mailbox -InactiveMailboxOnly -Identity ${psQuote(id)} | Format-List DisplayName, WhenSoftDeleted, LitigationHoldEnabled, LitigationHoldDuration, InPlaceHolds, ComplianceTagHoldApplied` });
    list.push({ kind: 'read', title: 'Search it', command: '# Microsoft Purview > eDiscovery > Cases > open or create a case > Create a search > Add sources > pick the inactive mailbox' });
    list.push({ kind: 'change', title: 'Recover it into a new mailbox (new user, needs a licence)', command: `New-Mailbox -InactiveMailbox ${psQuote(id)} -Name "<name>" -DisplayName ${r.displayName ? psQuote(oneLine(r.displayName)) : '"<display name>"'} -MicrosoftOnlineServicesID <new UPN> -Password (Get-Credential).Password -ResetPasswordOnNextLogon $true` });
    list.push({ kind: 'change', title: 'Restore its content into an existing mailbox', command: `New-MailboxRestoreRequest -SourceMailbox ${psQuote(id)} -TargetMailbox <target mailbox> -TargetRootFolder ${psQuote(`Inactive ${oneLine(r.displayName) || 'mailbox'}`)} -AllowLegacyDNMismatch` });
    list.push({ kind: 'change', title: 'Keep it on its own (independent of other policies)', command: `Set-Mailbox -InactiveMailbox -Identity ${psQuote(id)} -LitigationHoldEnabled $true -LitigationHoldDuration Unlimited` });
  } else {
    list.push({ kind: 'read', title: 'See every hold on it', command: `Get-Mailbox -Identity ${psQuote(who)} | Format-List LitigationHold*, InPlaceHolds, ComplianceTagHoldApplied, DelayHoldApplied, DelayReleaseHoldApplied, RetentionHoldEnabled, SingleItemRecoveryEnabled, RetainDeletedItemsFor` });
    list.push({ kind: 'read', title: 'See what is in Recoverable Items', command: `Get-MailboxFolderStatistics -Identity ${psQuote(who)} -FolderScope RecoverableItems | Format-Table Name, FolderAndSubfolderSize, ItemsInFolderAndSubfolders` });
    list.push({ kind: 'read', title: 'List deleted items that can be restored', command: `Get-RecoverableItems -Identity ${psQuote(who)} -ResultSize 100 | Format-Table Subject, LastParentPath, LastModifiedTime` });
    list.push({ kind: 'change', title: 'Restore deleted items to where they were', command: `Restore-RecoverableItems -Identity ${psQuote(who)} -SubjectContains "<subject>" -FilterStartTime "<MM/dd/yyyy>"` });
    if (!r.litigation) list.push({ kind: 'change', title: 'Put it on litigation hold (before offboarding)', command: `Set-Mailbox -Identity ${psQuote(who)} -LitigationHoldEnabled $true -LitigationHoldDuration Unlimited` });
  }
  return list;
}

// What the page shows, in words, for each state.
export const STATE_WORDS = { active: 'Active', group: 'Group mailbox', inactive: 'Inactive', softDeleted: 'Soft-deleted' };

// The commands the report runs, shown on the page so the person can run the same reads.
export function holdsCommands() {
  return SOURCES.filter(s => s.read !== 'none').map(s => (s.read === 'graph' ? `Microsoft Graph: ${s.command}` : s.command));
}

// Fictional demo data (Contoso), used only when the server runs with EX360_DEMO=1.
export function demoHolds(now = Date.now()) {
  const ago = d => new Date(now - d * DAY).toISOString();
  const mbx = (name, extra = {}) => ({
    DisplayName: name, PrimarySmtpAddress: `${name.toLowerCase().replace(/\s+/g, '.')}@contoso.com`, UserPrincipalName: `${name.toLowerCase().replace(/\s+/g, '.')}@contoso.com`,
    RecipientTypeDetails: 'UserMailbox', ArchiveStatus: 'None', LitigationHoldEnabled: false, InPlaceHolds: [], ComplianceTagHoldApplied: false, DelayHoldApplied: false, DelayReleaseHoldApplied: false,
    RetentionHoldEnabled: false, RetentionPolicy: 'Default MRM Policy', SingleItemRecoveryEnabled: true, RetainDeletedItemsFor: '14.00:00:00', RecoverableItemsQuota: '30 GB (32,212,254,720 bytes)',
    ExchangeGuid: `0000000${name.length}-0000-4000-8000-${String(name.charCodeAt(0)).padStart(12, '0')}`, ...extra,
  });
  const exo = { commands: [
    { name: 'mailboxes', ok: true, value: [
      mbx('Megan Bowen', { LitigationHoldEnabled: true, LitigationHoldDate: ago(120), LitigationHoldOwner: 'admin@contoso.com', LitigationHoldDuration: 'Unlimited', InPlaceHolds: ['UniH9f3c1b2a-0000-4000-8000-00000000c001'], ArchiveStatus: 'Active', RecoverableItemsQuota: '100 GB (107,374,182,400 bytes)', ExchangeGuid: 'aaaaaaaa-0000-4000-8000-000000000001' }),
      mbx('Alex Wilber', { DelayHoldApplied: true, ExchangeGuid: 'aaaaaaaa-0000-4000-8000-000000000002' }),
      mbx('Sales', { RecipientTypeDetails: 'SharedMailbox', InPlaceHolds: ['-mbx5c1a2b3c000040008000000000000a01'], SingleItemRecoveryEnabled: false, ExchangeGuid: 'aaaaaaaa-0000-4000-8000-000000000003' }),
      mbx('Diego Siciliani', { ComplianceTagHoldApplied: true, ExchangeGuid: 'aaaaaaaa-0000-4000-8000-000000000004' }),
    ] },
    { name: 'groupMailboxes', ok: true, value: [mbx('Project Falcon', { RecipientTypeDetails: 'GroupMailbox', PrimarySmtpAddress: 'falcon@contoso.com', ExchangeGuid: 'aaaaaaaa-0000-4000-8000-000000000005' })] },
    { name: 'inactive', ok: true, value: [mbx('Lee Gu', { IsInactiveMailbox: true, WhenSoftDeleted: ago(200), LitigationHoldEnabled: true, LitigationHoldDuration: '2555', ExchangeGuid: 'aaaaaaaa-0000-4000-8000-000000000006' }), mbx('Isaiah Langer', { IsInactiveMailbox: true, WhenSoftDeleted: ago(60), ExchangeGuid: 'aaaaaaaa-0000-4000-8000-000000000007' })] },
    { name: 'softDeleted', ok: true, value: [mbx('Johanna Lorenz', { IsInactiveMailbox: false, WhenSoftDeleted: ago(25), ExchangeGuid: 'aaaaaaaa-0000-4000-8000-000000000008' })] },
    { name: 'org', ok: true, value: [{ InPlaceHolds: ['mbx5c1a2b3c000040008000000000000a01:2', 'grp7d2e4f5a000040008000000000000b02:3'] }] },
    { name: 'stats', ok: true, value: [
      { ExchangeGuid: 'aaaaaaaa-0000-4000-8000-000000000001', TotalItemSize: '42.5 GB (45,634,027,520 bytes)', TotalDeletedItemSize: '12.3 GB (13,207,024,435 bytes)' },
      { ExchangeGuid: 'aaaaaaaa-0000-4000-8000-000000000002', TotalItemSize: '8 GB (8,589,934,592 bytes)', TotalDeletedItemSize: '27 GB (28,991,029,248 bytes)' },
    ] },
    { name: 'recoverable', ok: true, value: [{ ExchangeGuid: 'aaaaaaaa-0000-4000-8000-000000000001', ok: true, folders: [
      { Name: 'Recoverable Items', FolderAndSubfolderSize: '12.3 GB (13,207,024,435 bytes)', ItemsInFolderAndSubfolders: 52110 },
      { Name: 'Deletions', FolderAndSubfolderSize: '310 MB (325,058,560 bytes)', ItemsInFolderAndSubfolders: 1200 },
      { Name: 'DiscoveryHolds', FolderAndSubfolderSize: '11.2 GB (12,025,908,428 bytes)', ItemsInFolderAndSubfolders: 49000 },
      { Name: 'Purges', FolderAndSubfolderSize: '600 MB (629,145,600 bytes)', ItemsInFolderAndSubfolders: 1700 },
      { Name: 'Versions', FolderAndSubfolderSize: '200 MB (209,715,200 bytes)', ItemsInFolderAndSubfolders: 210 },
    ] }] },
    { name: 'restores', ok: true, value: [] },
    { name: 'mrmPolicies', ok: true, value: [{ Name: 'Default MRM Policy', Guid: 'aaaaaaaa-0000-4000-8000-0000000000a1', IsDefault: true, RetentionPolicyTagLinks: ['Default 2 year move to archive'] }] },
    { name: 'mrmTags', ok: true, value: [{ Name: 'Default 2 year move to archive', Guid: 'aaaaaaaa-0000-4000-8000-0000000000a2', Type: 'All', RetentionEnabled: true, AgeLimitForRetention: '730.00:00:00', RetentionAction: 'MoveToArchive' }] },
  ], recoverableTruncated: true, recoverablePlan: { limit: 4, total: 6, tiers: [{ tier: 1, count: 2 }, { tier: 2, count: 3 }, { tier: 3, count: 1 }], read: ['aaaaaaaa-0000-4000-8000-000000000006', 'aaaaaaaa-0000-4000-8000-000000000007', 'aaaaaaaa-0000-4000-8000-000000000002', 'aaaaaaaa-0000-4000-8000-000000000001'] } };
  const ipps = { commands: [
    { name: 'retentionPolicies', ok: true, value: [
      { Name: 'Keep all mail 7 years', Guid: '5c1a2b3c-0000-4000-8000-000000000a01', Enabled: true, Mode: 'Enforce', DistributionStatus: 'Success', ExchangeLocation: ['All'], ExchangeLocationException: ['sales@contoso.com'] },
      { Name: 'Groups 3 years', Guid: '7d2e4f5a-0000-4000-8000-000000000b02', Enabled: true, Mode: 'Enforce', DistributionStatus: 'Pending', ModernGroupLocation: ['All'] },
    ] },
    { name: 'retentionRules', ok: true, value: [{ Policy: 'Keep all mail 7 years', RetentionDuration: 2555, RetentionComplianceAction: 'Keep' }, { Policy: 'Groups 3 years', RetentionDuration: 1095, RetentionComplianceAction: 'KeepAndDelete' }] },
    { name: 'caseHolds', ok: true, value: [{ Name: 'Contoso v. Fabrikam hold', Guid: '9f3c1b2a-0000-4000-8000-00000000c001', CaseId: 'case-0001', Enabled: true, DistributionStatus: 'Success', ExchangeLocation: ['megan.bowen@contoso.com'] }] },
    { name: 'caseHoldRules', ok: true, value: [{ Policy: 'Contoso v. Fabrikam hold', ContentMatchQuery: '', Disabled: false }] },
    { name: 'cases', ok: true, value: [{ Name: 'Contoso v. Fabrikam', Identity: 'case-0001', Status: 'Active', CaseType: 'AdvancedEdiscovery' }] },
    { name: 'premiumCases', ok: true, value: [] },
    { name: 'labels', ok: true, value: [{ Name: 'Contract - keep 10 years', RetentionAction: 'Keep', RetentionDuration: 3650, IsRecordLabel: false }] },
  ] };
  const graph = {
    deletedUsers: { ok: true, value: [{ id: 'dddddddd-0000-4000-8000-000000000008', displayName: 'Johanna Lorenz', userPrincipalName: 'dddddddd000040008000000000000008johanna.lorenz@contoso.com', mail: 'johanna.lorenz@contoso.com', deletedDateTime: ago(25) }, { id: 'dddddddd-0000-4000-8000-000000000009', displayName: 'Temp Contractor', userPrincipalName: 'temp@contoso.com', mail: null, deletedDateTime: ago(3) }] },
    deletedGroups: { ok: true, value: [] },
  };
  return { exo, ipps, graph };
}
